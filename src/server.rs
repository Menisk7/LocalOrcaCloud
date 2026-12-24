//! Listeners: the main router (HTTPS or plain HTTP) and the CA download port.

use crate::{
    app::{AppState, build_router},
    clock,
    config::{Config, TlsMode},
    db, debug, plugins, settings, tls, tokens, totp, twostep,
};
use axum::{
    Router,
    http::{HeaderValue, header},
    response::IntoResponse,
    routing::get,
};
use axum_server::{
    Handle,
    accept::Accept,
    tls_rustls::{RustlsAcceptor, RustlsConfig},
};
use std::{
    net::{SocketAddr, TcpListener},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::sync::oneshot;
use tower_http::trace::{DefaultOnResponse, TraceLayer};
use tracing::{Level, info, info_span, warn};

const GRACE: Duration = Duration::from_secs(10);

/// Wraps the TLS acceptor so a failed handshake is logged with its reason
/// (an untrusted CA or a protocol mismatch otherwise leaves no trace), and
/// explained in debug mode.
#[derive(Clone)]
struct LoggingTls(RustlsAcceptor, Arc<debug::Reporter>);

impl<S> Accept<tokio::net::TcpStream, S> for LoggingTls
where
    RustlsAcceptor: Accept<tokio::net::TcpStream, S>,
    <RustlsAcceptor as Accept<tokio::net::TcpStream, S>>::Future: Send + 'static,
{
    type Stream = <RustlsAcceptor as Accept<tokio::net::TcpStream, S>>::Stream;
    type Service = <RustlsAcceptor as Accept<tokio::net::TcpStream, S>>::Service;
    type Future = std::pin::Pin<
        Box<
            dyn std::future::Future<Output = std::io::Result<(Self::Stream, Self::Service)>> + Send,
        >,
    >;

    fn accept(&self, stream: tokio::net::TcpStream, service: S) -> Self::Future {
        let addr = stream.peer_addr().ok();
        let reporter = self.1.clone();
        let fut = self.0.accept(stream, service);
        Box::pin(async move {
            let name = Arc::new(OnceLock::new());
            let result = tls::noting_client_name(name.clone(), fut).await;
            let name = name.get().map(String::as_str);
            match (&result, addr) {
                (Ok(_), Some(addr)) => reporter.handshake_done(addr.ip(), name),
                (Ok(_), None) => {}
                (Err(e), Some(addr)) if debug::is_health_check(addr.ip(), e) => {}
                (Err(e), addr) => {
                    let peer = addr.map(|a| a.to_string()).unwrap_or_default();
                    warn!(peer = %peer, "TLS handshake failed: {e}");
                    if let Some(addr) = addr {
                        reporter.handshake_failed(addr.ip(), name, e);
                    }
                }
            }
            result
        })
    }
}
const RENEW_CHECK: Duration = Duration::from_secs(24 * 3600);

fn private_dir(p: &Path) -> anyhow::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)?;
    Ok(())
}

fn bind(port: u16) -> anyhow::Result<(TcpListener, u16)> {
    let l = TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], port)))?;
    let p = l.local_addr()?.port();
    Ok((l, p))
}

fn ca_router(ca_pem: String, fingerprint: String) -> Router {
    let help = format!(
        "LocalOrcaCloud local CA\n\n\
         Download: /ca.crt\n\
         SHA-256 fingerprint: {fingerprint}\n\n\
         Install this certificate as a trusted root on each PC that runs OrcaSlicer\n\
         (Windows: Trusted Root Certification Authorities; Linux: update-ca-certificates\n\
         or trust anchor; macOS: Keychain, set to Always Trust). Compare the fingerprint\n\
         above with the one in the server log before trusting it.\n"
    );
    Router::new()
        .route(
            "/ca.crt",
            get(move || {
                let pem = ca_pem.clone();
                async move {
                    debug::step(|| "downloaded the CA certificate (ca.crt)".into());
                    (
                        [
                            (
                                header::CONTENT_TYPE,
                                HeaderValue::from_static("application/x-x509-ca-cert"),
                            ),
                            (
                                header::CONTENT_DISPOSITION,
                                HeaderValue::from_static(
                                    "attachment; filename=\"LocalOrcaCloud-CA.crt\"",
                                ),
                            ),
                        ],
                        pem,
                    )
                        .into_response()
                }
            }),
        )
        .route(
            "/",
            get(move || {
                let help = help.clone();
                async move { ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], help) }
            }),
        )
}

/// Checks the server certificate once a day; a re-issued one (30 days or
/// less left) is hot-swapped into the listener without a restart.
async fn renew_daily(dir: PathBuf, hostnames: Vec<String>, cfg: RustlsConfig) {
    let mut every = tokio::time::interval(RENEW_CHECK);
    every.tick().await; // the first tick is immediate; startup already ran ensure_certs
    loop {
        every.tick().await;
        let (d, h, c) = (dir.clone(), hostnames.clone(), cfg.clone());
        match tokio::task::spawn_blocking(move || tls::renew(&d, &h, &c)).await {
            Ok(Ok(true)) => info!("server certificate renewed and reloaded"),
            Ok(Ok(false)) => {}
            Ok(Err(e)) => warn!("server certificate renewal failed: {e:#}"),
            Err(e) => warn!("server certificate renewal task failed: {e}"),
        }
    }
}

/// The request path as the log shows it: the token of a link to a built
/// plugin is enough to download the file, so it is left out.
pub(crate) fn log_path(path: &str) -> &str {
    if path.starts_with("/plugin-files/") {
        "/plugin-files/…"
    } else {
        path
    }
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
    let mut int = signal(SignalKind::interrupt()).expect("SIGINT handler");
    tokio::select! { _ = term.recv() => {}, _ = int.recv() => {} }
    info!("shutdown signal received");
}

/// Runs the server until SIGTERM/SIGINT. `ready` receives the bound
/// `(port, ca_port)`; `ca_port` is 0 when TLS is off. Ports of 0 are allowed.
pub async fn serve(cfg: Config, ready: Option<oneshot::Sender<(u16, u16)>>) -> anyhow::Result<()> {
    tls::install_crypto_provider();
    private_dir(&cfg.data_dir)?;
    let tls_dir = cfg.data_dir.join("tls");
    private_dir(&tls_dir)?;

    let db = db::open(&cfg.data_dir.join("localorcacloud.db"))?;
    let secret = Arc::new(
        tokens::load_or_create_secret(&db)
            .map_err(|_| anyhow::anyhow!("cannot load or create the token signing secret"))?,
    );
    let (mfa_key, key_created) = totp::load_or_create_key(&cfg.data_dir)?;
    if key_created && twostep::any_enabled(&db)? {
        warn!(
            "mfa.key was missing and a new one was created, but accounts in this database \
             already have two-step verification. Their stored secrets can no longer be read, \
             so they cannot sign in. Run `admin disable-mfa <username>` for each of them \
             (`admin list-users` shows who has two-step on); they can then set it up again"
        );
    }
    let mfa_key = Arc::new(mfa_key);
    // Debug mode never outlives a restart.
    settings::set_debug_level(&db, debug::Level::Off)?;
    let reporter = Arc::new(debug::Reporter::default());
    let debug_watch = debug::watch(reporter.clone(), db.clone());
    let oidc = match &cfg.oidc {
        Some(o) => {
            info!(
                "sign-in through {} ({}), password sign-in {}",
                o.name,
                o.issuer,
                if cfg.password_login { "on" } else { "off" }
            );
            Some(Arc::new(crate::oidc::Oidc::new(o.clone())?))
        }
        None => None,
    };
    let passkeys = match &cfg.passkeys {
        Some(origin) => {
            let passkeys = crate::passkeys::Passkeys::new(origin)?;
            info!("passkeys on, for {}", passkeys.origin());
            Some(Arc::new(passkeys))
        }
        None => None,
    };
    let plugins = match cfg.plugins.clone() {
        Some(settings) => Some(Arc::new(plugins::Plugins::new(
            settings,
            cfg.data_dir.join("plugin-cache"),
        )?)),
        None => None,
    };
    let clock = clock::system();
    // The background checker starts once the listeners are up.
    let checker = plugins.clone().map(|p| {
        debug::within(
            Some(debug::Context::background(
                reporter.clone(),
                "plugin checks",
            )),
            plugins::check::run_loop(p, db.clone(), clock.clone()),
        )
    });
    let state = AppState {
        db,
        secret,
        clock,
        registration_open: cfg.registration_open,
        https: cfg.tls == TlsMode::Internal,
        behind_proxy: !matches!(
            cfg.client_ip_source,
            axum_client_ip::ClientIpSource::ConnectInfo
        ),
        login_limiter: Default::default(),
        mfa_key,
        password_login: cfg.password_login,
        oidc,
        plugins,
        passkeys,
    };
    let app = build_router(state).layer(
        TraceLayer::new_for_http()
            .make_span_with(|req: &axum::http::Request<_>| {
                // path only: the query string may carry codes or tokens
                info_span!("request", method = %req.method(), path = %log_path(req.uri().path()))
            })
            .on_response(DefaultOnResponse::new().level(Level::INFO)),
    );
    let observe = axum::middleware::from_fn_with_state(reporter.clone(), debug::observe);
    let app = app
        .layer(observe.clone())
        .layer(axum::middleware::from_fn(crate::proxy::resolve))
        .layer(cfg.client_ip_source.clone().into_extension());

    let scheme = if cfg.tls == TlsMode::Internal {
        "https"
    } else {
        "http"
    };
    // Default names include the machine's own, which changes when a container
    // is re-created: keep the ones the CA can still sign (`localhost` always).
    let hostnames = if cfg.tls == TlsMode::Internal && cfg.hostnames_defaulted {
        let usable = tls::signable(&tls_dir, &cfg.hostnames);
        for dropped in cfg.hostnames.iter().filter(|h| !usable.contains(h)) {
            info!(
                "not using the default name {dropped}: this server's CA cannot sign it \
                 (set LOC_HOSTNAMES to the names your PCs use)"
            );
        }
        usable
    } else {
        cfg.hostnames.clone()
    };
    let first = hostnames.first().cloned().unwrap_or_default();
    let (main_l, port) = bind(cfg.port)?;
    reporter.set_facts(debug::Facts {
        hostnames: hostnames.clone(),
        tls_dir: (cfg.tls == TlsMode::Internal).then(|| tls_dir.clone()),
        port,
        plugins: cfg.plugins.is_some(),
        sign_in: cfg.oidc.as_ref().map(|o| {
            format!(
                "single sign-on through {} ({}), password sign-in {}",
                o.name,
                o.issuer,
                if cfg.password_login { "on" } else { "off" }
            )
        }),
    });
    let handle = Handle::<SocketAddr>::new();
    let ctl = handle.control();
    tokio::spawn({
        let ctl = ctl.clone();
        async move {
            shutdown_signal().await;
            ctl.graceful_shutdown(Some(GRACE));
        }
    });

    let mut ca_port = 0;
    let mut tasks = tokio::task::JoinSet::new();
    match cfg.tls {
        TlsMode::Internal => {
            let paths = tls::ensure_certs(&tls_dir, &hostnames)?;
            let ca_pem = std::fs::read_to_string(&paths.ca_cert)?;
            let fp = tls::fingerprint_sha256(&ca_pem);
            if !tls::ca_is_constrained(&ca_pem) {
                warn!(
                    "this CA was made by an older version and can sign a certificate for any \
                     site: keep {} private. To replace it with a CA limited to your own \
                     network, delete it and ca.crt, restart, and install the new CA on every PC",
                    tls_dir.join("ca.key").display()
                );
            }
            let (ca_l, p) = bind(cfg.ca_port)?;
            ca_port = p;
            let rustls = tls::rustls_config(&paths)?;
            info!("HTTPS listening on 0.0.0.0:{port}");
            info!(
                "CA download (plain HTTP): port {ca_port}, path /ca.crt (if the container publishes \
                 it on another port, use that one)"
            );
            info!("CA SHA-256 fingerprint: {fp}");
            tokio::spawn(renew_daily(
                tls_dir.clone(),
                hostnames.clone(),
                rustls.clone(),
            ));
            let srv = axum_server::from_tcp(main_l)?
                .acceptor(LoggingTls(RustlsAcceptor::new(rustls), reporter.clone()))
                .handle(Handle::with_control(ctl.clone()))
                .serve(app.into_make_service_with_connect_info::<SocketAddr>());
            tasks.spawn(srv);
            let ca_srv = axum_server::from_tcp(ca_l)?
                .handle(Handle::with_control(ctl.clone()))
                .serve(
                    ca_router(ca_pem, fp)
                        .layer(observe)
                        .into_make_service_with_connect_info::<SocketAddr>(),
                );
            tasks.spawn(ca_srv);
        }
        TlsMode::Off => {
            warn!(
                "LOC_TLS=off: traffic is unencrypted (tokens and presets cross the network in \
                 clear text) unless this server is behind a TLS-terminating proxy"
            );
            info!("HTTP listening on 0.0.0.0:{port}");
            let srv = axum_server::from_tcp(main_l)?
                .handle(Handle::with_control(ctl.clone()))
                .serve(app.into_make_service_with_connect_info::<SocketAddr>());
            tasks.spawn(srv);
        }
    }
    let _ = handle;
    for key in ["orca_api_url", "orca_auth_url", "orca_cloud_url"] {
        info!("OrcaSlicer.conf: \"{key}\": \"{scheme}://{first}:{port}\"");
    }
    if let Some(checker) = checker {
        info!("checking GitHub plugins in the background");
        tokio::spawn(checker);
    }
    tokio::spawn(debug_watch);
    if let Some(tx) = ready {
        let _ = tx.send((port, ca_port));
    }
    while let Some(res) = tasks.join_next().await {
        res??;
    }
    info!("server stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_hides_plugin_file_tokens() {
        assert_eq!(log_path("/plugin-files/cGF5.bWFj"), "/plugin-files/…");
        assert_eq!(log_path("/plugin-files/a/b"), "/plugin-files/…");
        for path in ["/", "/plugin-files", "/api/v1/plugins/download", "/p/x"] {
            assert_eq!(log_path(path), path);
        }
    }
}

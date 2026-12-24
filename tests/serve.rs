use localorcacloud::config::{Config, TlsMode};
use serde_json::json;
use std::time::Duration;
use tokio::sync::oneshot;

fn cfg(dir: &std::path::Path, tls: TlsMode) -> Config {
    Config {
        data_dir: dir.to_path_buf(),
        tls,
        port: 0,
        ca_port: 0,
        hostnames: vec!["localhost".into()],
        hostnames_defaulted: false,
        registration_open: true,
        client_ip_source: axum_client_ip::ClientIpSource::ConnectInfo,
        password_login: true,
        oidc: None,
        plugins: None,
        passkeys: None,
    }
}

fn cfg_named(dir: &std::path::Path, hostnames: &[&str], defaulted: bool) -> Config {
    Config {
        hostnames: hostnames.iter().map(|h| h.to_string()).collect(),
        hostnames_defaulted: defaulted,
        ..cfg(dir, TlsMode::Internal)
    }
}

async fn stop(h: tokio::task::JoinHandle<anyhow::Result<()>>) {
    h.abort();
    let _ = h.await;
}

/// With `LOC_HOSTNAMES` unset the first name is the container's own, which is
/// new every time the container is re-created. The CA cannot sign the new
/// one; the server must still start and serve the names it can.
#[tokio::test]
async fn recreated_container_with_default_names_still_starts() {
    localorcacloud::tls::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let (_, _, h) = start(cfg_named(dir.path(), &["3f2a9c1d0e4b", "localhost"], true)).await;
    stop(h).await;
    let ca = std::fs::read(dir.path().join("tls/ca.crt")).unwrap();

    let (port, _, h) = start(cfg_named(dir.path(), &["9b1c7e5a2d6f", "localhost"], true)).await;
    assert_eq!(std::fs::read(dir.path().join("tls/ca.crt")).unwrap(), ca);
    let client = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(&ca).unwrap()])
        .build()
        .unwrap();
    let r = client
        .get(format!("https://localhost:{port}/api/v1/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    stop(h).await;
}

#[tokio::test]
async fn configured_hostname_the_ca_cannot_sign_stops_startup_by_name() {
    localorcacloud::tls::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let (_, _, h) = start(cfg_named(dir.path(), &["orca.lan"], false)).await;
    stop(h).await;
    let e = localorcacloud::serve(
        cfg_named(dir.path(), &["orca.lan", "public.example.com"], false),
        None,
    )
    .await
    .unwrap_err();
    assert!(format!("{e:#}").contains("public.example.com"), "{e:#}");
}

async fn start(c: Config) -> (u16, u16, tokio::task::JoinHandle<anyhow::Result<()>>) {
    let (tx, rx) = oneshot::channel();
    let h = tokio::spawn(localorcacloud::serve(c, Some(tx)));
    let (p, cp) = tokio::time::timeout(Duration::from_secs(30), rx)
        .await
        .expect("server did not become ready")
        .unwrap();
    (p, cp, h)
}

async fn failed_signins(client: &reqwest::Client, url: &str, n: usize) -> Vec<u16> {
    let mut out = vec![];
    for _ in 0..n {
        let r = client
            .post(url)
            .json(&json!({"username":"nobody","password":"wrong-password-1",
                "code_challenge":"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                "code_challenge_method":"S256"}))
            .send()
            .await
            .unwrap();
        out.push(r.status().as_u16());
    }
    out
}

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// Signs up, redeems the code and opens a cloud-pane session the way
/// OrcaSlicer does; returns the `Set-Cookie` header of the pane session.
async fn pane_set_cookie(client: &reqwest::Client, base: &str) -> String {
    async fn body(r: reqwest::RequestBuilder) -> serde_json::Value {
        r.send().await.unwrap().json().await.unwrap()
    }
    let signup = body(
        client
            .post(format!("{base}/orcaslicer-login/api/signup"))
            .json(
                &json!({"username":"duck","password":"correct horse battery",
                "code_challenge":CHALLENGE,"code_challenge_method":"S256"}),
            ),
    )
    .await;
    let session = body(
        client
            .post(format!("{base}/auth/v1/token?grant_type=pkce"))
            .json(&json!({"auth_code": signup["code"], "code_verifier": VERIFIER})),
    )
    .await;
    let handoff = body(
        client
            .post(format!("{base}/api/v1/account/web-session-handoff"))
            .bearer_auth(session["access_token"].as_str().unwrap()),
    )
    .await;
    let r = client
        .post(format!("{base}/web/api/session"))
        .header("x-loc-web", "1")
        .json(&json!({"token_hash": handoff["token_hash"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);
    r.headers()["set-cookie"].to_str().unwrap().to_string()
}

fn is_secure(set_cookie: &str) -> bool {
    set_cookie.split(';').any(|a| a.trim() == "Secure")
}

#[tokio::test]
async fn built_in_https_marks_the_pane_cookie_secure() {
    localorcacloud::tls::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let (port, _, h) = start(cfg(dir.path(), TlsMode::Internal)).await;
    let ca = std::fs::read(dir.path().join("tls/ca.crt")).unwrap();
    let client = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(&ca).unwrap()])
        .build()
        .unwrap();
    let set = pane_set_cookie(&client, &format!("https://localhost:{port}")).await;
    assert!(is_secure(&set), "{set}");
    h.abort();
}

/// Without TLS and without a proxy a `Secure` cookie would never be sent
/// back, and the pane could not stay signed in.
#[tokio::test]
async fn plain_http_pane_cookie_is_not_secure() {
    let dir = tempfile::tempdir().unwrap();
    let (port, _, h) = start(cfg(dir.path(), TlsMode::Off)).await;
    let set = pane_set_cookie(&reqwest::Client::new(), &format!("http://localhost:{port}")).await;
    assert!(!is_secure(&set), "{set}");
    h.abort();
}

#[tokio::test]
async fn https_health_with_tls12() {
    localorcacloud::tls::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let (port, ca_port, h) = start(cfg(dir.path(), TlsMode::Internal)).await;
    let ca = std::fs::read(dir.path().join("tls/ca.crt")).unwrap();

    let client = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(&ca).unwrap()])
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .max_tls_version(reqwest::tls::Version::TLS_1_2)
        .build()
        .unwrap();
    let r = client
        .get(format!("https://localhost:{port}/api/v1/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);

    // CA endpoint over plain HTTP
    let plain = reqwest::Client::new();
    let r = plain
        .get(format!("http://localhost:{ca_port}/ca.crt"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-type"], "application/x-x509-ca-cert");
    assert_eq!(
        r.headers()["content-disposition"],
        "attachment; filename=\"LocalOrcaCloud-CA.crt\""
    );
    assert_eq!(r.bytes().await.unwrap().as_ref(), ca.as_slice());
    let help = plain
        .get(format!("http://localhost:{ca_port}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(help.status(), 200);
    assert!(help.text().await.unwrap().contains("SHA-256"));
    // the CA port serves nothing but the CA
    let r = plain
        .get(format!("http://localhost:{ca_port}/api/v1/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);

    // ConnectInfo reaches the rate limiter: 10 failures, then 429
    let codes = failed_signins(
        &client,
        &format!("https://localhost:{port}/orcaslicer-login/api/signin"),
        11,
    )
    .await;
    assert_eq!(&codes[..10], &[401; 10], "{codes:?}");
    assert_eq!(codes[10], 429);
    h.abort();
}

#[tokio::test]
async fn off_mode_serves_plain_http() {
    let dir = tempfile::tempdir().unwrap();
    let (port, ca_port, h) = start(cfg(dir.path(), TlsMode::Off)).await;
    assert_eq!(ca_port, 0);
    let c = reqwest::Client::new();
    let r = c
        .get(format!("http://localhost:{port}/api/v1/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let codes = failed_signins(
        &c,
        &format!("http://localhost:{port}/orcaslicer-login/api/signin"),
        11,
    )
    .await;
    assert_eq!(codes[10], 429, "{codes:?}");
    h.abort();
}

fn healthcheck_status(port: u16) -> i32 {
    std::process::Command::new(env!("CARGO_BIN_EXE_localorcacloud"))
        .arg("healthcheck")
        .env("LOC_PORT", port.to_string())
        .env("LOC_TLS", "off")
        .status()
        .unwrap()
        .code()
        .unwrap()
}

#[tokio::test]
async fn healthcheck_subcommand() {
    let dir = tempfile::tempdir().unwrap();
    let (port, _, h) = start(cfg(dir.path(), TlsMode::Off)).await;
    assert_eq!(
        tokio::task::spawn_blocking(move || healthcheck_status(port))
            .await
            .unwrap(),
        0
    );
    h.abort();
    let _ = h.await;
    // Nothing listens any more: the same port must now report failure.
    assert_eq!(
        tokio::task::spawn_blocking(move || healthcheck_status(port))
            .await
            .unwrap(),
        1
    );
}

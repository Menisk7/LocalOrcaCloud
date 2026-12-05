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
        registration_open: true,
    }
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

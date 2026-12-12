//! Debug mode end to end: the real binary serving over HTTPS, switched with
//! `localorcacloud debug` the way `docker exec` runs it, read from its log.

use serde_json::{Value, json};
use std::{
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const PW: &str = "correct horse battery";
const WRONG_PW: &str = "staple-of-the-wrong-kind";

struct Server {
    child: Child,
    log: PathBuf,
    port: u16,
    ca_port: u16,
    data: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn command(data: &Path, port: u16, ca_port: u16) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_localorcacloud"));
    for var in ["LOC_TLS", "LOC_REGISTRATION", "LOC_CLIENT_IP_SOURCE"] {
        c.env_remove(var);
    }
    c.env("LOC_DATA", data)
        .env("LOC_HOSTNAMES", "localhost")
        .env("LOC_PORT", port.to_string())
        .env("LOC_CA_PORT", ca_port.to_string())
        // Debug mode shows its lines however quiet the log was made.
        .env("RUST_LOG", "warn");
    c
}

impl Server {
    async fn start(data: &Path) -> Server {
        let (port, ca_port) = (free_port(), free_port());
        let log = data.join(format!("log-{port}"));
        let out = std::fs::File::create(&log).unwrap();
        let child = command(data, port, ca_port)
            .stdout(out)
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let s = Server {
            child,
            log,
            port,
            ca_port,
            data: data.to_path_buf(),
        };
        for _ in 0..300 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return s;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("server did not start: {}", s.text());
    }

    fn text(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap()
    }

    /// Waits until the log holds `what`.
    async fn expect(&self, what: &str) {
        for _ in 0..200 {
            if self.text().contains(what) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{what:?} is not in the log:\n{}", self.text());
    }

    /// `(succeeded, stdout and stderr)` of `localorcacloud debug <args>`.
    fn debug(&self, args: &[&str]) -> (bool, String) {
        let out = command(&self.data, self.port, self.ca_port)
            .arg("debug")
            .args(args)
            .output()
            .unwrap();
        let text = [out.stdout, out.stderr].concat();
        (out.status.success(), String::from_utf8(text).unwrap())
    }

    fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.port)
    }

    fn trusting(&self) -> reqwest::ClientBuilder {
        let ca = std::fs::read(self.data.join("tls/ca.crt")).unwrap();
        // One connection per request, so every request does its handshake.
        reqwest::Client::builder()
            .pool_max_idle_per_host(0)
            .tls_certs_only([reqwest::Certificate::from_pem(&ca).unwrap()])
    }

    async fn post(&self, path: &str, body: Value) -> Value {
        let c = self.trusting().build().unwrap();
        let r = c.post(self.url(path)).json(&body).send().await.unwrap();
        r.json().await.unwrap()
    }
}

fn secret<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("no {key} in {v}"))
}

#[tokio::test]
async fn debug_mode_from_switching_on_to_restart() {
    localorcacloud::tls::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let s = Server::start(dir.path()).await;

    // Switching.
    assert!(s.debug(&[]).1.contains("Debug mode is off"));
    let (ok, text) = s.debug(&["9"]);
    assert!(!ok && text.contains("off, 1, 2 or 3"), "{text}");
    assert!(!s.text().contains("DEBUG MODE"));
    let (ok, text) = s.debug(&["2"]);
    assert!(
        ok && text.contains("now running in debug mode (level 2"),
        "{text}"
    );
    s.expect("THE SERVER IS NOW RUNNING IN DEBUG MODE (level 2")
        .await;
    s.expect("Certificate for localhost, valid until 20").await;
    s.expect("PCs must trust the CA \"LocalOrcaCloud Local CA (")
        .await;

    // A PC without the right CA, before and after its sign-in window worked.
    let distrusting = reqwest::Client::builder()
        .tls_certs_only(std::iter::empty::<reqwest::Certificate>())
        .build()
        .unwrap();
    let health = s.url("/api/v1/health");
    assert!(distrusting.get(&health).send().await.is_err());
    s.expect("PROBLEM: this PC does not trust this server's certificate")
        .await;
    let trusting = s.trusting().build().unwrap();
    trusting
        .get(s.url("/orcaslicer-login"))
        .send()
        .await
        .unwrap();
    s.expect("opened the sign-in window").await;
    assert!(distrusting.get(&health).send().await.is_err());
    s.expect("although its sign-in window does").await;

    // A name the certificate does not cover.
    let other_name = s
        .trusting()
        .resolve("nas.lan", SocketAddr::from(([127, 0, 0, 1], s.port)))
        .build()
        .unwrap();
    let url = format!("https://nas.lan:{}/api/v1/health", s.port);
    assert!(other_name.get(url).send().await.is_err());
    s.expect("used the name nas.lan, but the certificate is only for localhost")
        .await;

    // http:// to the HTTPS port.
    let url = format!("http://localhost:{}/", s.port);
    assert!(reqwest::get(url).await.is_err());
    s.expect("must start with https://").await;

    // Signing in, at the most talkative level.
    assert!(s.debug(&["3"]).0);
    s.expect("level 3: everything").await;
    let pkce = |v: Value| {
        let mut v = v;
        v["code_challenge"] = json!(CHALLENGE);
        v["code_challenge_method"] = json!("S256");
        v
    };
    let signup = pkce(json!({"username": "mallard", "password": PW}));
    let code = s.post("/orcaslicer-login/api/signup", signup).await;
    let code = secret(&code, "code");
    s.expect("created an account").await;
    let redeem = json!({"auth_code": code, "code_verifier": VERIFIER});
    let session = s
        .post("/auth/v1/token?grant_type=pkce", redeem.clone())
        .await;
    s.expect("[127.0.0.1 mallard] OrcaSlicer itself is now signed in")
        .await;
    s.expect("POST /auth/v1/token?grant_type=pkce HTTP/").await;
    s.post("/auth/v1/token?grant_type=pkce", redeem).await;
    s.expect("could not finish signing in").await;
    let wrong = pkce(json!({"username": PW, "password": WRONG_PW}));
    s.post("/orcaslicer-login/api/signin", wrong).await;
    s.expect("signing in failed: wrong username or password")
        .await;
    let (access, refresh) = (
        secret(&session, "access_token"),
        secret(&session, "refresh_token"),
    );
    let pull = |token: String| {
        trusting
            .get(s.url("/api/v1/sync/pull?secret=hush"))
            .bearer_auth(token)
            .send()
    };
    assert_eq!(pull(access.into()).await.unwrap().status(), 200);
    s.expect("[127.0.0.1 mallard] synced: got 0 changed").await;
    s.expect("/api/v1/sync/pull?secret=(hidden)").await;
    assert_eq!(pull("not-ours".into()).await.unwrap().status(), 401);
    s.expect("this sign-in was not made by this server").await;
    trusting
        .get(s.url("/api/v1/brand-new"))
        .send()
        .await
        .unwrap();
    s.expect("does not offer: GET /api/v1/brand-new").await;

    let log = s.text();
    for hidden in [
        PW, WRONG_PW, code, VERIFIER, access, refresh, "not-ours", "hush",
    ] {
        assert!(!log.contains(hidden), "{hidden:?} was printed:\n{log}");
    }

    // The container's health check opens the port and hangs up, every 30
    // seconds: not a word about that.
    let ok = command(dir.path(), s.port, s.ca_port)
        .arg("healthcheck")
        .status()
        .unwrap();
    assert!(ok.success());
    tokio::time::sleep(Duration::from_millis(300)).await;
    let log = s.text();
    assert!(!log.contains("tls handshake eof"), "{log}");
    assert!(
        log.contains("TLS handshake failed: received fatal alert"),
        "{log}"
    );

    // Off again, then what a restart does.
    assert!(s.debug(&["off"]).0);
    s.expect("DEBUG MODE IS OFF").await;
    let before = s.text();
    trusting.get(&health).send().await.unwrap();
    assert_eq!(s.text(), before);
    assert!(s.debug(&["1"]).0);
    drop(s);

    let s = Server::start(dir.path()).await;
    assert!(s.debug(&[]).1.contains("Debug mode is off"));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(!s.text().contains("DEBUG MODE"));
}

#[test]
fn needs_a_running_server() {
    let dir = tempfile::tempdir().unwrap();
    let out = command(dir.path(), free_port(), free_port())
        .args(["debug", "2"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let text = String::from_utf8(out.stderr).unwrap();
    assert!(text.contains("does not answer on port"), "{text}");
}

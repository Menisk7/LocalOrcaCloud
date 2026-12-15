//! Debug mode: plain-language lines about what each PC does and why
//! something was refused, switched on and off while the server runs
//! (`localorcacloud debug 2`).
//!
//! Code that handles a request calls `problem` and `step`; the address of the
//! PC comes from the request being handled. Outside a request, or with debug
//! mode off, both do nothing. Never pass them a password, token or code.

use crate::{db::Db, settings, tls};
use axum::{
    body::{Body, HttpBody},
    extract::{ConnectInfo, Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::Response,
};
use rustls::{AlertDescription as Alert, Error as TlsError};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

/// Log target of every debug mode line.
pub const TARGET: &str = "debug";
/// How often the running server looks for a changed level.
const POLL: Duration = Duration::from_secs(1);
/// The same problem on the same PC is printed at most once in this time.
const REPEAT: Duration = Duration::from_secs(10);
/// PCs and problems remembered before the memory is started afresh.
const MAX_REMEMBERED: usize = 1000;
/// Longest error answer looked into for its reason.
const MAX_ERROR_BODY: u64 = 4096;
/// Query values that are safe to print; of any other only the name is shown.
const SAFE_QUERY: [&str; 6] = ["arch", "cursor", "grant_type", "os", "resource", "version"];
const RULE: &str = "================================================================";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Off = 0,
    /// What failed, on which PC, the likely cause and the fix.
    Problems = 1,
    /// Also each sign-in, sync and plugin step.
    Steps = 2,
    /// Also every request with its details and timing.
    Everything = 3,
}

impl Level {
    pub fn parse(s: &str) -> Option<Level> {
        match s.trim().to_ascii_lowercase().as_str() {
            "0" | "off" => Some(Level::Off),
            "1" => Some(Level::Problems),
            "2" => Some(Level::Steps),
            "3" => Some(Level::Everything),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Level::Off => "off",
            Level::Problems => "1",
            Level::Steps => "2",
            Level::Everything => "3",
        }
    }

    /// What the level shows, for people.
    pub fn describe(self) -> &'static str {
        match self {
            Level::Off => "off",
            Level::Problems => "level 1: problems",
            Level::Steps => "level 2: problems and steps",
            Level::Everything => "level 3: everything",
        }
    }

    fn from_u8(n: u8) -> Level {
        match n {
            1 => Level::Problems,
            2 => Level::Steps,
            3 => Level::Everything,
            _ => Level::Off,
        }
    }
}

/// What the server knows about itself, for the explanations.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    /// Names and addresses in the server certificate.
    pub hostnames: Vec<String>,
    /// Where the certificates are; `None` when `LOC_TLS=off`.
    pub tls_dir: Option<PathBuf>,
    pub port: u16,
    pub plugins: bool,
    /// How people sign in, when not only with a password.
    pub sign_in: Option<String>,
}

type Out = Box<dyn Fn(bool, &str) + Send + Sync>;

struct Repeat {
    printed: Instant,
    missed: u32,
}

/// What was seen since debug mode was switched on.
#[derive(Default)]
struct Seen {
    problems: HashMap<(IpAddr, String), Repeat>,
    /// PCs whose sign-in window or OrcaCloud tab got through.
    window: HashSet<IpAddr>,
    /// PCs whose OrcaSlicer itself got through.
    slicer: HashSet<IpAddr>,
}

/// One running server's debug mode.
pub struct Reporter {
    level: AtomicU8,
    facts: OnceLock<Facts>,
    seen: Mutex<Seen>,
    /// Prints one line; `true` marks a problem.
    out: Out,
}

impl Default for Reporter {
    /// Prints to the server log, with debug mode off.
    fn default() -> Self {
        Reporter::new(|problem, line| {
            if problem {
                tracing::warn!(target: TARGET, parent: None, "{line}");
            } else {
                tracing::info!(target: TARGET, parent: None, "{line}");
            }
        })
    }
}

impl Reporter {
    pub fn new(out: impl Fn(bool, &str) + Send + Sync + 'static) -> Self {
        Reporter {
            level: AtomicU8::new(0),
            facts: OnceLock::new(),
            seen: Mutex::default(),
            out: Box::new(out),
        }
    }

    pub fn set_facts(&self, facts: Facts) {
        let _ = self.facts.set(facts);
    }

    pub fn level(&self) -> Level {
        Level::from_u8(self.level.load(Ordering::Relaxed))
    }

    /// Switches to `level` and says so. Does nothing when it is the same.
    pub fn set_level(&self, level: Level) {
        if self.level() == level {
            return;
        }
        {
            // Between two levels, keep what is known about each PC but
            // explain its problems in full again.
            let mut seen = self.seen();
            seen.problems.clear();
            if level == Level::Off {
                *seen = Seen::default();
            }
        }
        self.level.store(level as u8, Ordering::Relaxed);
        self.print(false, RULE);
        if level == Level::Off {
            self.print(false, "  DEBUG MODE IS OFF");
            self.print(false, RULE);
            return;
        }
        self.print(
            false,
            &format!(
                "  THE SERVER IS NOW RUNNING IN DEBUG MODE ({})",
                level.describe()
            ),
        );
        self.print(false, RULE);
        self.print_facts();
        self.print(
            false,
            "Now repeat on the PC what goes wrong and watch this log. Passwords, tokens and \
             codes are never printed.",
        );
        self.print(
            false,
            "Switch it off with: docker exec localorcacloud /localorcacloud debug off (a restart \
             does it too)",
        );
    }

    fn print_facts(&self) {
        let Some(f) = self.facts.get() else { return };
        self.print(
            false,
            &format!(
                "Version {}, {} on port {}, GitHub plugins {}",
                env!("CARGO_PKG_VERSION"),
                if f.tls_dir.is_some() {
                    "HTTPS"
                } else {
                    "plain HTTP"
                },
                f.port,
                if f.plugins { "on" } else { "off" },
            ),
        );
        if let Some(sign_in) = &f.sign_in {
            self.print(false, &format!("Sign-in: {sign_in}"));
        }
        if let Some(c) = self.certs() {
            self.print(
                false,
                &format!(
                    "Certificate for {}, valid until {}",
                    f.hostnames.join(", "),
                    c.server_until
                ),
            );
            self.print(
                false,
                &format!(
                    "PCs must trust the CA \"{}\", SHA-256 {}, valid until {}",
                    c.ca_name, c.ca_fingerprint, c.ca_until
                ),
            );
        }
    }

    fn certs(&self) -> Option<tls::CertInfo> {
        tls::cert_info(self.facts.get()?.tls_dir.as_deref()?)
    }

    fn seen(&self) -> MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn print(&self, problem: bool, line: &str) {
        // A name a client sent must not be able to fake a log line.
        let clean: String = line
            .chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect();
        (self.out)(problem, &clean);
    }

    /// Prints a problem and its fix; a repeat only as a count now and then.
    fn problem_at(&self, now: Instant, ip: IpAddr, who: &str, what: &str, fix: &str) {
        if self.level() < Level::Problems {
            return;
        }
        let again = {
            let mut seen = self.seen();
            if seen.problems.len() >= MAX_REMEMBERED {
                seen.problems.clear();
            }
            match seen.problems.get_mut(&(ip, what.to_string())) {
                Some(r) if now.saturating_duration_since(r.printed) < REPEAT => {
                    r.missed += 1;
                    return;
                }
                Some(r) => {
                    r.printed = now;
                    std::mem::take(&mut r.missed) + 1
                }
                None => {
                    let first = Repeat {
                        printed: now,
                        missed: 0,
                    };
                    seen.problems.insert((ip, what.to_string()), first);
                    0
                }
            }
        };
        if again > 0 {
            let times = if again == 1 {
                "once"
            } else {
                &format!("{again} times")
            };
            self.print(true, &format!("[{who}] PROBLEM, {times} more: {what}"));
            return;
        }
        self.print(true, &format!("[{who}] PROBLEM: {what}"));
        if !fix.is_empty() {
            self.print(true, &format!("[{who}]   Fix: {fix}"));
        }
    }

    fn step(&self, who: &str, what: &str) {
        if self.level() >= Level::Steps {
            self.print(false, &format!("[{who}] {what}"));
        }
    }

    /// Remembers that a request from `ip` came through TLS, and whether the
    /// sign-in window or OrcaSlicer itself sent it.
    fn got_through(&self, ip: IpAddr, path: &str) {
        let mut seen = self.seen();
        let set = if path.starts_with("/api/v1/") || path.starts_with("/auth/v1/") {
            &mut seen.slicer
        } else if ["/orcaslicer-login", "/auth/handoff", "/app/", "/web/"]
            .iter()
            .any(|p| path.starts_with(p))
        {
            &mut seen.window
        } else {
            return;
        };
        if set.len() >= MAX_REMEMBERED {
            set.clear();
        }
        set.insert(ip);
    }

    /// What is wrong with the host name a client asked for, if anything.
    fn wrong_name(&self, name: Option<&str>) -> Option<(String, String)> {
        let (name, names) = (name?, &self.facts.get()?.hostnames);
        if names
            .iter()
            .any(|h| h.trim_end_matches('.').eq_ignore_ascii_case(name))
        {
            return None;
        }
        Some((
            format!(
                "this PC used the name {name}, but the certificate is only for {}. OrcaSlicer \
                 refuses that",
                names.join(", ")
            ),
            format!(
                "Add {name} to LOC_HOSTNAMES and re-create the container, or use one of the \
                 names above in OrcaSlicer.conf."
            ),
        ))
    }

    /// A TLS handshake went through. Some clients (OrcaSlicer's among them)
    /// only compare the host name afterwards and then just hang up, so a name
    /// the certificate does not cover is reported here as well.
    pub fn handshake_done(&self, ip: IpAddr, name: Option<&str>) {
        if self.level() > Level::Off
            && let Some((what, fix)) = self.wrong_name(name)
        {
            self.problem_at(Instant::now(), ip, &ip.to_string(), &what, &fix);
        }
    }

    /// Explains a TLS handshake that failed. `name` is the host name the
    /// client asked for, which it only sends when it is not an IP address.
    pub fn handshake_failed(&self, ip: IpAddr, name: Option<&str>, e: &std::io::Error) {
        if self.level() == Level::Off {
            return;
        }
        let who = ip.to_string();
        let problem = |what: &str, fix: &str| self.problem_at(Instant::now(), ip, &who, what, fix);
        let tls = e
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<TlsError>());
        match tls {
            Some(TlsError::AlertReceived(
                Alert::UnknownCA
                | Alert::CertificateUnknown
                | Alert::BadCertificate
                | Alert::UnsupportedCertificate
                | Alert::DecryptError
                | Alert::AccessDenied,
            )) => {
                let unknown_ca = matches!(tls, Some(TlsError::AlertReceived(Alert::UnknownCA)));
                let (what, fix) = self.refused_certificate(ip, name, unknown_ca);
                problem(&what, &fix);
            }
            Some(TlsError::AlertReceived(Alert::CertificateExpired)) => {
                let until = self
                    .certs()
                    .map(|c| format!(" (it is valid until {})", c.server_until))
                    .unwrap_or_default();
                problem(
                    &format!("this PC says the server's certificate is out of date{until}"),
                    "Check the date and time on the PC, then on the server.",
                );
            }
            Some(TlsError::InvalidMessage(_)) => problem(
                "this PC sent something other than HTTPS to the HTTPS port",
                "The addresses in OrcaSlicer.conf must start with https://, not http://.",
            ),
            Some(
                TlsError::PeerIncompatible(_) | TlsError::AlertReceived(Alert::ProtocolVersion),
            ) => problem(
                "this PC and the server have no encryption method in common",
                "The server needs TLS 1.2 or newer: update the program or the system on the PC.",
            ),
            Some(other) => problem(&format!("the secure connection failed: {other}"), ""),
            None if is_health_check(ip, e) => {}
            None => self.step(
                &who,
                if e.kind() == ErrorKind::TimedOut {
                    "opened a connection and then sent nothing (harmless unless OrcaSlicer fails \
                     on this PC)"
                } else {
                    "hung up before the secure connection was ready, without giving a reason \
                     (browsers do this now and then; if OrcaSlicer fails on this PC, check that \
                     the PC trusts the server's CA)"
                },
            ),
        }
    }

    /// Why a PC refused the certificate, as far as the server can tell, and
    /// what to do about it.
    /// `unknown_ca`: the PC said it is the CA it does not know, not just that
    /// something about the certificate is wrong.
    fn refused_certificate(
        &self,
        ip: IpAddr,
        name: Option<&str>,
        unknown_ca: bool,
    ) -> (String, String) {
        if let Some(wrong) = self.wrong_name(name) {
            return wrong;
        }
        let names: &[String] = self.facts.get().map_or(&[], |f| &f.hostnames);
        let right_one = self
            .certs()
            .map(|c| {
                format!(
                    " The right one is called \"{}\", SHA-256 {}.",
                    c.ca_name, c.ca_fingerprint
                )
            })
            .unwrap_or_default();
        let (window, slicer) = {
            let seen = self.seen();
            (seen.window.contains(&ip), seen.slicer.contains(&ip))
        };
        match (window, slicer) {
            (true, false) => (
                "OrcaSlicer itself does not trust this server's certificate, although its \
                 sign-in window does. Signing in starts to work, but then syncing and plugins \
                 fail"
                    .into(),
                format!(
                    "OrcaSlicer reads another list of trusted certificates than the window. \
                     macOS: ca.crt must also be in /etc/ssl/cert.pem (a macOS update can undo \
                     that). Linux with Flathub: it must be in the file SSL_CERT_FILE names. See \
                     steps 2 and 3 of docs/setup.md, then restart OrcaSlicer.{right_one}"
                ),
            ),
            (_, true) => (
                "a program on this PC does not trust this server's certificate, although \
                 OrcaSlicer's own connection does"
                    .into(),
                format!(
                    "If the sign-in window is blank, install ca.crt for the whole system (step 2 \
                     of docs/setup.md).{right_one}"
                ),
            ),
            (false, false) => (
                "this PC does not trust this server's certificate. Its CA was never installed \
                 there, or the PC still has the one from before the server made a new CA (the \
                 server cannot tell which)"
                    .into(),
                {
                    let address = if unknown_ca {
                        String::new()
                    } else {
                        format!(
                            " If the PC already has exactly that one, the address it uses may be \
                             missing from LOC_HOSTNAMES ({}).",
                            names.join(", ")
                        )
                    };
                    format!(
                        "Install ca.crt on the PC again (step 2 of docs/setup.md) and restart \
                         OrcaSlicer. macOS needs it in the keychain and in /etc/ssl/cert.pem (a \
                         macOS update can undo the second), Linux with Flathub in the file \
                         SSL_CERT_FILE names (step 3).{right_one}{address}"
                    )
                },
            ),
        }
    }
}

/// Whether a failed handshake was only the container's own health check,
/// which opens the port from inside the container and hangs up.
pub fn is_health_check(ip: IpAddr, e: &std::io::Error) -> bool {
    ip.is_loopback() && e.kind() == ErrorKind::UnexpectedEof
}

/// Follows the level an admin set with `localorcacloud debug`.
pub async fn watch(reporter: Arc<Reporter>, db: Db) {
    let mut every = tokio::time::interval(POLL);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        let db = db.clone();
        if let Ok(Ok(level)) = tokio::task::spawn_blocking(move || settings::debug_level(&db)).await
        {
            reporter.set_level(level);
        }
    }
}

struct Inner {
    reporter: Arc<Reporter>,
    ip: IpAddr,
    /// Printed instead of the address for work no PC asked for.
    label: Option<&'static str>,
    user: OnceLock<String>,
    /// Something was said about this request, so no general line is needed.
    spoke: AtomicBool,
}

/// The request (or background job) the current task works on.
#[derive(Clone)]
pub struct Context(Arc<Inner>);

tokio::task_local! {
    static CONTEXT: Context;
}

impl Context {
    fn new(reporter: Arc<Reporter>, ip: IpAddr, label: Option<&'static str>) -> Context {
        Context(Arc::new(Inner {
            reporter,
            ip,
            label,
            user: OnceLock::new(),
            spoke: AtomicBool::new(false),
        }))
    }

    /// For work the server does by itself, shown as `[label]`.
    pub fn background(reporter: Arc<Reporter>, label: &'static str) -> Context {
        Context::new(reporter, IpAddr::from([0, 0, 0, 0]), Some(label))
    }

    fn who(&self) -> String {
        let who = match self.0.label {
            Some(label) => label.to_string(),
            None => self.0.ip.to_string(),
        };
        match self.0.user.get() {
            Some(user) => format!("{who} {user}"),
            None => who,
        }
    }
}

/// The current context, to hand to a task of its own.
pub fn current() -> Option<Context> {
    CONTEXT.try_with(Clone::clone).ok()
}

/// Runs `f` in `context`.
pub async fn within<F: Future>(context: Option<Context>, f: F) -> F::Output {
    match context {
        Some(c) => CONTEXT.scope(c, f).await,
        None => f.await,
    }
}

fn with(level: Level, f: impl FnOnce(&Context)) {
    let _ = CONTEXT.try_with(|c| {
        c.0.spoke.store(true, Ordering::Relaxed);
        if c.0.reporter.level() >= level {
            f(c);
        }
    });
}

/// Whether debug mode is on, for lookups only it needs.
pub fn on() -> bool {
    CONTEXT
        .try_with(|c| c.0.reporter.level() > Level::Off)
        .unwrap_or(false)
}

/// Something went wrong for the PC of this request (level 1). `fix` may be
/// empty.
pub fn problem(what: impl FnOnce() -> String, fix: &str) {
    with(Level::Problems, |c| {
        c.0.reporter
            .problem_at(Instant::now(), c.0.ip, &c.who(), &what(), fix)
    });
}

/// Something the PC of this request did (level 2).
pub fn step(what: impl FnOnce() -> String) {
    with(Level::Steps, |c| c.0.reporter.step(&c.who(), &what()));
}

/// Whose request this is, once known.
pub fn user(username: &str) {
    let _ = CONTEXT.try_with(|c| c.0.user.set(username.to_string()));
}

/// The query as it may be printed: values only for the keys in `SAFE_QUERY`.
fn safe_query(query: &str) -> String {
    query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let key = part.split('=').next().unwrap_or_default();
            if SAFE_QUERY.contains(&key) {
                part.to_string()
            } else {
                format!("{key}=(hidden)")
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// The reason in one of this server's own JSON error answers, with the answer
/// given back unread.
async fn reason(resp: Response) -> (Response, Option<String>) {
    let small = resp
        .body()
        .size_hint()
        .upper()
        .is_some_and(|n| n <= MAX_ERROR_BODY);
    if !small {
        return (resp, None);
    }
    let (parts, body) = resp.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, MAX_ERROR_BODY as usize).await else {
        return (Response::from_parts(parts, Body::empty()), None);
    };
    let why = serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|v| {
            ["message", "error_description", "error"]
                .iter()
                .find_map(|k| v.get(k)?.as_str().map(str::to_string))
        });
    (Response::from_parts(parts, Body::from(bytes)), why)
}

/// The size of a body, when it is known beforehand.
fn bytes(body: &Body) -> String {
    match body.size_hint().exact() {
        Some(n) => n.to_string(),
        None => "an unknown number of".into(),
    }
}

/// What a refused request means when its handler did not say.
fn general(status: StatusCode) -> &'static str {
    match status {
        StatusCode::PAYLOAD_TOO_LARGE => "it was larger than this server accepts",
        StatusCode::TOO_MANY_REQUESTS => "there were too many attempts, wait a minute",
        StatusCode::UNAUTHORIZED => "it was not signed in",
        StatusCode::NOT_FOUND => "there is no such thing here",
        s if s.is_server_error() => "the server failed, see the ERROR line above",
        _ => "the server did not accept it",
    }
}

/// Middleware that gives the handlers their context, reports a refusal no
/// handler explained, and at level 3 every request.
pub async fn observe(State(reporter): State<Arc<Reporter>>, req: Request, next: Next) -> Response {
    if reporter.level() == Level::Off {
        return next.run(req).await;
    }
    let ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::from([0, 0, 0, 0]), |c| c.0.ip());
    // The token of a link to a built plugin is enough to download the file.
    let path = crate::server::log_path(req.uri().path()).to_string();
    let method = req.method().clone();
    let details = (reporter.level() == Level::Everything).then(|| {
        let text = |name| {
            req.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(|v| v.chars().take(120).collect::<String>())
        };
        (
            req.uri().query().map(safe_query).filter(|q| !q.is_empty()),
            req.version(),
            bytes(req.body()),
            text(header::USER_AGENT).unwrap_or_else(|| "unknown".into()),
        )
    });
    let start = Instant::now();
    let context = Context::new(reporter.clone(), ip, None);
    let mut resp = CONTEXT.scope(context.clone(), next.run(req)).await;
    reporter.got_through(ip, &path);
    let status = resp.status();
    let failed = status.is_client_error() || status.is_server_error();
    if failed && !context.0.spoke.load(Ordering::Relaxed) && path != "/favicon.ico" {
        let why;
        (resp, why) = reason(resp).await;
        let why = why.unwrap_or_else(|| general(status).to_string());
        let what = format!(
            "{method} {path} was refused with {}: {why}",
            status.as_u16()
        );
        reporter.problem_at(Instant::now(), ip, &context.who(), &what, "");
    }
    if let Some((query, version, received, client)) = details {
        let query = query.map(|q| format!("?{q}")).unwrap_or_default();
        let sent = bytes(resp.body());
        reporter.print(
            false,
            &format!(
                "[{}] {method} {path}{query} {version:?} -> {} in {} ms, received {received} \
                 bytes, sent {sent} bytes, client \"{client}\"",
                context.who(),
                status.as_u16(),
                start.elapsed().as_millis(),
            ),
        );
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    const PC: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 30));

    fn reporter(level: Level) -> (Arc<Reporter>, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = lines.clone();
        let r = Reporter::new(move |_, line| sink.lock().unwrap().push(line.to_string()));
        r.set_facts(Facts {
            hostnames: vec!["orca.lan".into(), "192.0.2.1".into()],
            ..Facts::default()
        });
        r.set_level(level);
        lines.lock().unwrap().clear();
        (Arc::new(r), lines)
    }

    fn taken(lines: &Mutex<Vec<String>>) -> String {
        std::mem::take(&mut *lines.lock().unwrap()).join("\n")
    }

    fn alert(a: Alert) -> io::Error {
        io::Error::new(ErrorKind::InvalidData, TlsError::AlertReceived(a))
    }

    #[test]
    fn levels_parse_and_print_back() {
        for (text, level) in [
            ("off", Level::Off),
            ("0", Level::Off),
            (" 1 ", Level::Problems),
            ("2", Level::Steps),
            ("3", Level::Everything),
        ] {
            assert_eq!(Level::parse(text), Some(level));
            assert_eq!(Level::parse(level.as_str()), Some(level));
            assert_eq!(Level::from_u8(level as u8), level);
        }
        for bad in ["", "4", "on", "-1"] {
            assert_eq!(Level::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn switching_is_announced_once() {
        let (r, lines) = reporter(Level::Off);
        r.set_level(Level::Steps);
        let on = taken(&lines);
        assert!(on.contains("NOW RUNNING IN DEBUG MODE (level 2"), "{on}");
        r.set_level(Level::Steps);
        assert_eq!(taken(&lines), "");
        r.set_level(Level::Off);
        assert!(taken(&lines).contains("DEBUG MODE IS OFF"));
    }

    #[test]
    fn untrusted_certificate_is_explained_by_what_worked_before() {
        let (r, lines) = reporter(Level::Problems);
        for a in [Alert::UnknownCA, Alert::CertificateUnknown] {
            r.set_level(Level::Off);
            r.set_level(Level::Problems);
            taken(&lines);
            r.handshake_failed(PC, None, &alert(a));
            let never = taken(&lines);
            assert!(
                never.contains("[192.0.2.30] PROBLEM: this PC does not trust"),
                "{never}"
            );
            assert!(never.contains("Fix: Install ca.crt"), "{never}");
            // macOS and Flathub need it in a second place, whether or not the
            // sign-in window was opened.
            assert!(never.contains("/etc/ssl/cert.pem"), "{never}");
            assert!(never.contains("SSL_CERT_FILE"), "{never}");
            // `UnknownCA` is about the CA alone, never about the address.
            let address = never.contains("LOC_HOSTNAMES");
            assert_eq!(address, a != Alert::UnknownCA, "{never}");
        }

        r.got_through(PC, "/orcaslicer-login");
        r.handshake_failed(PC, None, &alert(Alert::UnknownCA));
        let window = taken(&lines);
        assert!(
            window.contains("although its sign-in window does"),
            "{window}"
        );
        assert!(window.contains("/etc/ssl/cert.pem"), "{window}");

        r.got_through(PC, "/api/v1/health");
        r.handshake_failed(PC, None, &alert(Alert::UnknownCA));
        let slicer = taken(&lines);
        assert!(
            slicer.contains("OrcaSlicer's own connection does"),
            "{slicer}"
        );

        // Another PC is judged by what it did itself.
        let other = IpAddr::from([192, 0, 2, 31]);
        r.handshake_failed(other, None, &alert(Alert::UnknownCA));
        assert!(taken(&lines).contains("this PC does not trust"));
    }

    #[test]
    fn name_missing_from_the_certificate_is_named() {
        let (r, lines) = reporter(Level::Problems);
        r.handshake_failed(PC, Some("nas.lan"), &alert(Alert::BadCertificate));
        let got = taken(&lines);
        assert!(got.contains("used the name nas.lan"), "{got}");
        assert!(got.contains("Add nas.lan to LOC_HOSTNAMES"), "{got}");
        r.set_level(Level::Steps);
        taken(&lines);
        r.handshake_done(PC, Some("nas.lan"));
        assert!(taken(&lines).contains("used the name nas.lan"));
        r.handshake_done(PC, Some("orca.lan"));
        r.handshake_done(PC, None);
        assert_eq!(taken(&lines), "");
        r.handshake_failed(PC, Some("ORCA.lan"), &alert(Alert::UnknownCA));
        assert!(taken(&lines).contains("this PC does not trust"));
    }

    #[test]
    fn other_handshake_failures() {
        let (r, lines) = reporter(Level::Problems);
        let http = TlsError::InvalidMessage(rustls::InvalidMessage::InvalidContentType);
        r.handshake_failed(PC, None, &io::Error::new(ErrorKind::InvalidData, http));
        assert!(taken(&lines).contains("must start with https://"));
        r.handshake_failed(PC, None, &alert(Alert::CertificateExpired));
        assert!(taken(&lines).contains("Check the date and time"));

        // A bare hang-up proves nothing, so it is only a step.
        let eof = || io::Error::new(ErrorKind::UnexpectedEof, "tls handshake eof");
        r.handshake_failed(PC, None, &eof());
        assert_eq!(taken(&lines), "");
        r.set_level(Level::Steps);
        taken(&lines);
        r.handshake_failed(PC, None, &eof());
        assert!(taken(&lines).contains("hung up"));
        // The health check does that every 30 seconds.
        r.handshake_failed(IpAddr::from([127, 0, 0, 1]), None, &eof());
        assert_eq!(taken(&lines), "");
    }

    #[test]
    fn repeats_are_counted_not_printed() {
        let (r, lines) = reporter(Level::Problems);
        let t = Instant::now();
        let say = |after_s| {
            let now = t + Duration::from_secs(after_s);
            r.problem_at(now, PC, "pc", "it broke", "mend it");
            taken(&lines)
        };
        assert_eq!(say(0), "[pc] PROBLEM: it broke\n[pc]   Fix: mend it");
        assert_eq!(say(1), "");
        assert_eq!(say(2), "");
        assert_eq!(say(11), "[pc] PROBLEM, 3 times more: it broke");
        assert_eq!(say(30), "[pc] PROBLEM, once more: it broke");
    }

    #[test]
    fn a_client_cannot_fake_a_line() {
        let (r, lines) = reporter(Level::Steps);
        r.step("pc", "saved \"a\nERROR b\x1b[31m\"");
        assert_eq!(taken(&lines), "[pc] saved \"a?ERROR b?[31m\"");
    }

    #[test]
    fn only_harmless_query_values_are_shown() {
        assert_eq!(
            safe_query("grant_type=pkce&code=s3cret&cursor=12&token"),
            "grant_type=pkce&code=(hidden)&cursor=12&token=(hidden)"
        );
        assert_eq!(safe_query(""), "");
    }

    #[tokio::test]
    async fn refusals_nobody_explained_are_reported_and_passed_on() {
        use axum::{Json, Router, middleware::from_fn_with_state, routing::get};
        use http_body_util::BodyExt;
        use tower::ServiceExt;

        let (r, lines) = reporter(Level::Problems);
        let app = Router::new()
            .route(
                "/bare",
                get(|| async {
                    let body = Json(serde_json::json!({"error": "wrong_password"}));
                    (StatusCode::FORBIDDEN, body)
                }),
            )
            .route(
                "/told",
                get(|| async {
                    user("teal");
                    problem(|| "the pond is dry".into(), "Add water.");
                    StatusCode::NOT_FOUND
                }),
            )
            .layer(from_fn_with_state(r.clone(), observe));
        let get = |path: &str| {
            let req = Request::get(path)
                .extension(ConnectInfo(SocketAddr::from((PC, 4000))))
                .body(Body::empty())
                .unwrap();
            app.clone().oneshot(req)
        };

        let resp = get("/bare").await.unwrap();
        assert_eq!(resp.status(), 403);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], br#"{"error":"wrong_password"}"#);
        assert_eq!(
            taken(&lines),
            "[192.0.2.30] PROBLEM: GET /bare was refused with 403: wrong_password"
        );
        get("/told").await.unwrap();
        assert_eq!(
            taken(&lines),
            "[192.0.2.30 teal] PROBLEM: the pond is dry\n[192.0.2.30 teal]   Fix: Add water."
        );

        r.set_level(Level::Off);
        taken(&lines);
        get("/bare").await.unwrap();
        get("/told").await.unwrap();
        assert_eq!(taken(&lines), "");
    }
}

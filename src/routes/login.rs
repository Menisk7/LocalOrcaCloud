//! The in-app sign-in / create-account page and its JSON API.
//!
//! Orca's Login button opens `/orcaslicer-login` in a WebView; the page hands
//! Orca a one-time PKCE code, which Orca redeems at `/auth/v1/token`.

use crate::{
    accounts::{self, AccountError},
    app::{AppState, blocking, internal_error},
    debug, tokens, twostep,
};
use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Mutex, MutexGuard, PoisonError},
};
use tokio::sync::Semaphore;

const BODY_LIMIT: usize = 16 * 1024;
/// Failed sign-ins per (client IP, lower-cased username) per window.
const MAX_FAILURES: usize = 10;
/// Failed sign-ins per client IP, across usernames, per window.
const MAX_IP_FAILURES: usize = 30;
const WINDOW_MS: i64 = 60_000;
/// Passkey sign-ins and registrations started per client IP per window.
const MAX_BEGINS: usize = 30;
/// Sign-up attempts per client IP per signup window.
const MAX_SIGNUPS: usize = 10;
const SIGNUP_WINDOW_MS: i64 = 600_000;
const SWEEP_THRESHOLD: usize = 1024;
const CSP: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'";
const PAGE: &str = include_str!("../assets/login.html");

/// Argon2 costs ~19 MiB per hash: bound how many run at once so a burst of
/// sign-ins / sign-ups cannot exhaust memory.
pub(crate) static HASH_PERMITS: Semaphore = Semaphore::const_new(4);

/// Timestamps of recent events per key within a rolling window.
struct Recent {
    window_ms: i64,
    hits: Mutex<HashMap<String, Vec<i64>>>,
}

impl Recent {
    fn new(window_ms: i64) -> Self {
        Recent {
            window_ms,
            hits: Mutex::default(),
        }
    }

    fn map(&self) -> MutexGuard<'_, HashMap<String, Vec<i64>>> {
        self.hits.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Forgets the keys without recent events once there are many of them.
    fn sweep(map: &mut HashMap<String, Vec<i64>>, cutoff: i64) {
        if map.len() > SWEEP_THRESHOLD {
            map.retain(|_, v| v.iter().any(|t| *t > cutoff));
        }
    }

    /// Number of events for `key` inside the window ending at `now_ms`.
    fn count(&self, key: &str, now_ms: i64) -> usize {
        let cutoff = now_ms - self.window_ms;
        let mut map = self.map();
        Self::sweep(&mut map, cutoff);
        match map.get_mut(key) {
            Some(v) => {
                v.retain(|t| *t > cutoff);
                let n = v.len();
                if n == 0 {
                    map.remove(key);
                }
                n
            }
            None => 0,
        }
    }

    fn record(&self, key: &str, now_ms: i64) {
        self.map().entry(key.to_string()).or_default().push(now_ms);
    }

    /// Records an event for `key` unless it already has `max` inside the
    /// window; the count and the record happen under one lock.
    fn admit(&self, key: &str, now_ms: i64, max: usize) -> bool {
        let cutoff = now_ms - self.window_ms;
        let mut map = self.map();
        Self::sweep(&mut map, cutoff);
        let v = map.entry(key.to_string()).or_default();
        v.retain(|t| *t > cutoff);
        if v.len() >= max {
            return false;
        }
        v.push(now_ms);
        true
    }

    /// Removes one event previously recorded at exactly `now_ms`.
    fn forget(&self, key: &str, now_ms: i64) {
        let mut map = self.map();
        if let Some(v) = map.get_mut(key) {
            if let Some(i) = v.iter().position(|t| *t == now_ms) {
                v.swap_remove(i);
            }
            if v.is_empty() {
                map.remove(key);
            }
        }
    }
}

/// In-memory limits: failed sign-ins per (IP, username) and per IP within
/// 60 s, started passkey steps per IP within 60 s, and sign-up attempts per IP
/// within 10 min. A sign-in is not recorded when it succeeds, nor when its
/// password was right and only the two-step code is still missing; a wrong
/// code is a failed sign-in.
pub struct Limiter {
    failures: Recent,
    signups: Recent,
    begins: Recent,
}

impl Default for Limiter {
    fn default() -> Self {
        Limiter {
            failures: Recent::new(WINDOW_MS),
            signups: Recent::new(SIGNUP_WINDOW_MS),
            begins: Recent::new(WINDOW_MS),
        }
    }
}

/// Waits for a hash permit, then runs `f` on the blocking pool with the permit
/// moved into the task: if the caller's future is dropped (client disconnect)
/// the permit stays held until the hash really finishes.
pub(crate) async fn hash_blocking<T, F>(sem: &'static Semaphore, f: F) -> Result<T, Response>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let Ok(permit) = sem.acquire().await else {
        return Err(internal_error());
    };
    blocking(move || {
        let _permit = permit;
        f()
    })
    .await
}

/// Sign-in attempt: the failure is recorded before hashing so an aborted
/// request still counts, and undone when the sign-in went through or when the
/// password was right and the request only lacks its two-step code
/// (`TotpRequired`). A wrong code, or one given while codes are locked, stays
/// recorded.
async fn limited_signin<T, F>(
    limiter: &Limiter,
    sem: &'static Semaphore,
    (ip, username): (&str, &str),
    now: i64,
    f: F,
) -> Result<Result<T, AccountError>, Response>
where
    F: FnOnce() -> Result<T, AccountError> + Send + 'static,
    T: Send + 'static,
{
    limiter.record_failure(ip, username, now);
    let result = hash_blocking(sem, f).await;
    if matches!(result, Ok(Ok(_) | Err(AccountError::TotpRequired))) {
        limiter.forgive(ip, username, now);
    }
    result
}

fn ip_key(ip: &str) -> String {
    format!("ip|{ip}")
}

fn user_key(ip: &str, username: &str) -> String {
    format!("user|{ip}|{}", username.to_ascii_lowercase())
}

impl Limiter {
    fn signin_blocked(&self, ip: &str, username: &str, now_ms: i64) -> bool {
        self.failures.count(&user_key(ip, username), now_ms) >= MAX_FAILURES
            || self.failures.count(&ip_key(ip), now_ms) >= MAX_IP_FAILURES
    }

    fn record_failure(&self, ip: &str, username: &str, now_ms: i64) {
        self.failures.record(&user_key(ip, username), now_ms);
        self.failures.record(&ip_key(ip), now_ms);
    }

    /// Undoes one `record_failure` made at `now_ms` (the attempt succeeded, or
    /// its password was right and it still needs its two-step code).
    fn forgive(&self, ip: &str, username: &str, now_ms: i64) {
        self.failures.forget(&user_key(ip, username), now_ms);
        self.failures.forget(&ip_key(ip), now_ms);
    }

    /// Counts this sign-up attempt; false when the IP is over its limit.
    fn allow_signup(&self, ip: &str, now_ms: i64) -> bool {
        if self.signups.count(ip, now_ms) >= MAX_SIGNUPS {
            return false;
        }
        self.signups.record(ip, now_ms);
        true
    }

    /// Counts a pane password attempt before it is checked; false when the
    /// account is already over its limit (nothing is recorded then). The
    /// limit is shared by every pane call that asks for the account password.
    pub fn pane_admit(&self, user_id: &str, now_ms: i64) -> bool {
        self.failures
            .admit(&format!("pane|{user_id}"), now_ms, MAX_FAILURES)
    }

    /// Undoes one `pane_admit` made at `now_ms` (the password was right).
    pub fn pane_forgive(&self, user_id: &str, now_ms: i64) {
        self.failures.forget(&format!("pane|{user_id}"), now_ms);
    }

    /// Counts the start of a passkey sign-in or registration; false when the
    /// IP is over its limit.
    pub fn begin_admit(&self, ip: &str, now_ms: i64) -> bool {
        self.begins.admit(ip, now_ms, MAX_BEGINS)
    }

    /// Counts a passkey sign-in as failed for its IP before it is checked;
    /// false when the IP is already over the limit it shares with the
    /// password sign-ins.
    pub fn passkey_admit(&self, ip: &str, now_ms: i64) -> bool {
        self.failures.admit(&ip_key(ip), now_ms, MAX_IP_FAILURES)
    }

    /// Undoes one `passkey_admit` made at `now_ms` (the sign-in succeeded).
    pub fn passkey_forgive(&self, ip: &str, now_ms: i64) {
        self.failures.forget(&ip_key(ip), now_ms);
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/orcaslicer-login", get(page))
        .route("/orcaslicer-login/api/config", get(config))
        .route("/orcaslicer-login/api/signin", post(signin))
        .route("/orcaslicer-login/api/signup", post(signup))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
}

async fn page() -> Response {
    debug::step(|| "opened the sign-in window".into());
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CONTENT_SECURITY_POLICY, CSP),
            (header::CACHE_CONTROL, "no-store"),
        ],
        PAGE,
    )
        .into_response()
}

async fn registration_open(state: &AppState) -> Result<bool, Response> {
    let (db, default) = (state.db.clone(), state.registration_open);
    blocking(move || crate::settings::registration_open(&db, default)).await
}

async fn config(State(state): State<AppState>) -> Response {
    match registration_open(&state).await {
        Ok(open) => {
            let mut config = json!({
                "registration_open": open && state.password_login,
                "password_login": state.password_login,
                "oidc": state.oidc.as_ref().map(|o| o.name()),
            });
            // Left out while passkeys are off.
            if let Some(p) = &state.passkeys {
                config["passkeys"] = json!(p.origin());
            }
            Json(config).into_response()
        }
        Err(r) => r,
    }
}

fn password_login_off() -> Response {
    error(StatusCode::FORBIDDEN, "password_login_disabled")
}

#[derive(Deserialize)]
struct SigninBody {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    code_challenge: String,
    #[serde(default)]
    code_challenge_method: String,
    #[serde(default)]
    totp: String,
}

#[derive(Deserialize)]
struct SignupBody {
    #[serde(default)]
    username: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    code_challenge: String,
    #[serde(default)]
    code_challenge_method: String,
}

fn error(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({"error": code}))).into_response()
}

/// A 43-char base64url SHA-256, as an S256 PKCE challenge must be.
pub(crate) fn valid_challenge(challenge: &str) -> bool {
    challenge.len() == 43
        && challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Method must be S256 and the challenge a 43-char base64url SHA-256.
fn check_challenge(method: &str, challenge: &str) -> Result<(), Response> {
    if method != "S256" {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "unsupported_challenge_method",
        ));
    }
    if valid_challenge(challenge) {
        Ok(())
    } else {
        Err(error(StatusCode::BAD_REQUEST, "invalid_code_challenge"))
    }
}

pub(crate) fn too_many() -> Response {
    debug::problem(
        || "too many sign-in or sign-up attempts from this address".into(),
        "Wait a minute (10 minutes for sign-ups) and try again.",
    );
    error(StatusCode::TOO_MANY_REQUESTS, "too_many_attempts")
}

fn code_error(_: tokens::TokenError) -> AccountError {
    AccountError::Internal(anyhow::anyhow!("storing auth code failed"))
}

fn code_response(code: String) -> Response {
    Json(json!({"code": code})).into_response()
}

pub(crate) fn client_ip(req: &Request) -> String {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_string())
        .unwrap_or_default()
}

/// The JSON body of `req`, of at most `limit` bytes.
pub(crate) async fn read_json<T: serde::de::DeserializeOwned>(
    req: Request,
    limit: usize,
) -> Result<T, Response> {
    let bytes = axum::body::to_bytes(req.into_body(), limit)
        .await
        .map_err(|_| error(StatusCode::PAYLOAD_TOO_LARGE, "too_large"))?;
    serde_json::from_slice(&bytes).map_err(|_| error(StatusCode::BAD_REQUEST, "bad_request"))
}

async fn signin(State(state): State<AppState>, req: Request) -> Response {
    if !state.password_login {
        return password_login_off();
    }
    let ip = client_ip(&req);
    let body: SigninBody = match read_json(req, BODY_LIMIT).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    if let Err(r) = check_challenge(&body.code_challenge_method, &body.code_challenge) {
        return r;
    }
    let now = (state.clock)();
    if state.login_limiter.signin_blocked(&ip, &body.username, now) {
        return too_many();
    }
    let username = body.username.clone();
    let db = state.db.clone();
    let challenge = body.code_challenge;
    let mfa_key = state.mfa_key.clone();
    let result = limited_signin(
        &state.login_limiter,
        &HASH_PERMITS,
        (&ip, &username),
        now,
        move || {
            let login = accounts::verify_login(&db, &body.username, &body.password)?;
            let user = &login.user;
            if twostep::is_enabled(&db, &user.id)? {
                if body.totp.trim().is_empty() {
                    return Err(AccountError::TotpRequired);
                }
                twostep::check_code(&db, &mfa_key, now, &user.id, &body.totp).map_err(
                    |e| match e {
                        twostep::CodeError::Locked => AccountError::TotpLocked,
                        twostep::CodeError::Internal => {
                            AccountError::Internal(anyhow::anyhow!("checking two-step code failed"))
                        }
                        // `NotSetUp`: two-step verification was turned off
                        // since it was looked up a moment ago. `AlreadyEnabled`
                        // is only an answer to confirming a setup.
                        twostep::CodeError::Wrong
                        | twostep::CodeError::NotSetUp
                        | twostep::CodeError::AlreadyEnabled => AccountError::BadTotp,
                    },
                )?;
            }
            // No code when the password was replaced since it was checked
            // above: to the client that is a wrong password.
            tokens::issue_auth_code_for(&db, now, &login, &challenge)
                .map_err(code_error)?
                .ok_or(AccountError::BadCredentials)
        },
    )
    .await;
    match result {
        Err(r) => r,
        Ok(Ok(code)) => {
            debug::user(&username.to_ascii_lowercase());
            debug::step(|| {
                "the password is right; OrcaSlicer itself should now finish signing in".into()
            });
            code_response(code)
        }
        Ok(Err(AccountError::Internal(e))) => {
            tracing::error!("sign-in failed: {e}");
            internal_error()
        }
        Ok(Err(AccountError::TotpRequired)) => {
            debug::step(|| "the password is right; asking for the two-step code".into());
            error(StatusCode::UNAUTHORIZED, "totp_required")
        }
        Ok(Err(AccountError::BadTotp)) => {
            debug::problem(
                || "the two-step code was wrong".into(),
                "Use a fresh code. If every code is wrong, compare the clock of the phone and \
                 the server.",
            );
            error(StatusCode::UNAUTHORIZED, "bad_totp")
        }
        Ok(Err(AccountError::TotpLocked)) => {
            debug::problem(
                || "two-step codes are locked after too many wrong ones".into(),
                "Wait a few minutes and try again.",
            );
            error(StatusCode::TOO_MANY_REQUESTS, "totp_locked")
        }
        Ok(Err(_)) => {
            // Without the name: people do type their password into that field.
            debug::problem(
                || "signing in failed: wrong username or password".into(),
                "An admin can set a new password: docker exec localorcacloud /localorcacloud \
                 admin reset-password <username>",
            );
            error(StatusCode::UNAUTHORIZED, "bad_credentials")
        }
    }
}

async fn signup(State(state): State<AppState>, req: Request) -> Response {
    if !state.password_login {
        return password_login_off();
    }
    let ip = client_ip(&req);
    let body: SignupBody = match read_json(req, BODY_LIMIT).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    match registration_open(&state).await {
        Ok(true) => {}
        Ok(false) => {
            debug::problem(
                || "tried to create an account, but sign-ups are closed".into(),
                "Open them with: docker exec localorcacloud /localorcacloud admin open-signup",
            );
            return error(StatusCode::FORBIDDEN, "registration_closed");
        }
        Err(r) => return r,
    }
    if let Err(r) = check_challenge(&body.code_challenge_method, &body.code_challenge) {
        return r;
    }
    let now = (state.clock)();
    if !state.login_limiter.allow_signup(&ip, now) {
        return too_many();
    }
    let db = state.db.clone();
    let result = hash_blocking(&HASH_PERMITS, move || {
        let display = if body.display_name.trim().is_empty() {
            body.username.trim()
        } else {
            body.display_name.trim()
        };
        let user = accounts::create_user(&db, now, &body.username, display, &body.password)?;
        tokens::issue_auth_code(&db, now, &user.id, &body.code_challenge).map_err(code_error)
    })
    .await;
    match result {
        Err(r) => r,
        Ok(Ok(code)) => {
            debug::step(|| {
                "created an account; OrcaSlicer itself should now finish signing in".into()
            });
            code_response(code)
        }
        Ok(Err(AccountError::InvalidUsername)) => {
            error(StatusCode::BAD_REQUEST, "invalid_username")
        }
        Ok(Err(AccountError::WeakPassword)) => error(StatusCode::BAD_REQUEST, "weak_password"),
        Ok(Err(AccountError::UsernameTaken)) => error(StatusCode::CONFLICT, "username_taken"),
        Ok(Err(e)) => {
            tracing::error!("sign-up failed: {e}");
            internal_error()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    async fn wait_for(mut cond: impl FnMut() -> bool) {
        for _ in 0..500 {
            if cond() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("condition not reached");
    }

    #[tokio::test]
    async fn permit_outlives_dropped_future() {
        static SEM: Semaphore = Semaphore::const_new(1);
        let (release, gate) = mpsc::channel::<()>();
        let task = tokio::spawn(hash_blocking(&SEM, move || {
            let _ = gate.recv();
        }));
        wait_for(|| SEM.available_permits() == 0).await;
        task.abort();
        let _ = task.await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(SEM.available_permits(), 0, "permit released on drop");
        release.send(()).unwrap();
        wait_for(|| SEM.available_permits() == 1).await;
    }

    #[tokio::test]
    async fn aborted_signin_counts_and_success_does_not() {
        static SEM: Semaphore = Semaphore::const_new(2);
        static LIMITER: std::sync::LazyLock<Limiter> = std::sync::LazyLock::new(Limiter::default);
        let (release, gate) = mpsc::channel::<()>();
        let task = tokio::spawn(limited_signin(
            &LIMITER,
            &SEM,
            ("1.1.1.1", "Bob"),
            1000,
            move || {
                let _ = gate.recv();
                Ok(())
            },
        ));
        wait_for(|| SEM.available_permits() == 1).await;
        task.abort();
        let _ = task.await;
        assert_eq!(LIMITER.failures.count(&user_key("1.1.1.1", "bob"), 1000), 1);
        assert_eq!(LIMITER.failures.count(&ip_key("1.1.1.1"), 1000), 1);
        release.send(()).unwrap();
        wait_for(|| SEM.available_permits() == 2).await;

        let ok = limited_signin(&LIMITER, &SEM, ("2.2.2.2", "al"), 1000, || Ok(())).await;
        assert!(matches!(ok, Ok(Ok(()))));
        assert_eq!(LIMITER.failures.count(&user_key("2.2.2.2", "al"), 1000), 0);
        assert_eq!(LIMITER.failures.count(&ip_key("2.2.2.2"), 1000), 0);
    }
}

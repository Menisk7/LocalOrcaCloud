//! The in-app sign-in / create-account page and its JSON API.
//!
//! Orca's Login button opens `/orcaslicer-login` in a WebView; the page hands
//! Orca a one-time PKCE code, which Orca redeems at `/auth/v1/token`.

use crate::{
    accounts::{self, AccountError},
    app::{AppState, blocking, internal_error},
    tokens,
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
/// Sign-up attempts per client IP per signup window.
const MAX_SIGNUPS: usize = 10;
const SIGNUP_WINDOW_MS: i64 = 600_000;
const SWEEP_THRESHOLD: usize = 1024;
const CSP: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'";
const PAGE: &str = include_str!("../assets/login.html");

/// Argon2 costs ~19 MiB per hash: bound how many run at once so a burst of
/// sign-ins / sign-ups cannot exhaust memory.
static HASH_PERMITS: Semaphore = Semaphore::const_new(4);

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

    /// Number of events for `key` inside the window ending at `now_ms`.
    fn count(&self, key: &str, now_ms: i64) -> usize {
        let cutoff = now_ms - self.window_ms;
        let mut map = self.map();
        if map.len() > SWEEP_THRESHOLD {
            map.retain(|_, v| v.iter().any(|t| *t > cutoff));
        }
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
}

/// In-memory limits: failed sign-ins per (IP, username) and per IP within
/// 60 s, and sign-up attempts per IP within 10 min. Successful sign-ins are
/// not recorded.
pub struct Limiter {
    failures: Recent,
    signups: Recent,
}

impl Default for Limiter {
    fn default() -> Self {
        Limiter {
            failures: Recent::new(WINDOW_MS),
            signups: Recent::new(SIGNUP_WINDOW_MS),
        }
    }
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

    /// Counts this sign-up attempt; false when the IP is over its limit.
    fn allow_signup(&self, ip: &str, now_ms: i64) -> bool {
        if self.signups.count(ip, now_ms) >= MAX_SIGNUPS {
            return false;
        }
        self.signups.record(ip, now_ms);
        true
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

async fn config(State(state): State<AppState>) -> Response {
    Json(json!({"registration_open": state.registration_open})).into_response()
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

/// Method must be S256 and the challenge a 43-char base64url SHA-256.
fn check_challenge(method: &str, challenge: &str) -> Result<(), Response> {
    if method != "S256" {
        return Err(error(
            StatusCode::BAD_REQUEST,
            "unsupported_challenge_method",
        ));
    }
    let ok = challenge.len() == 43
        && challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(error(StatusCode::BAD_REQUEST, "invalid_code_challenge"))
    }
}

fn too_many() -> Response {
    error(StatusCode::TOO_MANY_REQUESTS, "too_many_attempts")
}

fn code_error(_: tokens::TokenError) -> AccountError {
    AccountError::Internal(anyhow::anyhow!("storing auth code failed"))
}

fn code_response(code: String) -> Response {
    Json(json!({"code": code})).into_response()
}

fn client_ip(req: &Request) -> String {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_string())
        .unwrap_or_default()
}

async fn read_json<T: serde::de::DeserializeOwned>(req: Request) -> Result<T, Response> {
    let bytes = axum::body::to_bytes(req.into_body(), BODY_LIMIT)
        .await
        .map_err(|_| error(StatusCode::PAYLOAD_TOO_LARGE, "too_large"))?;
    serde_json::from_slice(&bytes).map_err(|_| error(StatusCode::BAD_REQUEST, "bad_request"))
}

async fn signin(State(state): State<AppState>, req: Request) -> Response {
    let ip = client_ip(&req);
    let body: SigninBody = match read_json(req).await {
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
    let Ok(_permit) = HASH_PERMITS.acquire().await else {
        return internal_error();
    };
    let result = blocking(move || {
        let user = accounts::verify_login(&db, &body.username, &body.password)?;
        tokens::issue_auth_code(&db, now, &user.id, &challenge).map_err(code_error)
    })
    .await;
    match result {
        Err(r) => r,
        Ok(Ok(code)) => code_response(code),
        Ok(Err(AccountError::Internal(e))) => {
            tracing::error!("sign-in failed: {e}");
            internal_error()
        }
        Ok(Err(_)) => {
            state.login_limiter.record_failure(&ip, &username, now);
            error(StatusCode::UNAUTHORIZED, "bad_credentials")
        }
    }
}

async fn signup(State(state): State<AppState>, req: Request) -> Response {
    let ip = client_ip(&req);
    let body: SignupBody = match read_json(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    if !state.registration_open {
        return error(StatusCode::FORBIDDEN, "registration_closed");
    }
    if let Err(r) = check_challenge(&body.code_challenge_method, &body.code_challenge) {
        return r;
    }
    let now = (state.clock)();
    if !state.login_limiter.allow_signup(&ip, now) {
        return too_many();
    }
    let db = state.db.clone();
    let Ok(_permit) = HASH_PERMITS.acquire().await else {
        return internal_error();
    };
    let result = blocking(move || {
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
        Ok(Ok(code)) => code_response(code),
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

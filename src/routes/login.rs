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
use std::{collections::HashMap, net::SocketAddr, sync::Mutex};

const BODY_LIMIT: usize = 16 * 1024;
const MAX_FAILURES: usize = 10;
const WINDOW_MS: i64 = 60_000;
const SWEEP_THRESHOLD: usize = 1024;
const CSP: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'";
const PAGE: &str = include_str!("../assets/login.html");

/// In-memory limiter: at most 10 failed sign-ins per rolling 60 s per
/// (client IP, lower-cased username). Successes are not recorded.
#[derive(Default)]
pub struct Limiter {
    failures: Mutex<HashMap<String, Vec<i64>>>,
}

impl Limiter {
    /// True when the key already has the maximum number of recent failures.
    fn is_blocked(&self, key: &str, now_ms: i64) -> bool {
        let mut map = self.failures.lock().unwrap();
        if map.len() > SWEEP_THRESHOLD {
            map.retain(|_, v| v.iter().any(|t| *t > now_ms - WINDOW_MS));
        }
        match map.get_mut(key) {
            Some(v) => {
                v.retain(|t| *t > now_ms - WINDOW_MS);
                let blocked = v.len() >= MAX_FAILURES;
                if v.is_empty() {
                    map.remove(key);
                }
                blocked
            }
            None => false,
        }
    }

    fn record_failure(&self, key: &str, now_ms: i64) {
        self.failures
            .lock()
            .unwrap()
            .entry(key.to_string())
            .or_default()
            .push(now_ms);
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
    let key = format!("{ip}|{}", body.username.to_ascii_lowercase());
    if state.login_limiter.is_blocked(&key, now) {
        return error(StatusCode::TOO_MANY_REQUESTS, "too_many_attempts");
    }
    let db = state.db.clone();
    let challenge = body.code_challenge;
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
            state.login_limiter.record_failure(&key, now);
            error(StatusCode::UNAUTHORIZED, "bad_credentials")
        }
    }
}

async fn signup(State(state): State<AppState>, req: Request) -> Response {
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
    let db = state.db.clone();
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

//! OrcaSlicer's cloud pane: the web-session handoff, the pane page and its
//! JSON API (profiles, account). The pane authenticates with an HttpOnly
//! cookie; state-changing calls also need the `x-loc-web` header, which a
//! cross-site form or image cannot send.

use crate::accounts::{self, AccountError, User};
use crate::app::{AppState, AuthUser, blocking, internal_error};
use crate::routes::login::{HASH_PERMITS, hash_blocking};
use crate::{sync, web};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{FromRequestParts, Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use serde::Deserialize;
use serde_json::json;

const PAGE: &str = include_str!("../assets/cloud.html");
const COOKIE: &str = "loc_web";
const CSP: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; \
                   style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/account/web-session-handoff", post(handoff))
        .route("/", get(page))
        .route("/auth/handoff", get(page))
        .route("/app", get(page))
        .route("/app/{*rest}", get(page))
        .route("/web/api/session", post(open_session))
        .route("/web/api/signout", post(signout))
        .route("/web/api/me", get(me))
        .route("/web/api/profiles", get(profiles))
        .route(
            "/web/api/profiles/{id}",
            get(profile).delete(delete_profile),
        )
        .route("/web/api/password", post(password))
        .route(
            "/web/api/{*rest}",
            delete(not_found).get(not_found).post(not_found),
        )
}

fn err(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({"error": code}))).into_response()
}

async fn not_found() -> Response {
    err(StatusCode::NOT_FOUND, "not_found")
}

async fn page() -> Response {
    let mut r = PAGE.into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    r
}

/// `POST /api/v1/account/web-session-handoff` (desktop bearer) → `{token_hash}`.
async fn handoff(State(st): State<AppState>, user: AuthUser) -> Response {
    let (db, now) = (st.db.clone(), (st.clock)());
    match blocking(move || web::issue_handoff(&db, now, &user.user_id)).await {
        Ok(Ok(token)) => Json(json!({"token_hash": token})).into_response(),
        Ok(Err(_)) => internal_error(),
        Err(r) => r,
    }
}

fn cookie_value(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .map(|(_, v)| v.to_string())
        .filter(|v| !v.is_empty())
}

/// Whether the pane reached this server over HTTPS: the listener terminates
/// TLS itself, or the proxy in front of it says the client used HTTPS.
fn over_https(st: &AppState, headers: &HeaderMap) -> bool {
    st.https
        || headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("https"))
}

/// The pane session cookie. `Secure` over HTTPS, so it is never sent to the
/// plain-HTTP CA port on the same host (cookies are not scoped to a port).
fn session_cookie(value: &str, max_age_s: i64, secure: bool) -> Option<HeaderValue> {
    let secure = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{COOKIE}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_s}{secure}"
    ))
    .ok()
}

fn has_csrf_header(headers: &HeaderMap) -> bool {
    headers.get("x-loc-web").is_some_and(|v| v == "1")
}

/// Signed-in pane user (cookie). State-changing methods also need `x-loc-web: 1`.
pub struct WebUser(pub User);

impl FromRequestParts<AppState> for WebUser {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, Response> {
        if parts.method != axum::http::Method::GET && !has_csrf_header(&parts.headers) {
            return Err(err(StatusCode::FORBIDDEN, "missing_header"));
        }
        let Some(session) = cookie_value(&parts.headers) else {
            return Err(err(StatusCode::UNAUTHORIZED, "signed_out"));
        };
        let (db, now) = (st.db.clone(), (st.clock)());
        match blocking(move || web::session_user(&db, now, &session)).await? {
            Ok(Some(u)) => Ok(WebUser(u)),
            Ok(None) => Err(err(StatusCode::UNAUTHORIZED, "signed_out")),
            Err(_) => Err(internal_error()),
        }
    }
}

#[derive(Deserialize)]
struct SessionBody {
    token_hash: String,
}

/// `POST /web/api/session {token_hash}` → sets the session cookie.
async fn open_session(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    if !has_csrf_header(&headers) {
        return err(StatusCode::FORBIDDEN, "missing_header");
    }
    let Ok(b) = serde_json::from_slice::<SessionBody>(&body) else {
        return err(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let secure = over_https(&st, &headers);
    let (db, now) = (st.db.clone(), (st.clock)());
    match blocking(move || web::redeem_handoff(&db, now, &b.token_hash)).await {
        Ok(Ok(Some(session))) => {
            let mut r = StatusCode::NO_CONTENT.into_response();
            if let Some(v) = session_cookie(&session, web::SESSION_TTL_MS / 1000, secure) {
                r.headers_mut().insert(header::SET_COOKIE, v);
            }
            r
        }
        Ok(Ok(None)) => err(StatusCode::UNAUTHORIZED, "link_expired"),
        Ok(Err(_)) => internal_error(),
        Err(r) => r,
    }
}

/// `POST /web/api/signout` → ends the session and clears the cookie (always 204).
async fn signout(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if !has_csrf_header(&headers) {
        return err(StatusCode::FORBIDDEN, "missing_header");
    }
    if let Some(session) = cookie_value(&headers) {
        let db = st.db.clone();
        let _ = blocking(move || web::end_session(&db, &session)).await;
    }
    let mut r = StatusCode::NO_CONTENT.into_response();
    if let Some(v) = session_cookie("", 0, over_https(&st, &headers)) {
        r.headers_mut().insert(header::SET_COOKIE, v);
    }
    r
}

async fn me(WebUser(u): WebUser) -> Response {
    Json(json!({"id": u.id, "username": u.username, "display_name": u.display_name}))
        .into_response()
}

async fn profiles(State(st): State<AppState>, WebUser(u): WebUser) -> Response {
    let db = st.db.clone();
    match blocking(move || web::list_profiles(&db, &u.id)).await {
        Ok(Ok(list)) => Json(json!({"data": list})).into_response(),
        Ok(Err(_)) => internal_error(),
        Err(r) => r,
    }
}

async fn profile(
    State(st): State<AppState>,
    WebUser(u): WebUser,
    Path(id): Path<String>,
) -> Response {
    let db = st.db.clone();
    match blocking(move || web::get_profile(&db, &u.id, &id)).await {
        Ok(Ok(Some(p))) => Json(p).into_response(),
        Ok(Ok(None)) => err(StatusCode::NOT_FOUND, "not_found"),
        Ok(Err(_)) => internal_error(),
        Err(r) => r,
    }
}

/// Tombstones the profile, exactly like a delete from OrcaSlicer: every PC
/// drops it on its next pull.
async fn delete_profile(
    State(st): State<AppState>,
    WebUser(u): WebUser,
    Path(id): Path<String>,
) -> Response {
    let (db, now) = (st.db.clone(), (st.clock)());
    match blocking(move || sync::delete(&db, now, &u.id, &id)).await {
        Ok(Ok(true)) => StatusCode::NO_CONTENT.into_response(),
        Ok(Ok(false)) => err(StatusCode::NOT_FOUND, "not_found"),
        Ok(Err(_)) => internal_error(),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct PasswordBody {
    current: String,
    new: String,
}

async fn password(State(st): State<AppState>, WebUser(u): WebUser, body: Bytes) -> Response {
    let Ok(b) = serde_json::from_slice::<PasswordBody>(&body) else {
        return err(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let db = st.db.clone();
    match hash_blocking(&HASH_PERMITS, move || {
        accounts::change_password(&db, &u.id, &b.current, &b.new)
    })
    .await
    {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(AccountError::WeakPassword)) => err(StatusCode::BAD_REQUEST, "weak_password"),
        Ok(Err(AccountError::BadCredentials)) => err(StatusCode::FORBIDDEN, "wrong_password"),
        Ok(Err(_)) => internal_error(),
        Err(r) => r,
    }
}

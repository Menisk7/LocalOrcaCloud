//! OrcaSlicer's cloud pane: the web-session handoff, the pane page and its
//! JSON API (profiles, account). The pane authenticates with an HttpOnly
//! cookie; state-changing calls also need the `x-loc-web` header, which a
//! cross-site form or image cannot send.

use crate::accounts::{self, AccountError, User, VerifiedLogin};
use crate::app::{AppState, AuthUser, blocking, internal_error};
use crate::db::Db;
use crate::debug;
use crate::routes::login::{HASH_PERMITS, hash_blocking};
use crate::twostep::{self, CodeError};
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
        .route("/web/api/2fa/setup", post(two_step_setup))
        .route("/web/api/2fa/enable", post(two_step_enable))
        .route("/web/api/2fa/disable", post(two_step_disable))
        .route(
            "/web/api/{*rest}",
            delete(not_found).get(not_found).post(not_found),
        )
}

pub(crate) fn err(status: StatusCode, code: &str) -> Response {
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
    match blocking(move || web::issue_handoff(&db, now, &user.user_id, &user.session_id)).await {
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

/// Signed-in pane session (cookie). State-changing methods also need `x-loc-web: 1`.
pub struct WebSession(pub web::PaneSession);

impl FromRequestParts<AppState> for WebSession {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, Response> {
        if parts.method != axum::http::Method::GET && !has_csrf_header(&parts.headers) {
            return Err(err(StatusCode::FORBIDDEN, "missing_header"));
        }
        let signed_out =
            || debug::step(|| "the OrcaCloud tab is not signed in (or not any more)".into());
        let Some(session) = cookie_value(&parts.headers) else {
            signed_out();
            return Err(err(StatusCode::UNAUTHORIZED, "signed_out"));
        };
        let (db, now) = (st.db.clone(), (st.clock)());
        match blocking(move || web::session(&db, now, &session)).await? {
            Ok(Some(s)) => {
                debug::user(&s.user.username);
                Ok(WebSession(s))
            }
            Ok(None) => {
                signed_out();
                Err(err(StatusCode::UNAUTHORIZED, "signed_out"))
            }
            Err(_) => Err(internal_error()),
        }
    }
}

/// Signed-in pane user (cookie). State-changing methods also need `x-loc-web: 1`.
pub struct WebUser(pub User);

impl FromRequestParts<AppState> for WebUser {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, Response> {
        let WebSession(s) = WebSession::from_request_parts(parts, st).await?;
        Ok(WebUser(s.user))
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
            debug::step(|| "opened the OrcaCloud tab".into());
            let mut r = StatusCode::NO_CONTENT.into_response();
            if let Some(v) = session_cookie(&session, web::SESSION_TTL_MS / 1000, secure) {
                r.headers_mut().insert(header::SET_COOKIE, v);
            }
            r
        }
        Ok(Ok(None)) => {
            debug::problem(
                || {
                    "the OrcaCloud tab could not sign in: its one-time link was used or expired"
                        .into()
                },
                "Close and open the OrcaCloud tab, or restart OrcaSlicer.",
            );
            err(StatusCode::UNAUTHORIZED, "link_expired")
        }
        Ok(Err(_)) => internal_error(),
        Err(r) => r,
    }
}

#[derive(Deserialize, Default)]
struct SignoutBody {
    /// Also end the slicer session this pane was opened from.
    #[serde(default)]
    slicer: bool,
}

/// `POST /web/api/signout [{slicer}]` → ends the session and clears the cookie
/// (always 204). The body is optional: OrcaSlicer's own sign-out loads the
/// pane's sign-out page, which sends none.
async fn signout(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    if !has_csrf_header(&headers) {
        return err(StatusCode::FORBIDDEN, "missing_header");
    }
    let with_slicer = serde_json::from_slice::<SignoutBody>(&body)
        .unwrap_or_default()
        .slicer;
    if let Some(session) = cookie_value(&headers) {
        let db = st.db.clone();
        let _ = blocking(move || web::end_session(&db, &session, with_slicer)).await;
    }
    let mut r = StatusCode::NO_CONTENT.into_response();
    if let Some(v) = session_cookie("", 0, over_https(&st, &headers)) {
        r.headers_mut().insert(header::SET_COOKIE, v);
    }
    r
}

async fn me(State(st): State<AppState>, WebSession(s): WebSession) -> Response {
    let (db, now) = (st.db.clone(), (st.clock)());
    let uid = s.user.id.clone();
    let since = match blocking(move || twostep::enabled_at(&db, &uid)).await {
        Ok(Ok(at)) => at,
        Ok(Err(_)) => return internal_error(),
        Err(r) => return r,
    };
    let admin = s.user.role == accounts::Role::Admin;
    let elevated = if admin && s.elevated_until > now {
        s.elevated_until
    } else {
        0
    };
    let plugin_updates = match &st.plugins {
        Some(_) => {
            let (db, uid) = (st.db.clone(), s.user.id.clone());
            match blocking(move || crate::plugins::store::updates_count(&db, &uid)).await {
                Ok(n) => n,
                Err(r) => return r,
            }
        }
        None => 0,
    };
    let passkey_unlock = match &st.passkeys {
        Some(_) => {
            let (db, uid) = (st.db.clone(), s.user.id.clone());
            match blocking(move || crate::passkeys::can_unlock(&db, &uid)).await {
                Ok(Ok(can)) => Some(can),
                Ok(Err(_)) => return internal_error(),
                Err(r) => return r,
            }
        }
        None => None,
    };
    let mut me = json!({
        "plugin_updates": plugin_updates,
        "plugins_enabled": st.plugins.is_some(),
        "passkeys_enabled": st.passkeys.is_some(),
        "id": s.user.id,
        "username": s.user.username,
        "display_name": s.user.display_name,
        "role": s.user.role.as_str(),
        "totp_enabled": since.is_some(),
        "totp_since": since,
        "elevated_until": elevated,
        "version": env!("CARGO_PKG_VERSION"),
    });
    // Not there at all while passkeys are off.
    if let Some(can) = passkey_unlock {
        me["passkey_unlock"] = json!(can);
    }
    Json(me).into_response()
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
    let uid = u.id.clone();
    match pane_attempt(&st, &u.id, move || {
        accounts::change_password(&db, &uid, &b.current, &b.new)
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

fn too_many_attempts() -> Response {
    err(StatusCode::TOO_MANY_REQUESTS, "too_many_attempts")
}

/// Runs a check of the account password under the per-account pane limit.
/// The attempt is counted before it is hashed (so parallel or aborted
/// requests cannot dodge the limit) and given back unless the password was
/// wrong. `Err` is the 429 or 500 response to send.
async fn pane_attempt<T, F>(
    st: &AppState,
    user_id: &str,
    check: F,
) -> Result<Result<T, AccountError>, Response>
where
    F: FnOnce() -> Result<T, AccountError> + Send + 'static,
    T: Send + 'static,
{
    let now = (st.clock)();
    if !st.login_limiter.pane_admit(user_id, now) {
        return Err(too_many_attempts());
    }
    let (limiter, uid) = (st.login_limiter.clone(), user_id.to_string());
    hash_blocking(&HASH_PERMITS, move || {
        let r = check();
        if !matches!(r, Err(AccountError::BadCredentials)) {
            limiter.pane_forgive(&uid, now);
        }
        r
    })
    .await
}

/// Checks `password` against the account, counting a wrong one toward the
/// per-account pane limit. `Ok(true)` right, `Ok(false)` wrong, `Err` is the
/// response to send (429 when the account is over its limit, or 500).
pub(crate) async fn pane_password_ok(
    st: &AppState,
    user_id: &str,
    password: String,
) -> Result<bool, Response> {
    let checked = pane_check(st, user_id, password, accounts::check_password).await?;
    Ok(checked.is_some())
}

/// Like `pane_password_ok`, for what must depend on the checked password still
/// being the account's. `Ok(None)` is a wrong password.
pub(crate) async fn pane_login(
    st: &AppState,
    user_id: &str,
    password: String,
) -> Result<Option<VerifiedLogin>, Response> {
    pane_check(st, user_id, password, accounts::verify_login_by_id).await
}

async fn pane_check<T: Send + 'static>(
    st: &AppState,
    user_id: &str,
    password: String,
    check: fn(&Db, &str, &str) -> Result<T, AccountError>,
) -> Result<Option<T>, Response> {
    let (db, uid) = (st.db.clone(), user_id.to_string());
    match pane_attempt(st, user_id, move || check(&db, &uid, &password)).await? {
        Ok(checked) => Ok(Some(checked)),
        Err(AccountError::BadCredentials) => Ok(None),
        Err(_) => Err(internal_error()),
    }
}

#[derive(Deserialize)]
struct SetupBody {
    password: String,
}

#[derive(Deserialize)]
struct EnableBody {
    code: String,
}

#[derive(Deserialize)]
struct DisableBody {
    password: String,
    code: String,
}

/// Maps a failed code check to its response.
pub(crate) fn code_error(e: CodeError) -> Response {
    match e {
        CodeError::Wrong => err(StatusCode::FORBIDDEN, "wrong_code"),
        CodeError::Locked => err(StatusCode::TOO_MANY_REQUESTS, "totp_locked"),
        CodeError::NotSetUp => err(StatusCode::CONFLICT, "not_enabled"),
        CodeError::AlreadyEnabled => err(StatusCode::CONFLICT, "already_enabled"),
        CodeError::Internal => internal_error(),
    }
}

/// `POST /web/api/2fa/setup {password}` → starts enrolment, returns the secret and QR.
async fn two_step_setup(State(st): State<AppState>, WebUser(u): WebUser, body: Bytes) -> Response {
    let Ok(b) = serde_json::from_slice::<SetupBody>(&body) else {
        return err(StatusCode::BAD_REQUEST, "invalid_request");
    };
    match pane_password_ok(&st, &u.id, b.password).await {
        Ok(true) => {}
        Ok(false) => return err(StatusCode::FORBIDDEN, "wrong_password"),
        Err(r) => return r,
    }
    let (db, key, now) = (st.db.clone(), st.mfa_key.clone(), (st.clock)());
    match blocking(move || twostep::begin_setup(&db, &key, now, &u.id, &u.username)).await {
        Ok(Ok(s)) => {
            let mut r = Json(json!({
                "secret": s.secret,
                "otpauth_uri": s.otpauth_uri,
                "qr": s.qr,
            }))
            .into_response();
            r.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            r
        }
        Ok(Err(CodeError::AlreadyEnabled)) => err(StatusCode::CONFLICT, "already_enabled"),
        Ok(Err(_)) => internal_error(),
        Err(r) => r,
    }
}

/// `POST /web/api/2fa/enable {code}` → confirms the pending setup.
async fn two_step_enable(State(st): State<AppState>, WebUser(u): WebUser, body: Bytes) -> Response {
    let Ok(b) = serde_json::from_slice::<EnableBody>(&body) else {
        return err(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let (db, key, now) = (st.db.clone(), st.mfa_key.clone(), (st.clock)());
    let username = u.username.clone();
    match blocking(move || twostep::confirm_setup(&db, &key, now, &u.id, &b.code)).await {
        Ok(Ok(())) => {
            tracing::info!(username = %username, "two-step verification turned on");
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Err(CodeError::NotSetUp)) => err(StatusCode::BAD_REQUEST, "no_setup"),
        Ok(Err(e)) => code_error(e),
        Err(r) => r,
    }
}

/// `POST /web/api/2fa/disable {password, code}`. Admins cannot turn it off.
async fn two_step_disable(
    State(st): State<AppState>,
    WebUser(u): WebUser,
    body: Bytes,
) -> Response {
    let Ok(b) = serde_json::from_slice::<DisableBody>(&body) else {
        return err(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if u.role == accounts::Role::Admin {
        return err(StatusCode::CONFLICT, "admin_needs_two_step");
    }
    let (d, uid) = (st.db.clone(), u.id.clone());
    match blocking(move || twostep::is_enabled(&d, &uid)).await {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => return err(StatusCode::CONFLICT, "not_enabled"),
        Ok(Err(_)) => return internal_error(),
        Err(r) => return r,
    }
    match pane_password_ok(&st, &u.id, b.password).await {
        Ok(true) => {}
        Ok(false) => return err(StatusCode::FORBIDDEN, "wrong_password"),
        Err(r) => return r,
    }
    let (d, key, now, uid) = (
        st.db.clone(),
        st.mfa_key.clone(),
        (st.clock)(),
        u.id.clone(),
    );
    match blocking(move || twostep::check_code(&d, &key, now, &uid, &b.code)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return code_error(e),
        Err(r) => return r,
    }
    let (d, uid) = (st.db.clone(), u.id.clone());
    let removed = blocking(move || twostep::remove_unless_admin(&d, &uid)).await;
    match removed {
        Ok(Ok(true)) => {
            tracing::info!(username = %u.username, "two-step verification turned off");
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Ok(false)) => err(StatusCode::CONFLICT, "admin_needs_two_step"),
        Ok(Err(_)) => internal_error(),
        Err(r) => r,
    }
}

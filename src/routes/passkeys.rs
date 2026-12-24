//! Passkeys in the system browser: the page OrcaSlicer opens to sign in, the
//! pages that links from the OrcaCloud tab open to add one or to unlock the
//! account actions with one, and the API behind them. They work only at the
//! address in `LOC_PUBLIC_URL`. The tab's own calls to list, add and remove
//! passkeys and to make those links are here as well.

use crate::{
    accounts::{User, VerifiedLogin},
    admin,
    app::{AppState, blocking, internal_error},
    debug,
    passkeys::{self, MAX_PER_ACCOUNT, OrcaSignIn, PasskeyError, Passkeys, UnlockRequest},
    routes::{
        admin::{AdminUser, log_action, log_refused_unlock},
        login::{client_ip, read_json, too_many, valid_challenge},
        oidc::loopback,
        web::{WebUser, code_error, err, pane_login},
    },
    twostep,
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{FromRequest, FromRequestParts, Path, Request, State},
    http::{HeaderMap, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use std::sync::Arc;
use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential};

const PAGE: &str = include_str!("../assets/passkey.html");
const SCRIPT: &str = include_str!("../assets/passkey.js");
const STYLE: &str = include_str!("../assets/passkey.css");
const BODY_LIMIT: usize = 64 * 1024;
/// Longest state and loopback address taken from OrcaSlicer: they are kept in
/// memory until the sign-in is finished.
const MAX_ORCA_FIELD: usize = 512;
/// `frame-ancestors` matters most: the library does not check whether a
/// sign-in was answered in a frame of another site.
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
                   base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/passkey/add", get(add_page))
        .route("/passkey/sign-in", get(sign_in_page))
        .route("/passkey/unlock", get(unlock_page))
        .route("/passkey/app.js", get(script))
        .route("/passkey/app.css", get(style))
        .route("/passkey/api/add/begin", post(add_begin))
        .route("/passkey/api/add/finish", post(add_finish))
        .route("/passkey/api/sign-in/begin", post(sign_in_begin))
        .route("/passkey/api/sign-in/finish", post(sign_in_finish))
        .route("/passkey/api/unlock/begin", post(unlock_begin))
        .route("/passkey/api/unlock/finish", post(unlock_finish))
        .route("/web/api/admin/unlock-link", post(unlock_link))
        .route("/web/api/passkeys", get(list))
        .route("/web/api/passkeys/link", post(link))
        .route("/web/api/passkeys/{id}/remove", post(remove))
}

/// The passkey feature. While it is off, whatever asks for this is not there.
struct On(Arc<Passkeys>);

impl FromRequestParts<AppState> for On {
    type Rejection = Response;

    async fn from_request_parts(_: &mut Parts, st: &AppState) -> Result<Self, Response> {
        st.passkeys
            .clone()
            .map(On)
            .ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found"))
    }
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_SECURITY_POLICY, CSP),
            (header::X_FRAME_OPTIONS, "DENY"),
            // Not `no-referrer`: with that a browser may also hide the origin
            // from the API, which checks it.
            (header::REFERRER_POLICY, "same-origin"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}

async fn add_page(_: On) -> Response {
    debug::step(|| "opened a link to add a passkey".into());
    asset("text/html; charset=utf-8", PAGE)
}

async fn sign_in_page(_: On) -> Response {
    debug::step(|| "opened the page to sign in with a passkey".into());
    asset("text/html; charset=utf-8", PAGE)
}

async fn unlock_page(_: On) -> Response {
    debug::step(|| "opened a link to unlock account actions".into());
    asset("text/html; charset=utf-8", PAGE)
}

async fn script(_: On) -> Response {
    asset("text/javascript; charset=utf-8", SCRIPT)
}

async fn style(_: On) -> Response {
    asset("text/css; charset=utf-8", STYLE)
}

/// Whether the request was sent by a page at `origin`. The content type is
/// one that a form of another site cannot send.
fn from_own_page(headers: &HeaderMap, origin: &str) -> bool {
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
    let mut origins = headers.get_all(header::ORIGIN).iter();
    json && origins.next().is_some_and(|v| v == origin) && origins.next().is_none()
}

/// The body of a call from one of the pages, or the answer that refuses it.
async fn read_own<T: DeserializeOwned>(pk: &Passkeys, req: Request) -> Result<T, Response> {
    let origin = pk.origin();
    if from_own_page(req.headers(), &origin) {
        return read_json(req, BODY_LIMIT).await;
    }
    debug::problem(
        || {
            let at = req
                .headers()
                .get(header::ORIGIN)
                .and_then(|v| v.to_str().ok())
                .map_or("an unknown address".into(), |v| {
                    v.chars().take(120).collect::<String>()
                });
            format!("a passkey page was used at {at}, but passkeys only work at {origin}")
        },
        "Open this server at the address in LOC_PUBLIC_URL, or correct LOC_PUBLIC_URL. A proxy in \
         front must pass the Origin header on.",
    );
    let body = json!({"error": "wrong_origin", "origin": origin});
    Err((StatusCode::FORBIDDEN, Json(body)).into_response())
}

/// An answer with something in it that must not be stored on the way.
fn no_store(body: serde_json::Value) -> Response {
    ([(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

/// Maps a failed step to its response. `doing` starts the debug line.
fn refused(doing: &'static str, e: PasskeyError) -> Response {
    let (status, code, why, fix) = match e {
        PasskeyError::Expired if doing == UNLOCKING => (
            StatusCode::GONE,
            "expired",
            "it took too long, or the link was used before".to_string(),
            "Press Unlock in the OrcaCloud tab again. A link works for 5 minutes, once, and only \
             until a newer one is made.",
        ),
        PasskeyError::Expired => (
            StatusCode::GONE,
            "expired",
            "it took too long, was used before, or the password changed meanwhile".to_string(),
            "Start signing in again from OrcaSlicer, or make a new link in the OrcaCloud tab. A \
             link works for 10 minutes, once, and only until a newer one is made.",
        ),
        PasskeyError::Busy => (
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_attempts",
            "too many are open at the same time".into(),
            "Try again in 10 minutes.",
        ),
        PasskeyError::LimitReached => (
            StatusCode::CONFLICT,
            "limit_reached",
            format!("the account already has {MAX_PER_ACCOUNT} passkeys"),
            "Remove one in the OrcaCloud tab first.",
        ),
        PasskeyError::AlreadyAdded => (
            StatusCode::CONFLICT,
            "already_added",
            "this passkey is already stored".into(),
            "",
        ),
        PasskeyError::NoLongerOpen => (
            StatusCode::CONFLICT,
            "no_longer_open",
            "since the link was made, the page was locked or signed out, or the account is no \
             longer an admin with two-step verification"
                .into(),
            "Press Unlock in the OrcaCloud tab again.",
        ),
        PasskeyError::Unknown if doing == UNLOCKING => (
            StatusCode::UNAUTHORIZED,
            "unknown_passkey",
            "the passkey is not one of this account, was removed, or was used elsewhere at the \
             same moment"
                .into(),
            "Try again with a passkey of this account, or unlock with the password and a code.",
        ),
        PasskeyError::Unknown => (
            StatusCode::UNAUTHORIZED,
            "unknown_passkey",
            "this server does not know the passkey (any more)".into(),
            "Sign in with the password and add it again in the OrcaCloud tab. A password reset \
             removes passkeys.",
        ),
        PasskeyError::Rejected(e) => (
            StatusCode::UNAUTHORIZED,
            "rejected",
            format!("the browser's answer did not pass the check: {e}"),
            "Try again. The key or device must check a PIN, fingerprint or face.",
        ),
        PasskeyError::Internal => return internal_error(),
    };
    debug::problem(|| format!("{doing} failed: {why}"), fix);
    err(status, code)
}

const ADDING: &str = "adding a passkey";
const SIGNING_IN: &str = "signing in with a passkey";
const UNLOCKING: &str = "unlocking account actions with a passkey";

#[derive(Deserialize)]
struct AddBegin {
    ticket: String,
}

async fn add_begin(On(pk): On, State(st): State<AppState>, req: Request) -> Response {
    let ip = client_ip(&req);
    let b: AddBegin = match read_own(&pk, req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let now = (st.clock)();
    if !st.login_limiter.begin_admit(&ip, now) {
        return too_many();
    }
    let db = st.db.clone();
    match blocking(move || pk.begin_add(&db, now, &b.ticket)).await {
        Ok(Ok((ceremony, username, options))) => {
            debug::user(&username);
            debug::step(|| "is asked by the browser for a new passkey".into());
            no_store(json!({
                "ceremony": ceremony,
                "username": username,
                "options": options.public_key,
            }))
        }
        Ok(Err(e)) => refused(ADDING, e),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct AddFinish {
    ticket: String,
    ceremony: String,
    #[serde(default)]
    name: String,
    credential: RegisterPublicKeyCredential,
}

async fn add_finish(On(pk): On, State(st): State<AppState>, req: Request) -> Response {
    let b: AddFinish = match read_own(&pk, req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let (db, now) = (st.db.clone(), (st.clock)());
    let added =
        blocking(move || pk.finish_add(&db, now, &b.ticket, &b.ceremony, &b.name, &b.credential))
            .await;
    match added {
        Ok(Ok(username)) => {
            tracing::info!(username = %username, "passkey added");
            debug::user(&username);
            debug::step(|| "added a passkey".into());
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Err(e)) => refused(ADDING, e),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct SignInBegin {
    #[serde(default)]
    code_challenge: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    redirect_uri: String,
}

/// What OrcaSlicer sent, when it is as it must be.
fn orca_sign_in(b: SignInBegin) -> Option<OrcaSignIn> {
    let fits = valid_challenge(&b.code_challenge)
        && !b.state.is_empty()
        && b.state.len() <= MAX_ORCA_FIELD
        && b.redirect_uri.len() <= MAX_ORCA_FIELD;
    let loopback = loopback(&b.redirect_uri).filter(|_| fits)?;
    Some(OrcaSignIn {
        challenge: b.code_challenge,
        state: b.state,
        loopback,
    })
}

async fn sign_in_begin(On(pk): On, State(st): State<AppState>, req: Request) -> Response {
    let ip = client_ip(&req);
    let b: SignInBegin = match read_own(&pk, req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let Some(orca) = orca_sign_in(b) else {
        debug::problem(
            || {
                "signing in with a passkey was started with an invalid request (OrcaSlicer must \
                 send its own http://localhost:<port>/callback address and a sign-in challenge)"
                    .into()
            },
            "Start signing in again from OrcaSlicer's Login button; if it keeps happening, update \
             OrcaSlicer.",
        );
        return err(StatusCode::BAD_REQUEST, "bad_request");
    };
    let now = (st.clock)();
    if !st.login_limiter.begin_admit(&ip, now) {
        return too_many();
    }
    match blocking(move || pk.begin_sign_in(now, orca)).await {
        Ok(Ok((ceremony, options))) => {
            debug::step(|| "is asked by the browser for a passkey".into());
            no_store(json!({"ceremony": ceremony, "options": options.public_key}))
        }
        Ok(Err(e)) => refused(SIGNING_IN, e),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct SignInFinish {
    ceremony: String,
    credential: PublicKeyCredential,
}

/// Answers with OrcaSlicer's loopback address, which the page goes to next:
/// the one-time code is in it.
async fn sign_in_finish(On(pk): On, State(st): State<AppState>, req: Request) -> Response {
    let ip = client_ip(&req);
    let b: SignInFinish = match read_own(&pk, req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let now = (st.clock)();
    // Counted before it is checked and given back when it succeeds, so
    // parallel or aborted requests cannot dodge the limit.
    if !st.login_limiter.passkey_admit(&ip, now) {
        return too_many();
    }
    let (db, limiter) = (st.db.clone(), st.login_limiter.clone());
    let done = blocking(move || {
        let done = pk.finish_sign_in(&db, now, &b.ceremony, &b.credential);
        if done.is_ok() {
            limiter.passkey_forgive(&ip, now);
        }
        done
    })
    .await;
    match done {
        Ok(Ok(done)) => {
            debug::user(&done.username);
            debug::step(|| {
                "signed in with a passkey; OrcaSlicer itself should now finish signing in".into()
            });
            let mut target = done.orca.loopback;
            target
                .query_pairs_mut()
                .append_pair("code", &done.code)
                .append_pair("state", &done.orca.state);
            no_store(json!({"redirect": target.as_str()}))
        }
        Ok(Err(e)) => refused(SIGNING_IN, e),
        Err(r) => r,
    }
}

/// `GET /web/api/passkeys` → the account's passkeys.
async fn list(_: On, State(st): State<AppState>, WebUser(u): WebUser) -> Response {
    let db = st.db.clone();
    match blocking(move || passkeys::list(&db, &u.id)).await {
        Ok(Ok(rows)) => Json(json!({"data": rows})).into_response(),
        Ok(Err(e)) => store_error(e),
        Err(r) => r,
    }
}

fn store_error(e: rusqlite::Error) -> Response {
    tracing::error!("passkey store error: {e}");
    internal_error()
}

/// The password again, and the two-step code when that is on.
#[derive(Deserialize)]
struct Proof {
    password: String,
    #[serde(default)]
    code: String,
}

fn wrong_password() -> Response {
    err(StatusCode::FORBIDDEN, "wrong_password")
}

/// Checks `body` (a `Proof`) for the account. That a code is needed shows
/// only once the password is right.
async fn confirm(st: &AppState, user: &User, body: &Bytes) -> Result<VerifiedLogin, Response> {
    let Ok(b) = serde_json::from_slice::<Proof>(body) else {
        return Err(err(StatusCode::BAD_REQUEST, "invalid_request"));
    };
    let Some(login) = pane_login(st, &user.id, b.password).await? else {
        return Err(wrong_password());
    };
    let (db, uid) = (st.db.clone(), user.id.clone());
    match blocking(move || twostep::is_enabled(&db, &uid)).await? {
        Ok(false) => return Ok(login),
        Ok(true) if b.code.trim().is_empty() => {
            return Err(err(StatusCode::FORBIDDEN, "code_required"));
        }
        Ok(true) => {}
        Err(_) => return Err(internal_error()),
    }
    let (db, key, now) = (st.db.clone(), st.mfa_key.clone(), (st.clock)());
    let uid = user.id.clone();
    blocking(move || twostep::check_code(&db, &key, now, &uid, &b.code))
        .await?
        .map_err(code_error)?;
    Ok(login)
}

/// `POST /web/api/passkeys/link {password, code?}` → the link that adds one.
async fn link(
    On(pk): On,
    State(st): State<AppState>,
    WebUser(u): WebUser,
    body: Bytes,
) -> Response {
    let login = match confirm(&st, &u, &body).await {
        Ok(l) => l,
        Err(r) => return r,
    };
    let (db, now, uid) = (st.db.clone(), (st.clock)(), u.id);
    match blocking(move || passkeys::list(&db, &uid)).await {
        Ok(Ok(rows)) if rows.len() >= MAX_PER_ACCOUNT => {
            return refused(ADDING, PasskeyError::LimitReached);
        }
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return store_error(e),
        Err(r) => return r,
    }
    let (db, origin) = (st.db.clone(), pk.origin());
    match blocking(move || pk.issue_ticket(&db, now, &login)).await {
        Ok(Ok(ticket)) => {
            debug::step(|| "made a link to add a passkey".into());
            no_store(json!({"url": format!("{origin}/passkey/add#t={ticket}")}))
        }
        // The password was replaced, or two-step verification was turned on
        // or off, since it was checked above.
        Ok(Err(PasskeyError::Expired)) => wrong_password(),
        Ok(Err(e)) => refused(ADDING, e),
        Err(r) => r,
    }
}

/// `POST /web/api/passkeys/{id}/remove {password, code?}`.
async fn remove(
    _: On,
    State(st): State<AppState>,
    WebUser(u): WebUser,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = confirm(&st, &u, &body).await {
        return r;
    }
    let db = st.db.clone();
    match blocking(move || passkeys::remove(&db, &u.id, &id)).await {
        Ok(Ok(true)) => {
            tracing::info!(username = %u.username, "passkey removed");
            debug::step(|| "removed a passkey".into());
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Ok(false)) => err(StatusCode::NOT_FOUND, "not_found"),
        Ok(Err(e)) => store_error(e),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct UnlockLinkBody {
    minutes: i64,
}

/// `POST /web/api/admin/unlock-link {minutes}` → the link that unlocks this
/// pane session for that long, once a passkey of the account that may unlock
/// (`passkeys::can_unlock`) confirms it.
async fn unlock_link(
    On(pk): On,
    State(st): State<AppState>,
    AdminUser(s): AdminUser,
    req: Request,
) -> Response {
    let ip = client_ip(&req);
    let body = match Bytes::from_request(req, &st).await {
        Ok(b) => b,
        Err(r) => return r.into_response(),
    };
    let minutes = match serde_json::from_slice::<UnlockLinkBody>(&body) {
        Ok(b) if admin::UNLOCK_MINUTES.contains(&b.minutes) => b.minutes,
        _ => return err(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    let now = (st.clock)();
    if !st.login_limiter.begin_admit(&ip, now) {
        return too_many();
    }
    let (db, origin) = (st.db.clone(), pk.origin());
    let made = blocking(move || {
        if !twostep::is_enabled(&db, &s.user.id)? {
            return Ok(Err("totp_not_set_up"));
        }
        if !passkeys::can_unlock(&db, &s.user.id)? {
            return Ok(Err("no_passkey"));
        }
        let request = UnlockRequest {
            epoch: admin::unlock_epoch(&db, &s.token_hash)?,
            user_id: s.user.id,
            token_hash: s.token_hash,
            minutes,
        };
        Ok::<_, rusqlite::Error>(Ok(pk.issue_unlock_ticket(now, request)))
    })
    .await;
    match made {
        Ok(Ok(Ok(Ok(ticket)))) => {
            debug::step(|| "made a link to unlock account actions with a passkey".into());
            no_store(json!({"url": format!("{origin}/passkey/unlock#t={ticket}")}))
        }
        Ok(Ok(Ok(Err(e)))) => refused(UNLOCKING, e),
        Ok(Ok(Err(code))) => err(StatusCode::CONFLICT, code),
        Ok(Err(e)) => store_error(e),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct UnlockBegin {
    ticket: String,
}

async fn unlock_begin(On(pk): On, State(st): State<AppState>, req: Request) -> Response {
    let ip = client_ip(&req);
    let b: UnlockBegin = match read_own(&pk, req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let now = (st.clock)();
    if !st.login_limiter.begin_admit(&ip, now) {
        return too_many();
    }
    let db = st.db.clone();
    match blocking(move || pk.begin_unlock(&db, now, &b.ticket)).await {
        Ok(Ok(started)) => {
            debug::user(&started.username);
            debug::step(|| {
                "is asked by the browser for a passkey to unlock account actions".into()
            });
            no_store(json!({
                "ceremony": started.ceremony,
                "username": started.username,
                "minutes": started.minutes,
                "options": started.options.public_key,
            }))
        }
        Ok(Err(e)) => refused(UNLOCKING, e),
        Err(r) => r,
    }
}

/// How long to unlock is not asked here: that was settled with the link.
#[derive(Deserialize)]
struct UnlockFinish {
    ticket: String,
    ceremony: String,
    credential: PublicKeyCredential,
}

async fn unlock_finish(On(pk): On, State(st): State<AppState>, req: Request) -> Response {
    let ip = client_ip(&req);
    let b: UnlockFinish = match read_own(&pk, req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let now = (st.clock)();
    let (db, limiter) = (st.db.clone(), st.login_limiter.clone());
    let done = blocking(move || {
        // Read before the link is used up. Nobody for a link that is not live.
        let user = pk.unlocker(&db, now, &b.ticket);
        // Counted before it is checked, like a sign-in.
        if !limiter.passkey_admit(&ip, now) {
            return (user, None);
        }
        let done = pk.finish_unlock(&db, now, &b.ticket, &b.ceremony, &b.credential);
        if done.is_ok() {
            limiter.passkey_forgive(&ip, now);
        }
        (user, Some(done))
    })
    .await;
    let (user, done) = match done {
        Ok(d) => d,
        Err(r) => return r,
    };
    if let Some(user) = &user {
        debug::user(&user.username);
        match &done {
            Some(Ok(())) => log_action(user, "unlock", &user.username),
            Some(Err(PasskeyError::Internal)) => {}
            _ => log_refused_unlock(user),
        }
    }
    match done {
        Some(Ok(())) => {
            debug::step(|| "unlocked account actions with a passkey".into());
            StatusCode::NO_CONTENT.into_response()
        }
        Some(Err(e)) => refused(UNLOCKING, e),
        None => too_many(),
    }
}

//! The admin part of the pane's JSON API, under `/web/api/admin/`.
//!
//! Three levels guard it. Every call needs the pane session of an account
//! whose role is `admin` right now (`AdminUser`); the role is read from the
//! database on each request. Looking at the account list, locking, and
//! signing an account out need no more than that. Everything that changes an
//! account or the server needs a session that was unlocked a short while ago
//! (`UnlockedAdmin`), with the password and a two-step code (`unlock`) or with
//! a passkey (`routes::passkeys`).

use crate::accounts::{self, Role, User};
use crate::admin::{self, AdminError};
use crate::app::{AppState, blocking, internal_error};
use crate::db::Db;
use crate::routes::login::{HASH_PERMITS, hash_blocking};
use crate::routes::web::{WebSession, err, pane_password_ok};
use crate::twostep::{self, CodeError};
use crate::{settings, web};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{FromRequestParts, Path, State},
    http::{HeaderValue, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use serde::Deserialize;
use serde_json::json;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/web/api/admin/overview", get(overview))
        .route("/web/api/admin/unlock", post(unlock))
        .route("/web/api/admin/lock", post(lock))
        .route("/web/api/admin/signup", post(signup))
        .route("/web/api/admin/users/{id}", delete(delete_account))
        .route("/web/api/admin/users/{id}/signout", post(sign_out))
        .route("/web/api/admin/users/{id}/role", post(set_role))
        .route(
            "/web/api/admin/users/{id}/reset-password",
            post(reset_password),
        )
        .route("/web/api/admin/users/{id}/reset-2fa", post(reset_two_step))
}

/// The pane session of an admin. Anyone else gets `403 not_admin`.
pub struct AdminUser(pub web::PaneSession);

impl FromRequestParts<AppState> for AdminUser {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, Response> {
        let WebSession(s) = WebSession::from_request_parts(parts, st).await?;
        if s.user.role != Role::Admin {
            return Err(err(StatusCode::FORBIDDEN, "not_admin"));
        }
        Ok(AdminUser(s))
    }
}

/// An admin's pane session that is unlocked right now, of an account that has
/// two-step verification on. An admin without that gets `403 locked`.
pub struct UnlockedAdmin(pub web::PaneSession);

impl FromRequestParts<AppState> for UnlockedAdmin {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, Response> {
        let AdminUser(s) = AdminUser::from_request_parts(parts, st).await?;
        let locked = || err(StatusCode::FORBIDDEN, "locked");
        if s.elevated_until <= (st.clock)() {
            return Err(locked());
        }
        let (db, uid) = (st.db.clone(), s.user.id.clone());
        match blocking(move || twostep::is_enabled(&db, &uid)).await? {
            Ok(true) => Ok(UnlockedAdmin(s)),
            Ok(false) => Err(locked()),
            Err(_) => Err(internal_error()),
        }
    }
}

fn invalid_request() -> Response {
    err(StatusCode::BAD_REQUEST, "invalid_request")
}

fn admin_error(e: AdminError) -> Response {
    match e {
        AdminError::NotAdmin => err(StatusCode::FORBIDDEN, "not_admin"),
        AdminError::Locked => err(StatusCode::FORBIDDEN, "locked"),
        AdminError::NotFound => err(StatusCode::NOT_FOUND, "not_found"),
        AdminError::Yourself => err(StatusCode::CONFLICT, "not_on_yourself"),
        AdminError::NeedsTwoStep => err(StatusCode::CONFLICT, "needs_two_step"),
        AdminError::ConfirmMismatch => err(StatusCode::BAD_REQUEST, "confirm_mismatch"),
        AdminError::Internal => internal_error(),
    }
}

/// One log line per admin action that went through. Usernames only: nothing
/// that was typed or generated belongs here.
pub(crate) fn log_action(actor: &User, action: &str, subject: &str) {
    tracing::info!(actor = %actor.username, action, subject = %subject, "admin action");
}

/// One log line per unlock that was refused: a wrong password or code, codes
/// locked after too many wrong ones, too many password attempts, or a passkey
/// that did not unlock. It names
/// the admin and nothing else; which of these it was shows in the status the
/// same request is answered with.
pub(crate) fn log_refused_unlock(actor: &User) {
    tracing::info!(actor = %actor.username, "admin unlock refused");
}

/// `GET overview` → sign-up state, this session's unlock and the account list.
async fn overview(State(st): State<AppState>, AdminUser(s): AdminUser) -> Response {
    let (db, default, now) = (st.db.clone(), st.registration_open, (st.clock)());
    let read = blocking(move || {
        let accounts = admin::accounts(&db)?;
        Ok::<_, rusqlite::Error>((settings::registration_open(&db, default), accounts))
    })
    .await;
    match read {
        Ok(Ok((open, accounts))) => {
            let elevated = if s.elevated_until > now {
                s.elevated_until
            } else {
                0
            };
            Json(json!({
                "registration_open": open,
                "elevated_until": elevated,
                "accounts": accounts,
            }))
            .into_response()
        }
        Ok(Err(_)) => internal_error(),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct UnlockBody {
    password: String,
    code: String,
    minutes: i64,
}

/// `POST unlock {password, code, minutes}` → unlocks this pane session.
///
/// The code is only looked at once the password was right: a wrong code
/// counts toward the lockout of the second step, and somebody who holds
/// nothing but the cookie must not be able to keep that locked. A wrong
/// password and a wrong code get the same answer.
async fn unlock(State(st): State<AppState>, AdminUser(s): AdminUser, body: Bytes) -> Response {
    let Ok(b) = serde_json::from_slice::<UnlockBody>(&body) else {
        return invalid_request();
    };
    if !admin::UNLOCK_MINUTES.contains(&b.minutes) {
        return invalid_request();
    }
    let not_set_up = || err(StatusCode::CONFLICT, "totp_not_set_up");
    let wrong = || err(StatusCode::FORBIDDEN, "wrong_password_or_code");
    // The lock count is read before the password is checked: a `lock` that
    // comes in from here on also ends this unlock.
    let (db, uid, token_hash) = (st.db.clone(), s.user.id.clone(), s.token_hash.clone());
    let begun = blocking(move || {
        let enabled = twostep::is_enabled(&db, &uid)?;
        Ok::<_, rusqlite::Error>((enabled, admin::unlock_epoch(&db, &token_hash)?))
    })
    .await;
    let epoch = match begun {
        Ok(Ok((true, epoch))) => epoch,
        Ok(Ok((false, _))) => return not_set_up(),
        Ok(Err(_)) => return internal_error(),
        Err(r) => return r,
    };
    match pane_password_ok(&st, &s.user.id, b.password).await {
        Ok(true) => {}
        Ok(false) => {
            log_refused_unlock(&s.user);
            return wrong();
        }
        Err(r) => {
            if r.status() == StatusCode::TOO_MANY_REQUESTS {
                log_refused_unlock(&s.user);
            }
            return r;
        }
    }
    let (db, key, now) = (st.db.clone(), st.mfa_key.clone(), (st.clock)());
    let (uid, token_hash, minutes) = (s.user.id.clone(), s.token_hash.clone(), b.minutes);
    let unlocked = blocking(move || {
        twostep::check_code(&db, &key, now, &uid, &b.code)?;
        Ok(admin::unlock(&db, now, &token_hash, epoch, minutes))
    })
    .await;
    match unlocked {
        Ok(Ok(Ok(until))) => {
            log_action(&s.user, "unlock", &s.user.username);
            Json(json!({"elevated_until": until})).into_response()
        }
        // Meanwhile the account stopped being an admin or the session ended
        // (`not_admin`), or the session was locked (`locked`).
        Ok(Ok(Err(e))) => admin_error(e),
        Ok(Err(CodeError::Wrong)) => {
            log_refused_unlock(&s.user);
            wrong()
        }
        Ok(Err(CodeError::Locked)) => {
            log_refused_unlock(&s.user);
            err(StatusCode::TOO_MANY_REQUESTS, "totp_locked")
        }
        Ok(Err(CodeError::NotSetUp)) => not_set_up(),
        Ok(Err(_)) => internal_error(),
        Err(r) => r,
    }
}

/// `POST lock` → ends this session's unlock.
async fn lock(State(st): State<AppState>, AdminUser(s): AdminUser) -> Response {
    let (db, token_hash) = (st.db.clone(), s.token_hash.clone());
    match blocking(move || admin::lock(&db, &token_hash)).await {
        Ok(Ok(())) => {
            log_action(&s.user, "lock", &s.user.username);
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Err(_)) => internal_error(),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct SignupBody {
    open: bool,
}

/// `POST signup {open}` → opens or closes sign-ups.
async fn signup(
    State(st): State<AppState>,
    UnlockedAdmin(s): UnlockedAdmin,
    body: Bytes,
) -> Response {
    let Ok(b) = serde_json::from_slice::<SignupBody>(&body) else {
        return invalid_request();
    };
    let (db, now) = (st.db.clone(), (st.clock)());
    let (actor_id, token_hash) = (s.user.id.clone(), s.token_hash.clone());
    let change = move || admin::set_signups(&db, &actor_id, &token_hash, now, b.open);
    match blocking(change).await {
        Ok(Ok(())) => {
            let action = if b.open {
                "open_signup"
            } else {
                "close_signup"
            };
            log_action(&s.user, action, "-");
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Err(e)) => admin_error(e),
        Err(r) => r,
    }
}

/// Wraps one account change for the blocking pool: on success it also hands
/// back the username of the account it was about, for the log (read before
/// the change, because the account may be gone after it).
fn on_account<T>(
    st: &AppState,
    actor: &User,
    target_id: String,
    change: impl FnOnce(&Db, &str, &str) -> Result<T, AdminError> + Send + 'static,
) -> impl FnOnce() -> Result<(T, String), AdminError> + Send + 'static {
    let (db, actor_id) = (st.db.clone(), actor.id.clone());
    move || {
        let subject = accounts::find_by_id(&db, &target_id)
            .map(|u| u.username)
            .unwrap_or_default();
        let out = change(&db, &actor_id, &target_id)?;
        Ok((out, subject))
    }
}

/// `POST users/{id}/signout` → ends every session of the account.
async fn sign_out(
    State(st): State<AppState>,
    AdminUser(s): AdminUser,
    Path(id): Path<String>,
) -> Response {
    match blocking(on_account(&st, &s.user, id, admin::sign_out)).await {
        Ok(Ok((sessions, subject))) => {
            log_action(&s.user, "sign_out", &subject);
            Json(json!({"sessions": sessions})).into_response()
        }
        Ok(Err(e)) => admin_error(e),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct RoleBody {
    role: String,
}

/// `POST users/{id}/role {role}` → makes the account an admin or a normal user.
async fn set_role(
    State(st): State<AppState>,
    UnlockedAdmin(s): UnlockedAdmin,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let role = serde_json::from_slice::<RoleBody>(&body)
        .ok()
        .and_then(|b| Role::parse(&b.role));
    let Some(role) = role else {
        return invalid_request();
    };
    let (token_hash, now) = (s.token_hash.clone(), (st.clock)());
    let change = on_account(&st, &s.user, id, move |db, actor, target| {
        admin::set_role(db, actor, &token_hash, now, target, role)
    });
    match blocking(change).await {
        Ok(Ok(((), subject))) => {
            let action = match role {
                Role::Admin => "make_admin",
                Role::User => "make_user",
            };
            log_action(&s.user, action, &subject);
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Err(e)) => admin_error(e),
        Err(r) => r,
    }
}

/// `POST users/{id}/reset-password` → `{password}`, shown this once.
async fn reset_password(
    State(st): State<AppState>,
    UnlockedAdmin(s): UnlockedAdmin,
    Path(id): Path<String>,
) -> Response {
    // The clock is handed over so that it is read once the new password has
    // been hashed: the unlock has to be live then, not when the wait began.
    let (token_hash, clock) = (s.token_hash.clone(), st.clock.clone());
    let change = on_account(&st, &s.user, id, move |db, actor, target| {
        admin::reset_password(db, actor, &token_hash, || clock(), target)
    });
    match hash_blocking(&HASH_PERMITS, change).await {
        Ok(Ok((password, subject))) => {
            log_action(&s.user, "reset_password", &subject);
            let mut r = Json(json!({"password": password})).into_response();
            r.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            r
        }
        Ok(Err(e)) => admin_error(e),
        Err(r) => r,
    }
}

/// `POST users/{id}/reset-2fa` → turns the account's two-step verification
/// off; `{demoted}` says whether that made an admin a normal user.
async fn reset_two_step(
    State(st): State<AppState>,
    UnlockedAdmin(s): UnlockedAdmin,
    Path(id): Path<String>,
) -> Response {
    let (token_hash, now) = (s.token_hash.clone(), (st.clock)());
    let change = on_account(&st, &s.user, id, move |db, actor, target| {
        admin::reset_two_step(db, actor, &token_hash, now, target)
    });
    match blocking(change).await {
        Ok(Ok((removed, subject))) => {
            log_action(&s.user, "reset_two_step", &subject);
            Json(json!({"demoted": removed.demoted})).into_response()
        }
        Ok(Err(e)) => admin_error(e),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct DeleteBody {
    confirm: String,
}

/// `DELETE users/{id} {confirm}` → deletes the account; `confirm` repeats its username.
async fn delete_account(
    State(st): State<AppState>,
    UnlockedAdmin(s): UnlockedAdmin,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let Ok(b) = serde_json::from_slice::<DeleteBody>(&body) else {
        return invalid_request();
    };
    let (token_hash, now) = (s.token_hash.clone(), (st.clock)());
    let change = on_account(&st, &s.user, id, move |db, actor, target| {
        admin::delete_account(db, actor, &token_hash, now, target, &b.confirm)
    });
    match blocking(change).await {
        Ok(Ok(((), subject))) => {
            log_action(&s.user, "delete_account", &subject);
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Err(e)) => admin_error(e),
        Err(r) => r,
    }
}

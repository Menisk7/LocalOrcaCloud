//! GoTrue-compatible `/auth/v1/token` and `/auth/v1/logout`.

use crate::{
    accounts,
    app::{AppState, bearer, blocking, internal_error, unauthorized},
    debug,
    routes::stubs::unhandled,
    tokens::{self, TokenError},
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use serde::Deserialize;
use serde_json::json;

const AUTH_BODY_LIMIT: usize = 16 * 1024;

pub fn router() -> Router<AppState> {
    Router::new()
        // Wrong methods: logged 404 like any other unexpected Orca call.
        .route("/auth/v1/token", post(token).fallback(unhandled))
        .route("/auth/v1/logout", post(logout).fallback(unhandled))
        .layer(DefaultBodyLimit::max(AUTH_BODY_LIMIT))
}

#[derive(Deserialize)]
struct TokenQuery {
    grant_type: Option<String>,
}

#[derive(Deserialize)]
struct PkceBody {
    auth_code: String,
    code_verifier: String,
}

#[derive(Deserialize)]
struct RefreshBody {
    refresh_token: String,
}

fn grant_error(e: &TokenError) -> Response {
    if *e == TokenError::Internal {
        return internal_error();
    }
    debug::problem(
        || {
            match e {
                TokenError::InvalidGrant => {
                    "OrcaSlicer could not finish signing in: the code from the sign-in window was \
                     already used, is over 5 minutes old or belongs to another attempt"
                }
                TokenError::RefreshTokenNotFound => {
                    "OrcaSlicer could not renew its sign-in: it was ended on the server (signed \
                     out, password reset or account deleted)"
                }
                TokenError::RefreshTokenAlreadyUsed => {
                    "OrcaSlicer renewed its sign-in with an old key, so the server ended that \
                     sign-in to be safe"
                }
                _ => "OrcaSlicer could not sign in",
            }
            .into()
        },
        "Sign in again in OrcaSlicer.",
    );
    let description = match e {
        TokenError::InvalidGrant => "invalid or expired authorization code",
        TokenError::RefreshTokenNotFound => "invalid refresh token",
        TokenError::RefreshTokenAlreadyUsed => "refresh token already used",
        _ => "unauthorized",
    };
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "error": "invalid_grant",
            "error_code": e.error_code(),
            "error_description": description,
        })),
    )
        .into_response()
}

fn bad_request(error: &str, description: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({"error": error, "error_description": description})),
    )
        .into_response()
}

async fn token(State(st): State<AppState>, Query(q): Query<TokenQuery>, body: Bytes) -> Response {
    let (db, secret, now) = (st.db.clone(), st.secret.clone(), (st.clock)());
    match q.grant_type.as_deref() {
        Some("pkce") => {
            let Ok(b) = serde_json::from_slice::<PkceBody>(&body) else {
                return bad_request("invalid_request", "malformed request body");
            };
            let res = blocking(move || {
                let user_id = tokens::redeem_auth_code(&db, now, &b.auth_code, &b.code_verifier)?;
                // A user deleted after the code was issued: the grant is void.
                let user = accounts::find_by_id(&db, &user_id).map_err(|e| match e {
                    accounts::AccountError::NotFound => TokenError::InvalidGrant,
                    _ => TokenError::Internal,
                })?;
                tokens::start_session(&db, &secret, now, &user)
            })
            .await;
            respond(res, "OrcaSlicer itself is now signed in")
        }
        Some("refresh_token") => {
            let Ok(b) = serde_json::from_slice::<RefreshBody>(&body) else {
                return bad_request("invalid_request", "malformed request body");
            };
            let res = blocking(move || tokens::refresh(&db, &secret, now, &b.refresh_token)).await;
            respond(res, "OrcaSlicer renewed its sign-in")
        }
        _ => bad_request("unsupported_grant_type", "unsupported grant_type"),
    }
}

/// `done` is what a success means, for debug mode.
fn respond(
    res: Result<Result<tokens::SessionResponse, TokenError>, Response>,
    done: &str,
) -> Response {
    match res {
        Err(r) => r,
        Ok(Ok(session)) => {
            debug::user(&session.user.user_metadata.username);
            debug::step(|| done.into());
            Json(session).into_response()
        }
        Ok(Err(e)) => grant_error(&e),
    }
}

#[derive(Deserialize, Default)]
struct LogoutBody {
    refresh_token: Option<String>,
}

/// Orca logs out without refreshing first, so the bearer may be expired: a
/// validly signed token still names its session. The body's refresh token
/// identifies the session on its own. 401 only when neither names a live one.
async fn logout(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let session = bearer(&headers).and_then(|t| tokens::session_of(&st.secret, t));
    let refresh = serde_json::from_slice::<LogoutBody>(&body)
        .unwrap_or_default()
        .refresh_token
        .filter(|t| !t.is_empty());
    let db = st.db.clone();
    let res = blocking(move || {
        let mut revoked = false;
        if let Some(sid) = session {
            revoked |= tokens::logout(&db, &sid)?;
        }
        if let Some(rt) = refresh {
            revoked |= tokens::logout_by_refresh(&db, &rt)?;
        }
        Ok::<_, TokenError>(revoked)
    })
    .await;
    match res {
        Ok(Ok(true)) => {
            debug::step(|| "OrcaSlicer signed out".into());
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Ok(false)) => {
            debug::step(|| "OrcaSlicer signed out, but was already signed out here".into());
            unauthorized()
        }
        Ok(Err(_)) => internal_error(),
        Err(r) => r,
    }
}

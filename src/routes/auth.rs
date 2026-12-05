//! GoTrue-compatible `/auth/v1/token` and `/auth/v1/logout`.

use crate::{
    accounts,
    app::{AppState, AuthUser, blocking, internal_error},
    tokens::{self, TokenError},
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
};
use serde::Deserialize;
use serde_json::json;

const AUTH_BODY_LIMIT: usize = 16 * 1024;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/v1/token", post(token))
        .route("/auth/v1/logout", post(logout))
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
            respond(res)
        }
        Some("refresh_token") => {
            let Ok(b) = serde_json::from_slice::<RefreshBody>(&body) else {
                return bad_request("invalid_request", "malformed request body");
            };
            let res = blocking(move || tokens::refresh(&db, &secret, now, &b.refresh_token)).await;
            respond(res)
        }
        _ => bad_request("unsupported_grant_type", "unsupported grant_type"),
    }
}

fn respond(res: Result<Result<tokens::SessionResponse, TokenError>, Response>) -> Response {
    match res {
        Err(r) => r,
        Ok(Ok(session)) => Json(session).into_response(),
        Ok(Err(e)) => grant_error(&e),
    }
}

async fn logout(State(st): State<AppState>, user: AuthUser) -> Response {
    let db = st.db.clone();
    match blocking(move || tokens::logout(&db, &user.session_id)).await {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(_)) => internal_error(),
        Err(r) => r,
    }
}

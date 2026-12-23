//! Shared HTTP state, router assembly and the bearer-token extractor.

use crate::{
    accounts, clock::Clock, db::Db, debug, oidc::Oidc, passkeys::Passkeys, plugins, routes, tokens,
    totp,
};
use axum::{
    Json, Router,
    extract::FromRequestParts,
    http::{HeaderMap, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
};
use serde_json::json;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub secret: Arc<Vec<u8>>,
    pub clock: Clock,
    pub registration_open: bool,
    /// The listener itself terminates TLS (`LOC_TLS=internal`).
    pub https: bool,
    /// A reverse proxy sits in front (`LOC_CLIENT_IP_SOURCE` is not the
    /// peer address), so its `X-Forwarded-Proto` can be trusted.
    pub behind_proxy: bool,
    pub login_limiter: Arc<routes::login::Limiter>,
    /// Seals the two-step secrets stored in the database.
    pub mfa_key: Arc<totp::MfaKey>,
    /// Whether accounts can sign in with their password.
    pub password_login: bool,
    /// Set when sign-in through an OpenID Connect provider is configured.
    pub oidc: Option<Arc<Oidc>>,
    /// GitHub plugin support; `None` when `LOC_PLUGINS=off`.
    pub plugins: Option<Arc<plugins::Plugins>>,
    /// Set when passkeys are on (`LOC_PASSKEYS=on`).
    pub passkeys: Option<Arc<Passkeys>>,
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .merge(routes::auth::router())
        .merge(routes::sync::router())
        .merge(routes::login::router())
        .merge(routes::oidc::router())
        .merge(routes::passkeys::router())
        .merge(routes::web::router())
        .merge(routes::admin::router())
        .merge(routes::plugins::router())
        .merge(routes::stubs::router())
        .with_state(state)
}

/// `500 {"status":"failed"}`.
pub fn internal_error() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"status": "failed"})),
    )
        .into_response()
}

pub fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"status": "failed", "message": "unauthorized"})),
    )
        .into_response()
}

/// Runs blocking DB work off the async threads; a panic becomes a 500.
pub async fn blocking<T, F>(f: F) -> Result<T, Response>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f).await.map_err(|e| {
        tracing::error!("blocking task failed: {e}");
        internal_error()
    })
}

/// The token from `Authorization: Bearer <token>`, if present.
pub fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let (scheme, rest) = v.split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then(|| rest.trim())
        })
        .filter(|t| !t.is_empty())
}

/// Authenticated caller, from `Authorization: Bearer <access token>`.
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user_id: String,
    pub session_id: String,
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let Some(token) = bearer(&parts.headers).map(str::to_string) else {
            debug::step(|| format!("asked for {} without being signed in", parts.uri.path()));
            return Err(unauthorized());
        };
        let (db, secret, now) = (state.db.clone(), state.secret.clone(), (state.clock)());
        let why = debug::on().then(|| tokens::refusal(&secret, now, &token));
        let result = blocking(move || {
            let user_id = tokens::verify_access(&db, &secret, now, &token)?;
            let session_id =
                tokens::session_of(&secret, &token).ok_or(tokens::TokenError::Unauthorized)?;
            Ok::<_, tokens::TokenError>((user_id, session_id))
        })
        .await?;
        match result {
            Ok((user_id, session_id)) => {
                if debug::on() {
                    let (db, id) = (state.db.clone(), user_id.clone());
                    if let Ok(u) = blocking(move || accounts::find_by_id(&db, &id)).await? {
                        debug::user(&u.username);
                    }
                }
                Ok(AuthUser {
                    user_id,
                    session_id,
                })
            }
            Err(tokens::TokenError::Internal) => Err(internal_error()),
            Err(_) => {
                match why {
                    Some(tokens::Refusal::Expired) => debug::step(|| {
                        "the sign-in is over an hour old; OrcaSlicer renews it by itself".into()
                    }),
                    Some(tokens::Refusal::Ended) => debug::problem(
                        || {
                            "this sign-in was ended on the server (signed out, password reset or \
                            account deleted)"
                                .into()
                        },
                        "Sign in again in OrcaSlicer.",
                    ),
                    Some(tokens::Refusal::Foreign) => debug::problem(
                        || {
                            "this sign-in was not made by this server, or the server's database \
                            was replaced since"
                                .into()
                        },
                        "Sign out and in again in OrcaSlicer.",
                    ),
                    None => {}
                }
                Err(unauthorized())
            }
        }
    }
}

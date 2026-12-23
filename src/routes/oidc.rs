//! The OpenID Connect sign-in in the system browser. `start` sends the browser
//! to the provider and `callback` hands the code to OrcaSlicer's loopback listener.

use crate::{
    accounts,
    app::{AppState, blocking},
    debug,
    oidc::{self, Pending},
    routes::login::{HASH_PERMITS, hash_blocking, valid_challenge},
    tokens,
};
use axum::{
    Router,
    extract::{Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Redirect, Response},
    routing::get,
};
use openidconnect::url::Url;
use serde::Deserialize;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/orcaslicer-login/oidc/start", get(start))
        .route("/orcaslicer-login/oidc/callback", get(callback))
}

#[derive(Deserialize)]
struct StartQuery {
    #[serde(default)]
    code_challenge: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    redirect_uri: String,
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
}

/// OrcaSlicer's `http://localhost:<port>/callback` listener, and nothing else.
pub(crate) fn loopback(uri: &str) -> Option<Url> {
    let u = Url::parse(uri).ok()?;
    let local = matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    (u.scheme() == "http"
        && local
        && u.port().is_some()
        && u.path() == "/callback"
        && u.query().is_none())
    .then_some(u)
}

fn page(status: StatusCode, message: &'static str) -> Response {
    let html = format!(
        "<!doctype html><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width\">\
         <title>LocalOrcaCloud</title><p>{message}</p>"
    );
    (status, Html(html)).into_response()
}

fn failed() -> Response {
    page(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Signing in failed. Return to OrcaSlicer and try again.",
    )
}

async fn start(State(st): State<AppState>, Query(q): Query<StartQuery>) -> Response {
    let Some(oidc) = st.oidc.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let target = loopback(&q.redirect_uri);
    let Some(target) = target.filter(|_| {
        valid_challenge(&q.code_challenge) && !q.state.is_empty() && q.state.len() <= 512
    }) else {
        debug::problem(
            || {
                "single sign-on was started with an invalid request (OrcaSlicer must send its own \
                 http://localhost:<port>/callback address and a sign-in challenge)"
                    .into()
            },
            "Start signing in again from OrcaSlicer's Login button; if it keeps happening, update \
             OrcaSlicer.",
        );
        return page(
            StatusCode::BAD_REQUEST,
            "OrcaSlicer sent an invalid sign-in request. Return to OrcaSlicer and try again.",
        );
    };
    let now = (st.clock)();
    match oidc
        .begin(&st.mfa_key, now, q.code_challenge, q.state, target)
        .await
    {
        Ok(url) => {
            debug::step(|| format!("went to {} to sign in", oidc.name()));
            Redirect::to(url.as_str()).into_response()
        }
        Err(e) => {
            tracing::error!("starting the sign-in failed: {e:#}");
            debug::problem(
                || format!("single sign-on could not start with {}: {e:#}", oidc.name()),
                "Check LOC_OIDC_ISSUER and that this server can reach the provider over HTTPS.",
            );
            failed()
        }
    }
}

async fn callback(State(st): State<AppState>, Query(q): Query<CallbackQuery>) -> Response {
    let Some(oidc) = st.oidc.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let now = (st.clock)();
    let Some(pending) = q
        .state
        .as_deref()
        .and_then(|s| oidc::resume(&st.mfa_key, now, s))
    else {
        debug::problem(
            || {
                "single sign-on came back expired or unknown (too slow, used twice, or the \
                 server restarted with a new mfa.key in between)"
                    .into()
            },
            "Start signing in again from OrcaSlicer.",
        );
        return page(
            StatusCode::BAD_REQUEST,
            "This sign-in has expired. Return to OrcaSlicer and try again.",
        );
    };
    let Some(code) = q.code else {
        debug::problem(
            || {
                format!(
                    "{} did not sign the person in (cancelled or refused)",
                    oidc.name()
                )
            },
            "If nobody cancelled: check in the provider that this person may use the LocalOrcaCloud \
             app.",
        );
        return page(
            StatusCode::FORBIDDEN,
            "Signing in was cancelled or refused.",
        );
    };
    let Pending {
        orca_challenge,
        orca_state,
        loopback: mut target,
        nonce,
        verifier,
        ..
    } = pending;
    let claims = match oidc.finish(now, verifier, &nonce, code).await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("finishing the sign-in failed: {e:#}");
            debug::problem(
                || {
                    format!(
                        "single sign-on with {} could not be finished: {e:#}",
                        oidc.name()
                    )
                },
                "Check LOC_OIDC_CLIENT_ID and the client secret, and that the provider lists \
                 https://<this server>/orcaslicer-login/oidc/callback as a redirect URL.",
            );
            return failed();
        }
    };
    let db = st.db.clone();
    let user = hash_blocking(&HASH_PERMITS, move || {
        accounts::sign_in_external(
            &db,
            now,
            claims.issuer(),
            claims.subject(),
            claims.preferred_username().map(|u| u.as_str()),
            claims.name().and_then(|n| n.get(None)).map(|n| n.as_str()),
        )
    })
    .await;
    let user = match user {
        Ok(Ok(u)) => u,
        Ok(Err(e)) => {
            tracing::error!("no account for the signed-in user: {e}");
            debug::problem(
                || format!("the server could not find or create the account: {e}"),
                "See the ERROR line above.",
            );
            return failed();
        }
        Err(r) => return r,
    };
    let user_name = user.username.clone();
    let db = st.db.clone();
    match blocking(move || tokens::issue_auth_code(&db, now, &user.id, &orca_challenge)).await {
        Ok(Ok(code)) => {
            debug::user(&user_name);
            debug::step(|| {
                "signed in through single sign-on; OrcaSlicer itself should now finish signing in"
                    .into()
            });
            target
                .query_pairs_mut()
                .append_pair("code", &code)
                .append_pair("state", &orca_state);
            Redirect::to(target.as_str()).into_response()
        }
        Ok(Err(_)) => failed(),
        Err(r) => r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loopback_callbacks() {
        for ok in [
            "http://localhost:13619/callback",
            "http://127.0.0.1:41172/callback",
            "http://[::1]:41172/callback",
        ] {
            assert!(loopback(ok).is_some(), "{ok}");
        }
        for bad in [
            "",
            "https://localhost:13619/callback",
            "http://evil.example:13619/callback",
            "http://localhost/callback",
            "http://localhost:13619/other",
            "http://localhost:13619/callback?x=1",
            "http://localhost.evil.example:13619/callback",
        ] {
            assert!(loopback(bad).is_none(), "{bad}");
        }
    }
}

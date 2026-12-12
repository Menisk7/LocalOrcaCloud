//! Answers for the Orca Cloud endpoints this server does not implement: an
//! account with nothing subscribed, the cloud-pane info page, and a logged 404
//! for any other `/api/v1/*` call. The plugin endpoints live in
//! `routes::plugins`, which gives these same answers when plugins are off.

use crate::app::{AppState, AuthUser};
use crate::debug;
use axum::{
    Json, Router,
    extract::Request,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{any, delete, get},
};
use serde_json::json;

const EMPTY_ETAG: &str = "\"loc-empty-v1\"";

pub fn router() -> Router<AppState> {
    // Wrong methods on a known /api/v1 path fall to `unhandled` (logged 404)
    // instead of axum's bare 405, so unexpected Orca calls stay visible.
    Router::new()
        .route(
            "/api/v1/subscriptions",
            get(subscriptions).fallback(unhandled),
        )
        .route(
            "/api/v1/subscriptions/{id}",
            delete(no_content).fallback(unhandled),
        )
        .route("/api/v1/printers", get(empty_data).fallback(unhandled))
        .route("/api/v1/{*rest}", any(unhandled))
}

fn failed_body() -> Response {
    (StatusCode::NOT_FOUND, Json(json!({"status": "failed"}))).into_response()
}

pub(crate) async fn failed(_: AuthUser) -> Response {
    failed_body()
}

pub(crate) async fn no_content(_: AuthUser) -> StatusCode {
    StatusCode::NO_CONTENT
}

pub(crate) async fn empty_data(_: AuthUser) -> Json<serde_json::Value> {
    Json(json!({"data": []}))
}

pub(crate) async fn plugins_mine(_: AuthUser) -> Json<serde_json::Value> {
    Json(json!({"data": [], "next_offset": null}))
}

async fn subscriptions(_: AuthUser, headers: HeaderMap) -> Response {
    let matches = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(',')
                .any(|t| t.trim() == EMPTY_ETAG || t.trim() == "*")
        });
    let status = if matches {
        StatusCode::NOT_MODIFIED
    } else {
        StatusCode::OK
    };
    let mut resp = if matches {
        status.into_response()
    } else {
        (status, Json(json!({"data": []}))).into_response()
    };
    resp.headers_mut()
        .insert(header::ETAG, header::HeaderValue::from_static(EMPTY_ETAG));
    resp
}

/// No auth on purpose: a new Orca call must always show up in the logs.
pub(crate) async fn unhandled(req: Request) -> Response {
    tracing::info!(
        method = %req.method(),
        path = %req.uri().path(),
        "unhandled Orca Cloud route"
    );
    debug::problem(
        || {
            format!(
                "OrcaSlicer asked for something this server does not offer: {} {}",
                req.method(),
                req.uri().path()
            )
        },
        "Usually harmless. If a feature is missing, report this line.",
    );
    failed_body()
}

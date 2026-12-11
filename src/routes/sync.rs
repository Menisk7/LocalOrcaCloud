use crate::{
    app::{AppState, AuthUser, blocking, internal_error},
    debug,
    routes::stubs::unhandled,
    sync::{self, Pull, PushError, PushRequest},
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

const PUSH_BODY_LIMIT: usize = 1_048_576;

pub fn router() -> Router<AppState> {
    let push_routes = Router::new()
        .route("/api/v1/sync/push", post(push).fallback(unhandled))
        .route(
            "/api/v1/sync/force-push",
            post(force_push).fallback(unhandled),
        )
        .layer(DefaultBodyLimit::max(PUSH_BODY_LIMIT));
    Router::new()
        .route("/api/v1/health", get(health).fallback(unhandled))
        .route("/api/v1/sync/pull", get(pull).fallback(unhandled))
        .route(
            "/api/v1/sync/delete",
            delete(delete_profile).fallback(unhandled),
        )
        .merge(push_routes)
}

async fn health() -> Json<Value> {
    Json(json!({"status": "ok"}))
}

fn failed(status: StatusCode) -> Response {
    (status, Json(json!({"status": "failed"}))).into_response()
}

#[derive(Deserialize)]
struct PullQuery {
    cursor: Option<i64>,
}

async fn pull(State(st): State<AppState>, user: AuthUser, Query(q): Query<PullQuery>) -> Response {
    let db = st.db.clone();
    match blocking(move || sync::pull(&db, &user.user_id, q.cursor)).await {
        Err(r) => r,
        Ok(Err(e)) => store_error(e),
        Ok(Ok(Pull::NotModified)) => {
            debug::step(|| "synced: nothing new".into());
            StatusCode::NOT_MODIFIED.into_response()
        }
        Ok(Ok(Pull::Changes {
            next_cursor,
            upserts,
            deletes,
        })) => {
            debug::step(|| {
                format!(
                    "synced: got {} changed and {} deleted presets",
                    upserts.len(),
                    deletes.len()
                )
            });
            Json(json!({
                "next_cursor": next_cursor,
                "upserts": upserts,
                "deletes": deletes,
            }))
            .into_response()
        }
    }
}

fn store_error(e: rusqlite::Error) -> Response {
    tracing::error!("sync store error: {e}");
    internal_error()
}

async fn push(State(st): State<AppState>, user: AuthUser, body: Bytes) -> Response {
    do_push(st, user, body, false).await
}

async fn force_push(State(st): State<AppState>, user: AuthUser, body: Bytes) -> Response {
    do_push(st, user, body, true).await
}

async fn do_push(st: AppState, user: AuthUser, body: Bytes, force: bool) -> Response {
    let unreadable = || {
        debug::problem(
            || "sent a preset the server cannot read".into(),
            "Check that OrcaSlicer is up to date.",
        )
    };
    let Ok(req) = serde_json::from_slice::<PushRequest>(&body) else {
        unreadable();
        return failed(StatusCode::BAD_REQUEST);
    };
    if uuid::Uuid::parse_str(&req.id).is_err() || !req.content.is_object() {
        unreadable();
        return failed(StatusCode::BAD_REQUEST);
    }
    let name = req.name.clone();
    let (db, now) = (st.db.clone(), (st.clock)());
    match blocking(move || sync::push(&db, now, &user.user_id, &req, force)).await {
        Err(r) => r,
        Ok(Ok(updated_time)) => {
            debug::step(|| format!("saved the preset \"{name}\""));
            Json(json!({"updated_time": updated_time})).into_response()
        }
        Ok(Err(PushError::Conflict(c))) => {
            debug::problem(
                || {
                    let why = match c.code {
                        sync::CONFLICT_STALE => "another PC changed it first",
                        sync::CONFLICT_DUPLICATE => "there already is one with that name",
                        sync::CONFLICT_DELETED => "another PC deleted it",
                        _ => "it conflicts with the one on the server",
                    };
                    format!("the preset \"{name}\" was not saved: {why}")
                },
                "OrcaSlicer asks which version to keep.",
            );
            (
                StatusCode::CONFLICT,
                Json(json!({"code": c.code, "server_profile": c.server_profile})),
            )
                .into_response()
        }
        Ok(Err(PushError::Store(e))) => store_error(e),
    }
}

#[derive(Deserialize)]
struct DeleteQuery {
    resource: String,
    id: String,
}

async fn delete_profile(
    State(st): State<AppState>,
    user: AuthUser,
    Query(q): Query<DeleteQuery>,
) -> Response {
    if q.resource != "profiles" {
        return failed(StatusCode::BAD_REQUEST);
    }
    let (db, now) = (st.db.clone(), (st.clock)());
    match blocking(move || sync::delete(&db, now, &user.user_id, &q.id)).await {
        Err(r) => r,
        Ok(Ok(true)) => {
            debug::step(|| "deleted a preset".into());
            StatusCode::OK.into_response()
        }
        Ok(Ok(false)) => {
            debug::step(|| "deleted a preset that was already gone".into());
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Err(e)) => store_error(e),
    }
}

#![allow(dead_code)]
use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Request, StatusCode},
};
use http_body_util::BodyExt;
use localorcacloud::{
    accounts,
    app::{AppState, build_router},
    clock, db, tokens,
};
use std::sync::{Arc, atomic::AtomicI64};
use tower::ServiceExt;

pub const NOW_MS: i64 = 1_700_000_000_000;
pub const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

pub fn test_app() -> (Router, AppState, Arc<AtomicI64>) {
    let t = Arc::new(AtomicI64::new(NOW_MS));
    let db = db::open_in_memory();
    let secret = Arc::new(tokens::load_or_create_secret(&db).unwrap());
    let state = AppState {
        db,
        secret,
        clock: clock::fixed(t.clone()),
        registration_open: true,
        https: false,
        login_limiter: Default::default(),
    };
    (build_router(state.clone()), state, t)
}

pub async fn call(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, serde_json::Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    };
    (status, headers, v)
}

pub fn json_post(uri: &str, body: serde_json::Value) -> Request<Body> {
    Request::post(uri)
        .header("apikey", "sb_publishable_x")
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

pub fn authed(
    method: &str,
    uri: &str,
    token: &str,
    body: Option<serde_json::Value>,
) -> Request<Body> {
    let b = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"));
    match body {
        Some(v) => b
            .header("content-type", "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    }
}

/// Creates the user, then exchanges a fresh auth code over HTTP like the slicer.
pub async fn sign_in(app: &Router, state: &AppState, username: &str) -> serde_json::Value {
    let user = accounts::create_user(
        &state.db,
        (state.clock)(),
        username,
        &username.to_uppercase(),
        "correct horse battery",
    )
    .unwrap();
    let code = tokens::issue_auth_code(&state.db, (state.clock)(), &user.id, CHALLENGE).unwrap();
    let (status, _, v) = call(
        app,
        json_post(
            "/auth/v1/token?grant_type=pkce",
            serde_json::json!({"auth_code": code, "code_verifier": VERIFIER}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    v
}

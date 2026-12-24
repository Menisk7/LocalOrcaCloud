#![allow(dead_code)]
pub mod fake_github;
pub mod soft_key;

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use localorcacloud::{
    accounts,
    app::{AppState, build_router},
    clock, db, tokens,
};
use std::sync::{
    Arc,
    atomic::{AtomicI64, Ordering},
};
use tower::ServiceExt;

pub const TEST_KEY: [u8; 32] = [7; 32];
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
        behind_proxy: false,
        login_limiter: Default::default(),
        mfa_key: Arc::new(TEST_KEY),
        password_login: true,
        oidc: None,
        plugins: None,
        passkeys: None,
    };
    (build_router(state.clone()), state, t)
}

/// Like `test_app`, with the plugin feature on against a fake GitHub at
/// `github_api` and a cache under `cache_dir`.
pub fn test_app_with_plugins(
    github_api: &str,
    cache_dir: &std::path::Path,
) -> (Router, AppState, Arc<AtomicI64>) {
    let (_, state, t) = test_app();
    let settings = localorcacloud::config::PluginSettings {
        check_interval_s: 86_400,
        github_token: None,
        github_api: github_api.to_string(),
    };
    let plugins = localorcacloud::plugins::Plugins::new(settings, cache_dir.to_path_buf()).unwrap();
    let state = AppState {
        plugins: Some(Arc::new(plugins)),
        ..state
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

/// Exchanges a fresh auth code for `user_id` over HTTP like the slicer.
async fn exchange_code(app: &Router, state: &AppState, user_id: &str) -> serde_json::Value {
    let code = tokens::issue_auth_code(&state.db, (state.clock)(), user_id, CHALLENGE).unwrap();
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

/// The id of the account `username`, which must exist.
pub fn user_id(state: &AppState, username: &str) -> String {
    accounts::list_users(&state.db)
        .into_iter()
        .find(|u| u.username == username)
        .expect("user exists")
        .id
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
    exchange_code(app, state, &user.id).await
}

/// Moves the test clock forward.
pub fn advance(t: &Arc<AtomicI64>, ms: i64) {
    t.fetch_add(ms, Ordering::SeqCst);
}

/// The code an authenticator holding `secret` shows right now.
pub fn code_now(state: &AppState, secret: &[u8]) -> String {
    localorcacloud::totp::code_at(secret, localorcacloud::totp::step_at((state.clock)()))
}

/// Turns two-step verification on for `username`, then advances the clock 30 s
/// so the code used to confirm cannot be replayed. Returns the raw secret.
pub fn enable_two_step(state: &AppState, t: &Arc<AtomicI64>, username: &str) -> Vec<u8> {
    use localorcacloud::twostep;
    let id = user_id(state, username);
    let now = (state.clock)();
    let setup = twostep::begin_setup(&state.db, &state.mfa_key, now, &id, username).unwrap();
    let secret = data_encoding::BASE32_NOPAD
        .decode(setup.secret.as_bytes())
        .unwrap();
    let code = code_now(state, &secret);
    twostep::confirm_setup(&state.db, &state.mfa_key, now, &id, &code).unwrap();
    advance(t, 30_000);
    secret
}

/// Desktop mints a one-time handoff token for the pane.
pub async fn mint_handoff(app: &Router, token: &str) -> String {
    let (st, _, v) = call(
        app,
        authed("POST", "/api/v1/account/web-session-handoff", token, None),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    v["token_hash"].as_str().unwrap().to_string()
}

/// The pane's request trading a handoff token for a cookie session.
pub fn redeem_req(th: &str) -> Request<Body> {
    Request::post("/web/api/session")
        .header("x-loc-web", "1")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"token_hash": th}).to_string(),
        ))
        .unwrap()
}

/// Trades a fresh handoff for a pane cookie, like the pane does when it opens.
async fn open_pane(app: &Router, token: &str) -> String {
    let th = mint_handoff(app, token).await;
    let (st, h, _) = call(app, redeem_req(&th)).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let set = h[header::SET_COOKIE].to_str().unwrap();
    assert!(set.contains("HttpOnly") && set.contains("SameSite=Lax"));
    // single use
    assert_eq!(call(app, redeem_req(&th)).await.0, StatusCode::UNAUTHORIZED);
    set.split(';').next().unwrap().to_string()
}

/// Creates `username`, signs in like the slicer, then trades a handoff for a
/// pane cookie. Returns (access_token, cookie).
pub async fn pane_session(app: &Router, state: &AppState, username: &str) -> (String, String) {
    let s = sign_in(app, state, username).await;
    let token = s["access_token"].as_str().unwrap().to_string();
    let cookie = open_pane(app, &token).await;
    (token, cookie)
}

/// One more pane session for an account that already exists (another PC).
/// Returns its cookie.
pub async fn another_pane(app: &Router, state: &AppState, username: &str) -> String {
    let s = exchange_code(app, state, &user_id(state, username)).await;
    open_pane(app, s["access_token"].as_str().unwrap()).await
}

/// Creates `username` as an admin: a pane session, two-step verification on,
/// role admin. Returns (user id, cookie, raw two-step secret).
pub async fn admin_pane(
    app: &Router,
    state: &AppState,
    t: &Arc<AtomicI64>,
    username: &str,
) -> (String, String, Vec<u8>) {
    let (_, cookie) = pane_session(app, state, username).await;
    let secret = enable_two_step(state, t, username);
    accounts::set_role(&state.db, username, accounts::Role::Admin).unwrap();
    (user_id(state, username), cookie, secret)
}

/// Unlocks the admin actions of the pane session `cookie` for `minutes`. It
/// first advances the clock 30 s, so the code it sends was not used before.
pub async fn unlock(
    app: &Router,
    state: &AppState,
    t: &Arc<AtomicI64>,
    cookie: &str,
    secret: &[u8],
    minutes: i64,
) {
    advance(t, 30_000);
    let body = serde_json::json!({
        "password": "correct horse battery",
        "code": code_now(state, secret),
        "minutes": minutes,
    });
    let (st, _, v) = call(
        app,
        web_req("POST", "/web/api/admin/unlock", cookie, Some(body)),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
}

/// A pane request with the session cookie and the `x-loc-web` header.
pub fn web_req(
    method: &str,
    uri: &str,
    cookie: &str,
    body: Option<serde_json::Value>,
) -> Request<Body> {
    let b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, cookie)
        .header("x-loc-web", "1");
    match body {
        Some(v) => b
            .header("content-type", "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    }
}

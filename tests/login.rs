mod common;
use axum::{body::Body, http::Request};
use common::*;
use http_body_util::BodyExt;
use localorcacloud::{
    accounts,
    app::{AppState, build_router},
};
use serde_json::json;
use std::sync::atomic::Ordering;
use tower::ServiceExt;

fn signup_body(username: &str, method: &str) -> serde_json::Value {
    json!({"username": username, "display_name": "Duck", "password": "correct horse battery",
           "code_challenge": CHALLENGE, "code_challenge_method": method, "state": "st"})
}

fn signin_body(username: &str, password: &str) -> serde_json::Value {
    json!({"username": username, "password": password,
           "code_challenge": CHALLENGE, "code_challenge_method": "S256", "state": "st"})
}

fn signin_body_totp(username: &str, password: &str, code: &str) -> serde_json::Value {
    let mut b = signin_body(username, password);
    b["totp"] = json!(code);
    b
}

async fn signin(app: &axum::Router, body: serde_json::Value) -> (u16, serde_json::Value) {
    let (s, _, v) = call(app, json_post("/orcaslicer-login/api/signin", body)).await;
    (s.as_u16(), v)
}

const PW: &str = "correct horse battery";

#[tokio::test]
async fn page_is_self_contained() {
    let (app, _, _) = test_app();
    let resp = app
        .oneshot(
            Request::get("/orcaslicer-login?lang=en-US")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let h = resp.headers().clone();
    assert!(h["content-type"].to_str().unwrap().starts_with("text/html"));
    assert_eq!(h["cache-control"], "no-store");
    assert_eq!(
        h["content-security-policy"],
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'"
    );
    let body = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(!body.contains("http://") && !body.contains("https://"));
    assert!(body.contains("get_login_cmd") && body.contains("user_login"));
    assert!(!body.contains("code_verifier"));
}

#[tokio::test]
async fn page_has_passkey_button() {
    let (app, _, _) = test_app();
    let resp = app
        .oneshot(
            Request::get("/orcaslicer-login?lang=en-US")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("Sign in with a passkey"));
    // The address the passkey belongs to comes from the server's config, not from where the window was opened.
    assert!(body.contains("c.passkeys"));
    assert!(body.contains("/passkey/sign-in?code_challenge="));
    assert!(body.contains("thirdparty_login"));
}

#[tokio::test]
async fn signup_code_exchanges_for_session() {
    let (app, _, _) = test_app();
    let (s, _, v) = call(
        &app,
        json_post("/orcaslicer-login/api/signup", signup_body("Duck", "S256")),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let code = v["code"].as_str().unwrap();
    let (s, _, v) = call(
        &app,
        json_post(
            "/auth/v1/token?grant_type=pkce",
            json!({"auth_code": code, "code_verifier": VERIFIER}),
        ),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["user"]["user_metadata"]["username"], "duck");
}

#[tokio::test]
async fn signin_code_exchanges_and_is_case_insensitive() {
    let (app, state, _) = test_app();
    accounts::create_user(&state.db, NOW_MS, "duck", "Duck", "correct horse battery").unwrap();
    let (s, _, v) = call(
        &app,
        json_post(
            "/orcaslicer-login/api/signin",
            signin_body("DUCK", "correct horse battery"),
        ),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    assert!(v["code"].as_str().is_some_and(|c| !c.is_empty()));
}

#[tokio::test]
async fn signin_wrong_password_401() {
    let (app, state, _) = test_app();
    accounts::create_user(&state.db, NOW_MS, "duck", "Duck", "correct horse battery").unwrap();
    let (s, _, v) = call(
        &app,
        json_post("/orcaslicer-login/api/signin", signin_body("duck", "nope")),
    )
    .await;
    assert_eq!(s, 401);
    assert_eq!(v, json!({"error": "bad_credentials"}));
}

#[tokio::test]
async fn signup_errors() {
    let (app, _, _) = test_app();
    let (s, _, v) = call(
        &app,
        json_post("/orcaslicer-login/api/signup", signup_body("a!", "S256")),
    )
    .await;
    assert_eq!(
        (s.as_u16(), v["error"].as_str()),
        (400, Some("invalid_username"))
    );
    let mut b = signup_body("duck", "S256");
    b["password"] = json!("short");
    let (s, _, v) = call(&app, json_post("/orcaslicer-login/api/signup", b)).await;
    assert_eq!(
        (s.as_u16(), v["error"].as_str()),
        (400, Some("weak_password"))
    );
    let (s, _, _) = call(
        &app,
        json_post("/orcaslicer-login/api/signup", signup_body("duck", "S256")),
    )
    .await;
    assert_eq!(s, 200);
    let (s, _, v) = call(
        &app,
        json_post("/orcaslicer-login/api/signup", signup_body("DUCK", "S256")),
    )
    .await;
    assert_eq!(
        (s.as_u16(), v["error"].as_str()),
        (409, Some("username_taken"))
    );
    let mut b = signup_body("duck2", "S256");
    b["code_challenge"] = json!("");
    let (s, _, _) = call(&app, json_post("/orcaslicer-login/api/signup", b)).await;
    assert_eq!(s, 400);
}

#[tokio::test]
async fn registration_closed_blocks_signup_not_signin() {
    let (_, state, _) = test_app();
    accounts::create_user(&state.db, NOW_MS, "duck", "Duck", "correct horse battery").unwrap();
    let closed = AppState {
        registration_open: false,
        ..state
    };
    let app = build_router(closed);
    let (s, _, v) = call(
        &app,
        json_post("/orcaslicer-login/api/signup", signup_body("new", "S256")),
    )
    .await;
    assert_eq!(
        (s.as_u16(), v["error"].as_str()),
        (403, Some("registration_closed"))
    );
    let (s, _, v) = call(
        &app,
        Request::get("/orcaslicer-login/api/config")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(v["registration_open"], false);
    let (s, _, _) = call(
        &app,
        json_post(
            "/orcaslicer-login/api/signin",
            signin_body("duck", "correct horse battery"),
        ),
    )
    .await;
    assert_eq!(s, 200);
}

#[tokio::test]
async fn plain_challenge_method_rejected() {
    let (app, state, _) = test_app();
    accounts::create_user(&state.db, NOW_MS, "duck", "Duck", "correct horse battery").unwrap();
    let (s, _, v) = call(
        &app,
        json_post("/orcaslicer-login/api/signup", signup_body("x1y", "plain")),
    )
    .await;
    assert_eq!(
        (s.as_u16(), v["error"].as_str()),
        (400, Some("unsupported_challenge_method"))
    );
    let mut b = signin_body("duck", "wrong");
    b["code_challenge_method"] = json!("plain");
    let (s, _, v) = call(&app, json_post("/orcaslicer-login/api/signin", b)).await;
    assert_eq!(
        (s.as_u16(), v["error"].as_str()),
        (400, Some("unsupported_challenge_method"))
    );
}

#[tokio::test]
async fn eleventh_failed_signin_is_429() {
    let (app, state, t) = test_app();
    accounts::create_user(&state.db, NOW_MS, "duck", "Duck", "correct horse battery").unwrap();
    let bad = || json_post("/orcaslicer-login/api/signin", signin_body("duck", "wrong"));
    for _ in 0..10 {
        let (s, _, _) = call(&app, bad()).await;
        assert_eq!(s, 401);
    }
    let (s, _, v) = call(&app, bad()).await;
    assert_eq!(s, 429);
    assert_eq!(v, json!({"error": "too_many_attempts"}));
    let (s, _, _) = call(
        &app,
        json_post(
            "/orcaslicer-login/api/signin",
            signin_body("DUCK", "correct horse battery"),
        ),
    )
    .await;
    assert_eq!(s, 429);
    t.fetch_add(60_001, Ordering::SeqCst);
    let (s, _, _) = call(&app, bad()).await;
    assert_eq!(s, 401);
}

fn from_ip(mut req: Request<Body>, ip: [u8; 4]) -> Request<Body> {
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            ip, 40000,
        ))));
    req
}

#[tokio::test]
async fn per_ip_failure_cap_spans_usernames() {
    let (app, _, _) = test_app();
    let a = [10, 0, 0, 1];
    for i in 0..30 {
        let req = json_post(
            "/orcaslicer-login/api/signin",
            signin_body(&format!("user{i}"), "wrong"),
        );
        let (s, _, _) = call(&app, from_ip(req, a)).await;
        assert_eq!(s, 401, "attempt {i}");
    }
    let req = json_post(
        "/orcaslicer-login/api/signin",
        signin_body("fresh", "wrong"),
    );
    let (s, _, v) = call(&app, from_ip(req, a)).await;
    assert_eq!(s, 429);
    assert_eq!(v, json!({"error": "too_many_attempts"}));
    let req = json_post(
        "/orcaslicer-login/api/signin",
        signin_body("fresh", "wrong"),
    );
    let (s, _, _) = call(&app, from_ip(req, [10, 0, 0, 2])).await;
    assert_eq!(s, 401);
}

#[tokio::test]
async fn signup_attempts_are_capped_per_ip() {
    let (app, _, t) = test_app();
    let a = [10, 0, 0, 1];
    for i in 0..10 {
        let mut b = signup_body(&format!("user{i}"), "S256");
        b["password"] = json!("short");
        let req = json_post("/orcaslicer-login/api/signup", b);
        let (s, _, _) = call(&app, from_ip(req, a)).await;
        assert_eq!(s, 400, "attempt {i}");
    }
    let req = json_post("/orcaslicer-login/api/signup", signup_body("late", "S256"));
    let (s, _, v) = call(&app, from_ip(req, a)).await;
    assert_eq!(s, 429);
    assert_eq!(v, json!({"error": "too_many_attempts"}));
    let req = json_post("/orcaslicer-login/api/signup", signup_body("other", "S256"));
    let (s, _, _) = call(&app, from_ip(req, [10, 0, 0, 2])).await;
    assert_eq!(s, 200);
    t.fetch_add(600_001, Ordering::SeqCst);
    let req = json_post("/orcaslicer-login/api/signup", signup_body("late", "S256"));
    let (s, _, _) = call(&app, from_ip(req, a)).await;
    assert_eq!(s, 200);
}

#[tokio::test]
async fn admin_close_signup_applies_without_restart() {
    use axum::http::StatusCode;
    let (app, state, _) = test_app(); // started with registration open
    localorcacloud::settings::set_registration(&state.db, false).unwrap();
    let (s, _, v) = call(
        &app,
        Request::get("/orcaslicer-login/api/config")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        (s, &v["registration_open"]),
        (StatusCode::OK, &json!(false))
    );
    let body = json!({"username": "late", "display_name": "", "password": "long enough pw",
        "code_challenge": CHALLENGE, "code_challenge_method": "S256", "state": "s"});
    let (s, _, v) = call(
        &app,
        json_post("/orcaslicer-login/api/signup", body.clone()),
    )
    .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("registration_closed"))
    );
    localorcacloud::settings::set_registration(&state.db, true).unwrap();
    assert_eq!(
        call(&app, json_post("/orcaslicer-login/api/signup", body))
            .await
            .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn two_step_signin_needs_the_code() {
    let (app, state, t) = test_app();
    accounts::create_user(&state.db, NOW_MS, "duck", "Duck", PW).unwrap();
    let secret = enable_two_step(&state, &t, "duck");

    let (s, v) = signin(&app, signin_body("duck", PW)).await;
    assert_eq!((s, &v), (401, &json!({"error": "totp_required"})));
    assert!(v.get("code").is_none());

    let good = code_now(&state, &secret);
    let (s, v) = signin(&app, signin_body_totp("duck", "wrong password", &good)).await;
    assert_eq!((s, &v), (401, &json!({"error": "bad_credentials"})));

    let (s, v) = signin(&app, signin_body_totp("duck", PW, "000000")).await;
    assert_eq!((s, &v), (401, &json!({"error": "bad_totp"})));
    assert!(v.get("code").is_none());

    let (s, v) = signin(&app, signin_body_totp("duck", PW, &good)).await;
    assert_eq!(s, 200, "{v}");
    assert!(v["code"].as_str().is_some_and(|c| !c.is_empty()));
}

#[tokio::test]
async fn signin_code_cannot_be_replayed() {
    let (app, state, t) = test_app();
    accounts::create_user(&state.db, NOW_MS, "duck", "Duck", PW).unwrap();
    let secret = enable_two_step(&state, &t, "duck");
    let good = code_now(&state, &secret);
    let (s, _) = signin(&app, signin_body_totp("duck", PW, &good)).await;
    assert_eq!(s, 200);
    let (s, v) = signin(&app, signin_body_totp("duck", PW, &good)).await;
    assert_eq!((s, &v), (401, &json!({"error": "bad_totp"})));
}

#[tokio::test]
async fn five_wrong_codes_lock_signin() {
    let (app, state, t) = test_app();
    accounts::create_user(&state.db, NOW_MS, "duck", "Duck", PW).unwrap();
    let secret = enable_two_step(&state, &t, "duck");
    for i in 0..5 {
        let (s, v) = signin(&app, signin_body_totp("duck", PW, "000000")).await;
        assert_eq!((s, &v), (401, &json!({"error": "bad_totp"})), "attempt {i}");
    }
    let good = code_now(&state, &secret);
    let (s, v) = signin(&app, signin_body_totp("duck", PW, &good)).await;
    assert_eq!((s, &v), (429, &json!({"error": "totp_locked"})));
    advance(&t, 15 * 60_000 + 1);
    let good = code_now(&state, &secret);
    let (s, v) = signin(&app, signin_body_totp("duck", PW, &good)).await;
    assert_eq!(s, 200, "{v}");
}

#[tokio::test]
async fn wrong_codes_count_for_the_signin_limiter() {
    let (app, state, t) = test_app();
    accounts::create_user(&state.db, NOW_MS, "duck", "Duck", PW).unwrap();
    enable_two_step(&state, &t, "duck");
    let wrong = || signin(&app, signin_body_totp("duck", PW, "000000"));
    for i in 0..5 {
        let (s, v) = wrong().await;
        assert_eq!((s, &v), (401, &json!({"error": "bad_totp"})), "attempt {i}");
    }
    for i in 5..10 {
        let (s, v) = wrong().await;
        assert_eq!(
            (s, &v),
            (429, &json!({"error": "totp_locked"})),
            "attempt {i}"
        );
    }
    // Ten failed sign-ins from this address for this username: the limiter
    // answers the next one before anything is checked.
    let (s, v) = wrong().await;
    assert_eq!((s, &v), (429, &json!({"error": "too_many_attempts"})));
}

#[tokio::test]
async fn blank_totp_is_treated_as_missing() {
    let (app, state, t) = test_app();
    accounts::create_user(&state.db, NOW_MS, "duck", "Duck", PW).unwrap();
    let secret = enable_two_step(&state, &t, "duck");
    for blank in ["", "   "] {
        let (s, v) = signin(&app, signin_body_totp("duck", PW, blank)).await;
        assert_eq!(
            (s, &v),
            (401, &json!({"error": "totp_required"})),
            "{blank:?}"
        );
    }
    let good = code_now(&state, &secret);
    let (s, v) = signin(&app, signin_body_totp("duck", PW, &good)).await;
    assert_eq!(s, 200, "{v}");
}

#[tokio::test]
async fn totp_required_is_not_a_failed_attempt() {
    let (app, state, t) = test_app();
    accounts::create_user(&state.db, NOW_MS, "duck", "Duck", PW).unwrap();
    let secret = enable_two_step(&state, &t, "duck");
    for i in 0..20 {
        let (s, v) = signin(&app, signin_body("duck", PW)).await;
        assert_eq!(
            (s, &v),
            (401, &json!({"error": "totp_required"})),
            "attempt {i}"
        );
    }
    let good = code_now(&state, &secret);
    let (s, v) = signin(&app, signin_body_totp("duck", PW, &good)).await;
    assert_eq!(s, 200, "{v}");
}

#[tokio::test]
async fn accounts_without_two_step_ignore_totp() {
    let (app, state, _) = test_app();
    accounts::create_user(&state.db, NOW_MS, "duck", "Duck", PW).unwrap();
    let (s, v) = signin(&app, signin_body_totp("duck", PW, "123456")).await;
    assert_eq!(s, 200, "{v}");
    assert!(v["code"].as_str().is_some());
}

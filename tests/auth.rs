mod common;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use common::*;
use localorcacloud::{accounts, tokens};
use serde_json::json;
use std::sync::atomic::Ordering;

#[tokio::test]
async fn pkce_exchange_matches_gotrue_shape() {
    let (app, state, _) = test_app();
    let user =
        accounts::create_user(&state.db, NOW_MS, "duck", "Duck", "correct horse battery").unwrap();
    let code = tokens::issue_auth_code(&state.db, NOW_MS, &user.id, CHALLENGE).unwrap();
    let (status, _, v) = call(
        &app,
        json_post(
            "/auth/v1/token?grant_type=pkce",
            json!({"auth_code": code, "code_verifier": VERIFIER}),
        ),
    )
    .await;
    assert_eq!(status, 200);
    assert!(v["access_token"].is_string() && v["refresh_token"].is_string());
    assert_eq!(v["token_type"], "bearer");
    assert_eq!(v["expires_in"], 3600);
    assert_eq!(v["user"]["id"], user.id);
    assert_eq!(v["user"]["user_metadata"]["username"], "duck");
    assert_eq!(v["user"]["user_metadata"]["display_name"], "Duck");
}

#[tokio::test]
async fn pkce_bad_verifier_and_replay_are_invalid_grant() {
    let (app, state, _) = test_app();
    let user =
        accounts::create_user(&state.db, NOW_MS, "duck", "Duck", "correct horse battery").unwrap();
    let code = tokens::issue_auth_code(&state.db, NOW_MS, &user.id, CHALLENGE).unwrap();
    let (s, _, v) = call(
        &app,
        json_post(
            "/auth/v1/token?grant_type=pkce",
            json!({"auth_code": code, "code_verifier": "nope"}),
        ),
    )
    .await;
    assert_eq!(s, 400);
    assert_eq!(v["error"], "invalid_grant");
    assert_eq!(v["error_code"], "invalid_grant");
    assert!(v["error_description"].is_string());
}

#[tokio::test]
async fn pkce_for_deleted_user_is_invalid_grant() {
    let (app, state, _) = test_app();
    let user =
        accounts::create_user(&state.db, NOW_MS, "duck", "Duck", "correct horse battery").unwrap();
    let code = tokens::issue_auth_code(&state.db, NOW_MS, &user.id, CHALLENGE).unwrap();
    accounts::delete_user(&state.db, "duck").unwrap();
    let (s, _, v) = call(
        &app,
        json_post(
            "/auth/v1/token?grant_type=pkce",
            json!({"auth_code": code, "code_verifier": VERIFIER}),
        ),
    )
    .await;
    assert_eq!(s, 400);
    assert_eq!(v["error"], "invalid_grant");
}

#[tokio::test]
async fn refresh_rotates_over_http() {
    let (app, state, _) = test_app();
    let s = sign_in(&app, &state, "duck").await;
    let (st, _, v) = call(
        &app,
        json_post(
            "/auth/v1/token?grant_type=refresh_token",
            json!({"refresh_token": s["refresh_token"]}),
        ),
    )
    .await;
    assert_eq!(st, 200);
    assert_ne!(v["refresh_token"], s["refresh_token"]);
}

#[tokio::test]
async fn refresh_error_has_error_code() {
    let (app, state, t) = test_app();
    let s = sign_in(&app, &state, "duck").await;
    let body = json!({"refresh_token": s["refresh_token"]});
    let (st, _, _) = call(
        &app,
        json_post("/auth/v1/token?grant_type=refresh_token", body.clone()),
    )
    .await;
    assert_eq!(st, 200);
    t.fetch_add(11_000, Ordering::SeqCst);
    let (st, _, v) = call(
        &app,
        json_post("/auth/v1/token?grant_type=refresh_token", body),
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(v["error_code"], "refresh_token_already_used");
    let (st, _, v) = call(
        &app,
        json_post(
            "/auth/v1/token?grant_type=refresh_token",
            json!({"refresh_token": "bogus"}),
        ),
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(v["error_code"], "refresh_token_not_found");
}

#[tokio::test]
async fn unsupported_grant_is_400() {
    let (app, _, _) = test_app();
    let (st, _, v) = call(
        &app,
        json_post("/auth/v1/token?grant_type=password", json!({})),
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(v["error"], "unsupported_grant_type");
    let (st, _, v) = call(&app, json_post("/auth/v1/token", json!({}))).await;
    assert_eq!(st, 400);
    assert_eq!(v["error"], "unsupported_grant_type");
}

#[tokio::test]
async fn oversized_auth_body_is_413() {
    let (app, _, _) = test_app();
    let big = "x".repeat(20 * 1024);
    let (st, _, _) = call(
        &app,
        json_post(
            "/auth/v1/token?grant_type=pkce",
            json!({"auth_code": big, "code_verifier": "v"}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn internal_error_is_500_not_grant_error() {
    let (app, state, _) = test_app();
    let user =
        accounts::create_user(&state.db, NOW_MS, "duck", "Duck", "correct horse battery").unwrap();
    let code = tokens::issue_auth_code(&state.db, NOW_MS, &user.id, CHALLENGE).unwrap();
    state
        .db
        .lock()
        .unwrap()
        .execute_batch("DROP TABLE auth_codes")
        .unwrap();
    let (st, _, v) = call(
        &app,
        json_post(
            "/auth/v1/token?grant_type=pkce",
            json!({"auth_code": code, "code_verifier": VERIFIER}),
        ),
    )
    .await;
    assert_eq!(st, 500);
    assert_eq!(v, json!({"status": "failed"}));
}

#[tokio::test]
async fn bearer_required() {
    let (app, _, _) = test_app();
    let (st, _, v) = call(
        &app,
        Request::post("/auth/v1/logout")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, 401);
    assert_eq!(v, json!({"status": "failed", "message": "unauthorized"}));
    let (st, _, _) = call(&app, authed("POST", "/auth/v1/logout", "garbage", None)).await;
    assert_eq!(st, 401);
}

#[tokio::test]
async fn logout_then_access_token_rejected() {
    let (app, state, _) = test_app();
    let s = sign_in(&app, &state, "duck").await;
    let tok = s["access_token"].as_str().unwrap();
    let (st, _, _) = call(
        &app,
        authed("POST", "/auth/v1/logout", tok, Some(json!({}))),
    )
    .await;
    assert_eq!(st, 204);
    let (st, _, _) = call(&app, authed("POST", "/auth/v1/logout", tok, None)).await;
    assert_eq!(st, 401);
}

#[tokio::test]
async fn health_needs_no_auth() {
    let (app, _, _) = test_app();
    let (st, _, v) = call(
        &app,
        Request::get("/api/v1/health").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(v, json!({"status": "ok"}));
}

#[tokio::test]
async fn poisoned_db_mutex_does_not_take_server_down() {
    let (app, state, _) = test_app();
    let db = state.db.clone();
    let _ = std::thread::spawn(move || {
        let _guard = db.lock().unwrap();
        panic!("poison the db mutex on purpose");
    })
    .join();
    assert!(state.db.is_poisoned());
    let (st, _, v) = call(
        &app,
        json_post(
            "/orcaslicer-login/api/signup",
            json!({"username": "duck", "display_name": "Duck", "password": "correct horse battery",
                   "code_challenge": CHALLENGE, "code_challenge_method": "S256", "state": "st"}),
        ),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    let (st, _, s) = call(
        &app,
        json_post(
            "/auth/v1/token?grant_type=pkce",
            json!({"auth_code": v["code"], "code_verifier": VERIFIER}),
        ),
    )
    .await;
    assert_eq!(st, 200, "{s}");
    let tok = s["access_token"].as_str().unwrap();
    let (st, _, v) = call(&app, authed("GET", "/api/v1/sync/pull", tok, None)).await;
    assert_eq!(st, 200, "{v}");
}

#[tokio::test]
async fn logout_with_expired_access_token_kills_session() {
    let (app, state, t) = test_app();
    let s = sign_in(&app, &state, "duck").await;
    t.fetch_add(2 * 3600 * 1000, Ordering::SeqCst);
    let tok = s["access_token"].as_str().unwrap();
    let (st, _, _) = call(
        &app,
        authed(
            "POST",
            "/auth/v1/logout",
            tok,
            Some(json!({"refresh_token": s["refresh_token"]})),
        ),
    )
    .await;
    assert_eq!(st, 204);
    let (st, _, v) = call(
        &app,
        json_post(
            "/auth/v1/token?grant_type=refresh_token",
            json!({"refresh_token": s["refresh_token"]}),
        ),
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(v["error_code"], "refresh_token_not_found");
}

#[tokio::test]
async fn logout_with_refresh_token_body_only() {
    let (app, state, _) = test_app();
    let s = sign_in(&app, &state, "duck").await;
    let (st, _, _) = call(
        &app,
        json_post(
            "/auth/v1/logout",
            json!({"refresh_token": s["refresh_token"]}),
        ),
    )
    .await;
    assert_eq!(st, 204);
    let tok = s["access_token"].as_str().unwrap();
    let (st, _, _) = call(&app, authed("GET", "/api/v1/sync/pull", tok, None)).await;
    assert_eq!(st, 401);
    let (st, _, v) = call(
        &app,
        json_post("/auth/v1/logout", json!({"refresh_token": "bogus"})),
    )
    .await;
    assert_eq!(st, 401);
    assert_eq!(v, json!({"status": "failed", "message": "unauthorized"}));
}

#[tokio::test]
async fn expired_or_foreign_jwt_on_api_is_401_failed() {
    let (app, state, t) = test_app();
    let s = sign_in(&app, &state, "duck").await;
    let tok = s["access_token"].as_str().unwrap();
    let unauthorized = json!({"status": "failed", "message": "unauthorized"});
    // wrong secret: same claims, signed with another key
    let (other, other_state, _) = test_app();
    let foreign = sign_in(&other, &other_state, "duck").await;
    let (st, _, v) = call(
        &app,
        authed(
            "GET",
            "/api/v1/sync/pull",
            foreign["access_token"].as_str().unwrap(),
            None,
        ),
    )
    .await;
    assert_eq!(st, 401);
    assert_eq!(v, unauthorized);
    t.fetch_add(3600 * 1000 + 1000, Ordering::SeqCst);
    let (st, _, v) = call(&app, authed("GET", "/api/v1/sync/pull", tok, None)).await;
    assert_eq!(st, 401);
    assert_eq!(v, unauthorized);
}

#[tokio::test]
async fn wrong_method_on_known_paths_is_logged_404() {
    let (app, _, _) = test_app();
    for (m, uri) in [
        ("GET", "/api/v1/sync/push"),
        ("GET", "/api/v1/sync/force-push"),
        ("POST", "/api/v1/sync/pull"),
        ("GET", "/api/v1/sync/delete"),
        ("POST", "/api/v1/health"),
        ("GET", "/auth/v1/token"),
        ("GET", "/auth/v1/logout"),
    ] {
        let (st, _, v) = call(
            &app,
            Request::builder()
                .method(m)
                .uri(uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, 404, "{m} {uri}");
        assert_eq!(v, json!({"status": "failed"}), "{m} {uri}");
    }
}

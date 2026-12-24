mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use common::*;
use serde_json::json;

const PID: &str = "6f0c1d2e-3a4b-4c5d-8e9f-0a1b2c3d4e5f";

fn web(method: &str, uri: &str, cookie: &str, csrf: bool) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, cookie);
    if csrf {
        b = b.header("x-loc-web", "1");
    }
    b.body(Body::empty()).unwrap()
}

#[tokio::test]
async fn handoff_requires_desktop_token() {
    let (app, _, _) = test_app();
    let req = Request::post("/api/v1/account/web-session-handoff")
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&app, req).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn pane_lists_views_and_deletes_profiles() {
    let (app, state, _) = test_app();
    let (token, cookie) = pane_session(&app, &state, "duck").await;
    let push = json!({"id": PID, "name": "PETG fast",
        "content": {"name": "PETG fast", "type": "filament", "inherits": "Generic PETG", "nozzle_temperature": ["245"]}});
    assert_eq!(
        call(
            &app,
            authed("POST", "/api/v1/sync/push", &token, Some(push))
        )
        .await
        .0,
        StatusCode::OK
    );

    let (st, _, me) = call(&app, web("GET", "/web/api/me", &cookie, false)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me["username"], "duck");
    assert_eq!(me["version"], env!("CARGO_PKG_VERSION"));

    let (_, _, list) = call(&app, web("GET", "/web/api/profiles", &cookie, false)).await;
    assert_eq!(list["data"][0]["name"], "PETG fast");
    assert_eq!(list["data"][0]["type"], "filament");
    assert_eq!(list["data"][0]["inherits"], "Generic PETG");

    let (_, _, one) = call(
        &app,
        web("GET", &format!("/web/api/profiles/{PID}"), &cookie, false),
    )
    .await;
    assert_eq!(one["content"]["nozzle_temperature"], json!(["245"]));

    // Delete needs the header (no cross-site form can send it)...
    assert_eq!(
        call(
            &app,
            web(
                "DELETE",
                &format!("/web/api/profiles/{PID}"),
                &cookie,
                false
            )
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &app,
            web("DELETE", &format!("/web/api/profiles/{PID}"), &cookie, true)
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    // ...and reaches OrcaSlicer as a normal sync delete.
    let (_, _, pull) = call(
        &app,
        authed("GET", "/api/v1/sync/pull?cursor=1", &token, None),
    )
    .await;
    assert_eq!(pull["deletes"], json!([PID]));
    let (_, _, list) = call(&app, web("GET", "/web/api/profiles", &cookie, false)).await;
    assert_eq!(list["data"], json!([]));
}

#[tokio::test]
async fn pane_api_needs_cookie_and_signout_ends_it() {
    let (app, state, _) = test_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    let req = Request::get("/web/api/profiles")
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&app, req).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        call(&app, web("POST", "/web/api/signout", &cookie, true))
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&app, web("GET", "/web/api/me", &cookie, false))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn password_change_checks_current() {
    let (app, state, _) = test_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    let pw = |cur: &str, new: &str| {
        Request::post("/web/api/password")
            .header(header::COOKIE, cookie.as_str())
            .header("x-loc-web", "1")
            .body(Body::from(json!({"current": cur, "new": new}).to_string()))
            .unwrap()
    };
    let (st, _, v) = call(&app, pw("wrong one!!", "new password 123")).await;
    assert_eq!(
        (st, v["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("wrong_password"))
    );
    let (st, _, v) = call(&app, pw("correct horse battery", "short")).await;
    assert_eq!(
        (st, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("weak_password"))
    );
    assert_eq!(
        call(&app, pw("correct horse battery", "new password 123"))
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert!(localorcacloud::accounts::verify_login(&state.db, "duck", "new password 123").is_ok());
}

#[tokio::test]
async fn expired_handoff_is_rejected() {
    let (app, state, clock) = test_app();
    let s = sign_in(&app, &state, "duck").await;
    let token = s["access_token"].as_str().unwrap();
    let (_, _, v) = call(
        &app,
        authed("POST", "/api/v1/account/web-session-handoff", token, None),
    )
    .await;
    clock.fetch_add(
        localorcacloud::web::HANDOFF_TTL_MS + 1,
        std::sync::atomic::Ordering::SeqCst,
    );
    let req = Request::post("/web/api/session")
        .header("x-loc-web", "1")
        .body(Body::from(
            json!({"token_hash": v["token_hash"]}).to_string(),
        ))
        .unwrap();
    assert_eq!(call(&app, req).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn revoke_sessions_ends_the_pane_session() {
    let (app, state, _) = test_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    localorcacloud::accounts::revoke_sessions(&state.db, "duck").unwrap();
    assert_eq!(
        call(&app, web("GET", "/web/api/me", &cookie, false))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn reset_password_ends_the_pane_session() {
    let (app, state, _) = test_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    localorcacloud::accounts::reset_password(&state.db, "duck").unwrap();
    assert_eq!(
        call(&app, web("GET", "/web/api/me", &cookie, false))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn revoke_sessions_voids_a_pending_handoff() {
    let (app, state, _) = test_app();
    let s = sign_in(&app, &state, "duck").await;
    let th = mint_handoff(&app, s["access_token"].as_str().unwrap()).await;
    localorcacloud::accounts::revoke_sessions(&state.db, "duck").unwrap();
    assert_eq!(
        call(&app, redeem_req(&th)).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn revoke_sessions_leaves_other_users_signed_in() {
    let (app, state, _) = test_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    sign_in(&app, &state, "goose").await;
    localorcacloud::accounts::revoke_sessions(&state.db, "goose").unwrap();
    assert_eq!(
        call(&app, web("GET", "/web/api/me", &cookie, false))
            .await
            .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn pane_cookie_is_secure_behind_an_https_proxy() {
    let (app, state, _) = test_app();
    let s = sign_in(&app, &state, "duck").await;
    let th = mint_handoff(&app, s["access_token"].as_str().unwrap()).await;
    let req = Request::post("/web/api/session")
        .header("x-loc-web", "1")
        .header("x-forwarded-proto", "https")
        .body(Body::from(json!({"token_hash": th}).to_string()))
        .unwrap();
    let (st, h, _) = call(&app, req).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let set = h[header::SET_COOKIE].to_str().unwrap();
    assert!(set.split(';').any(|a| a.trim() == "Secure"), "{set}");
}

#[tokio::test]
async fn signout_cookie_is_secure_behind_an_https_proxy() {
    let (app, _, _) = test_app();
    let req = Request::post("/web/api/signout")
        .header("x-loc-web", "1")
        .header("x-forwarded-proto", "https")
        .body(Body::empty())
        .unwrap();
    let (st, h, _) = call(&app, req).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let set = h[header::SET_COOKIE].to_str().unwrap();
    assert!(set.split(';').any(|a| a.trim() == "Secure"), "{set}");
}

#[tokio::test]
async fn pane_page_has_two_step_and_admin_ui() {
    let (app, _, _) = test_app();
    let resp = tower::ServiceExt::oneshot(
        app.clone(),
        Request::get("/app/settings").body(Body::empty()).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), 200);
    let body = String::from_utf8(
        http_body_util::BodyExt::collect(resp.into_body())
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("TWO-STEP VERIFICATION"));
    assert!(body.contains("/web/api/2fa/setup"));
    // The page loads nothing from elsewhere; the only URL-like texts allowed are the SVG namespace
    // and the example in the plugin form.
    let rest = body
        .replace("http://www.w3.org/2000/svg", "")
        .replace("placeholder=\"https://github.com/owner/repo\"", "");
    assert!(!rest.contains("http://") && !rest.contains("https://"));
}

#[tokio::test]
async fn pane_page_has_passkeys_card() {
    let (app, _, _) = test_app();
    let resp = tower::ServiceExt::oneshot(
        app.clone(),
        Request::get("/app/settings").body(Body::empty()).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), 200);
    let body = String::from_utf8(
        http_body_util::BodyExt::collect(resp.into_body())
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("PASSKEYS"));
    // Nothing shows, and nothing is requested, unless the server says passkeys are on.
    assert!(body.contains("me.passkeys_enabled"));
    assert!(body.contains("/web/api/passkeys"));
    assert!(body.contains("/web/api/passkeys/link"));
    assert!(body.contains("/remove"));
    assert!(body.contains("Add a passkey"));
    assert!(
        body.contains("Open this link in your browser on this PC. It works once, for 10 minutes.")
    );
    assert!(body.contains("Copy link"));
    assert!(body.contains("Open in browser"));
    assert!(body.contains("rel=\"noopener\""));
}

/// The way a passkey unlocks the Management page shows only for who has one that can.
#[tokio::test]
async fn pane_page_unlocks_with_a_passkey() {
    let (app, _, _) = test_app();
    let req = Request::get("/app/admin").body(Body::empty()).unwrap();
    let resp = tower::ServiceExt::oneshot(app, req).await.unwrap();
    let body = http_body_util::BodyExt::collect(resp.into_body())
        .await
        .unwrap()
        .to_bytes();
    let body = String::from_utf8(body.to_vec()).unwrap();
    for text in [
        "me.passkeys_enabled && me.passkey_unlock",
        "/web/api/admin/unlock-link",
        "Use a passkey",
        "or with your password and code",
        "Confirm in your browser. This page unlocks by itself.",
        "The link has expired. Try again.",
    ] {
        assert!(body.contains(text), "{text}");
    }
}

#[tokio::test]
async fn cloud_page_has_plugin_ui() {
    let (app, _, _) = test_app();
    let resp = tower::ServiceExt::oneshot(
        app.clone(),
        Request::get("/app/plugins").body(Body::empty()).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), 200);
    let body = String::from_utf8(
        http_body_util::BodyExt::collect(resp.into_body())
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("id=\"plugin-add\""));
    assert!(body.contains("class=\"upd-pill\""));
    assert!(body.contains("/web/api/plugins"));
}

#[tokio::test]
async fn admin_route_serves_the_pane() {
    let (app, _, _) = test_app();
    let resp = tower::ServiceExt::oneshot(
        app.clone(),
        Request::get("/app/admin").body(Body::empty()).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), 200);
    let body = String::from_utf8(
        http_body_util::BodyExt::collect(resp.into_body())
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("Server management"));
    assert!(body.contains("/web/api/admin/overview"));
}

/// The refresh request the slicer sends when its access token is refused.
fn refresh_req(refresh: &str) -> Request<Body> {
    json_post(
        "/auth/v1/token?grant_type=refresh_token",
        json!({"refresh_token": refresh}),
    )
}

#[tokio::test]
async fn sign_out_with_slicer_ends_the_slicer_session_too() {
    let (app, state, _) = test_app();
    let s = sign_in(&app, &state, "duck").await;
    let (token, refresh) = (
        s["access_token"].as_str().unwrap(),
        s["refresh_token"].as_str().unwrap(),
    );
    let th = mint_handoff(&app, token).await;
    let (_, h, _) = call(&app, redeem_req(&th)).await;
    let cookie = h[header::SET_COOKIE].to_str().unwrap().to_string();
    let cookie = cookie.split(';').next().unwrap();
    // Another PC of the same account must stay signed in.
    let other = another_pane(&app, &state, "duck").await;

    let (st, _, _) = call(
        &app,
        web_req(
            "POST",
            "/web/api/signout",
            cookie,
            Some(json!({"slicer": true})),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // The slicer's next request is refused, and so is its refresh: this is
    // what makes OrcaSlicer sign itself out.
    let (st, _, _) = call(
        &app,
        authed("POST", "/api/v1/account/web-session-handoff", token, None),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_ne!(call(&app, refresh_req(refresh)).await.0, StatusCode::OK);
    assert_eq!(
        call(&app, web("GET", "/web/api/me", &other, false)).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn plain_sign_out_leaves_the_slicer_signed_in() {
    let (app, state, _) = test_app();
    let (token, cookie) = pane_session(&app, &state, "duck").await;
    assert_eq!(
        call(&app, web("POST", "/web/api/signout", &cookie, true))
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    mint_handoff(&app, &token).await;
}

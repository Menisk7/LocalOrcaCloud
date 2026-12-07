mod common;

use axum::http::StatusCode;
use common::*;
use localorcacloud::accounts::{self, Role};
use serde_json::json;

const PW: &str = "correct horse battery";

fn decode(secret: &str) -> Vec<u8> {
    data_encoding::BASE32_NOPAD
        .decode(secret.as_bytes())
        .unwrap()
}

#[tokio::test]
async fn setup_enable_disable_round_trip() {
    let (app, state, t) = test_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;

    let (st, _, me) = call(&app, web_req("GET", "/web/api/me", &cookie, None)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me["role"], "user");
    assert_eq!(me["totp_enabled"], false);
    assert!(me["totp_since"].is_null());
    assert_eq!(me["elevated_until"], 0);

    let req = |pw: &str| {
        web_req(
            "POST",
            "/web/api/2fa/setup",
            &cookie,
            Some(json!({"password": pw})),
        )
    };
    let (st, _, v) = call(&app, req("not the password")).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(v["error"], "wrong_password");

    let (st, h, v) = call(&app, req(PW)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(h["cache-control"], "no-store");
    let secret = decode(v["secret"].as_str().unwrap());
    assert!(
        v["otpauth_uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/")
    );
    assert!(v["qr"].as_str().unwrap().starts_with("data:image/"));

    let enable = |code: &str| {
        web_req(
            "POST",
            "/web/api/2fa/enable",
            &cookie,
            Some(json!({"code": code})),
        )
    };
    let (st, _, v) = call(&app, enable("000000")).await;
    assert_eq!(
        (st, v["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("wrong_code"))
    );
    let (st, _, _) = call(&app, enable(&code_now(&state, &secret))).await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (_, _, me) = call(&app, web_req("GET", "/web/api/me", &cookie, None)).await;
    assert_eq!(me["totp_enabled"], true);
    assert_eq!(me["totp_since"], NOW_MS);

    let (st, _, v) = call(&app, req(PW)).await;
    assert_eq!(
        (st, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("already_enabled"))
    );

    advance(&t, 30_000);
    let body = json!({"password": PW, "code": code_now(&state, &secret)});
    let (st, _, _) = call(
        &app,
        web_req("POST", "/web/api/2fa/disable", &cookie, Some(body)),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, _, me) = call(&app, web_req("GET", "/web/api/me", &cookie, None)).await;
    assert_eq!(me["totp_enabled"], false);
}

#[tokio::test]
async fn enable_without_setup_is_400() {
    let (app, state, _) = test_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    let (st, _, v) = call(
        &app,
        web_req(
            "POST",
            "/web/api/2fa/enable",
            &cookie,
            Some(json!({"code": "123456"})),
        ),
    )
    .await;
    assert_eq!(
        (st, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("no_setup"))
    );
}

#[tokio::test]
async fn disable_needs_both_factors() {
    let (app, state, t) = test_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    let secret = enable_two_step(&state, &t, "duck");
    let disable = |pw: &str, code: &str| {
        web_req(
            "POST",
            "/web/api/2fa/disable",
            &cookie,
            Some(json!({"password": pw, "code": code})),
        )
    };
    let code = code_now(&state, &secret);
    let (st, _, v) = call(&app, disable("wrong password", &code)).await;
    assert_eq!(
        (st, v["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("wrong_password"))
    );
    let (st, _, v) = call(&app, disable(PW, "000000")).await;
    assert_eq!(
        (st, v["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("wrong_code"))
    );
    let (st, _, _) = call(&app, disable(PW, &code)).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    // Nothing left to turn off.
    let (st, _, v) = call(&app, disable(PW, &code)).await;
    assert_eq!(
        (st, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("not_enabled"))
    );
}

#[tokio::test]
async fn admin_cannot_turn_two_step_off() {
    let (app, state, t) = test_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    let secret = enable_two_step(&state, &t, "duck");
    accounts::set_role(&state.db, "duck", Role::Admin).unwrap();
    let body = json!({"password": PW, "code": code_now(&state, &secret)});
    let (st, _, v) = call(
        &app,
        web_req("POST", "/web/api/2fa/disable", &cookie, Some(body)),
    )
    .await;
    assert_eq!(
        (st, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("admin_needs_two_step"))
    );
    let (_, _, me) = call(&app, web_req("GET", "/web/api/me", &cookie, None)).await;
    assert_eq!(me["totp_enabled"], true);
    assert_eq!(me["role"], "admin");
}

#[tokio::test]
async fn two_step_calls_need_cookie_and_header() {
    use axum::{body::Body, http::Request};
    let (app, state, _) = test_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    for uri in [
        "/web/api/2fa/setup",
        "/web/api/2fa/enable",
        "/web/api/2fa/disable",
    ] {
        let no_cookie = Request::post(uri)
            .header("x-loc-web", "1")
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let (st, _, v) = call(&app, no_cookie).await;
        assert_eq!(
            (st, v["error"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("signed_out")),
            "{uri}"
        );
        let no_header = Request::post(uri)
            .header("cookie", &cookie)
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let (st, _, v) = call(&app, no_header).await;
        assert_eq!(
            (st, v["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("missing_header")),
            "{uri}"
        );
    }
}

#[tokio::test]
async fn pane_password_guessing_is_throttled() {
    let (app, state, t) = test_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    let (_, other) = pane_session(&app, &state, "teal").await;
    let secret = enable_two_step(&state, &t, "duck");
    let setup = |c: &str, pw: &str| {
        web_req(
            "POST",
            "/web/api/2fa/setup",
            c,
            Some(json!({"password": pw})),
        )
    };

    for _ in 0..10 {
        assert_eq!(
            call(&app, setup(&cookie, "wrong guess")).await.0,
            StatusCode::FORBIDDEN
        );
    }
    let (st, _, v) = call(&app, setup(&cookie, "wrong guess")).await;
    assert_eq!(
        (st, v["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("too_many_attempts"))
    );
    // The right password does not get through while blocked.
    assert_eq!(
        call(&app, setup(&cookie, PW)).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );

    let change = json!({"current": PW, "new": "a brand new passphrase"});
    let (st, _, v) = call(
        &app,
        web_req("POST", "/web/api/password", &cookie, Some(change)),
    )
    .await;
    assert_eq!(
        (st, v["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("too_many_attempts"))
    );
    let body = json!({"password": PW, "code": code_now(&state, &secret)});
    let (st, _, v) = call(
        &app,
        web_req("POST", "/web/api/2fa/disable", &cookie, Some(body)),
    )
    .await;
    assert_eq!(
        (st, v["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("too_many_attempts"))
    );

    // Another account is unaffected.
    assert_eq!(
        call(&app, setup(&other, "wrong guess")).await.0,
        StatusCode::FORBIDDEN
    );

    advance(&t, 60_000);
    let (st, _, v) = call(&app, setup(&cookie, PW)).await;
    assert_eq!(
        (st, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("already_enabled"))
    );
}

#[tokio::test]
async fn change_password_is_throttled() {
    let (app, state, _) = test_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    let change = |current: &str| {
        web_req(
            "POST",
            "/web/api/password",
            &cookie,
            Some(json!({"current": current, "new": "a brand new passphrase"})),
        )
    };
    for _ in 0..10 {
        let (st, _, v) = call(&app, change("wrong guess")).await;
        assert_eq!(
            (st, v["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("wrong_password"))
        );
    }
    let (st, _, v) = call(&app, change("wrong guess")).await;
    assert_eq!(
        (st, v["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("too_many_attempts"))
    );
    assert_eq!(
        call(&app, change(PW)).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_wrong_passwords_cannot_outrun_the_limit() {
    let (app, state, _) = test_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    let mut tasks = Vec::new();
    for _ in 0..25 {
        let (app, cookie) = (app.clone(), cookie.clone());
        tasks.push(tokio::spawn(async move {
            let req = web_req(
                "POST",
                "/web/api/2fa/setup",
                &cookie,
                Some(json!({"password": "wrong guess"})),
            );
            let (st, _, v) = call(&app, req).await;
            (st, v["error"].as_str().map(str::to_string))
        }));
    }
    let (mut wrong, mut limited) = (0, 0);
    for t in tasks {
        match t.await.unwrap() {
            (StatusCode::FORBIDDEN, Some(e)) if e == "wrong_password" => wrong += 1,
            (StatusCode::TOO_MANY_REQUESTS, Some(e)) if e == "too_many_attempts" => limited += 1,
            other => panic!("unexpected answer {other:?}"),
        }
    }
    assert!(wrong <= 10, "{wrong} guesses were hashed");
    assert_eq!(wrong + limited, 25);
}

#[tokio::test]
async fn right_passwords_are_not_counted() {
    let (app, state, _) = test_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    for _ in 0..11 {
        let req = web_req(
            "POST",
            "/web/api/2fa/setup",
            &cookie,
            Some(json!({"password": PW})),
        );
        assert_eq!(call(&app, req).await.0, StatusCode::OK);
    }
}

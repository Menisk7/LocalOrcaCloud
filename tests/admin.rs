mod common;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use common::*;
use http_body_util::BodyExt;
use localorcacloud::{
    accounts::{self, Role},
    app::{AppState, build_router},
    db, totp, twostep,
};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicI64, Ordering},
};
use tower::ServiceExt;

const PW: &str = "correct horse battery";
const API: &str = "/web/api/admin";

/// Sends a pane request; returns the status, the `error` code (empty when
/// there is none) and the whole body.
async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, String, Value) {
    let (st, _, v) = call(app, web_req(method, uri, cookie, body)).await;
    let error = v["error"].as_str().unwrap_or_default().to_string();
    (st, error, v)
}

/// `POST /web/api/admin<path>`; returns the status and the `error` code.
async fn post(app: &Router, cookie: &str, path: &str, body: Option<Value>) -> (StatusCode, String) {
    let (st, error, _) = send(app, "POST", &format!("{API}{path}"), cookie, body).await;
    (st, error)
}

fn refused(status: StatusCode, code: &str) -> (StatusCode, String) {
    (status, code.to_string())
}

fn done(status: StatusCode) -> (StatusCode, String) {
    (status, String::new())
}

async fn overview(app: &Router, cookie: &str) -> Value {
    let (st, _, v) = send(app, "GET", &format!("{API}/overview"), cookie, None).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    v
}

/// The entry for `username` in an overview, if it is listed.
fn account<'a>(overview: &'a Value, username: &str) -> Option<&'a Value> {
    overview["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["username"] == username)
}

/// The keys of a JSON object, sorted.
fn keys(v: &Value) -> Vec<&str> {
    let mut keys: Vec<_> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    keys
}

/// One request for every admin call, aimed at the account `id`.
fn every_call(id: &str, code: &str) -> Vec<(&'static str, String, Option<Value>)> {
    vec![
        ("GET", "/overview".into(), None),
        (
            "POST",
            "/unlock".into(),
            Some(json!({"password": PW, "code": code, "minutes": 5})),
        ),
        ("POST", "/lock".into(), None),
        ("POST", format!("/users/{id}/signout"), None),
        ("POST", "/signup".into(), Some(json!({"open": false}))),
        (
            "POST",
            format!("/users/{id}/role"),
            Some(json!({"role": "user"})),
        ),
        ("POST", format!("/users/{id}/reset-password"), None),
        ("POST", format!("/users/{id}/reset-2fa"), None),
        (
            "DELETE",
            format!("/users/{id}"),
            Some(json!({"confirm": "teal"})),
        ),
    ]
}

/// The calls that need an unlocked admin, aimed at the account `id`.
fn guarded_calls(id: &str) -> Vec<(&'static str, String, Option<Value>)> {
    every_call(id, "000000")
        .into_iter()
        .filter(|(_, path, _)| {
            !["/overview", "/unlock", "/lock"].contains(&path.as_str())
                && !path.ends_with("/signout")
        })
        .collect()
}

/// Six digits that are not a valid code right now.
fn wrong_code(state: &AppState, secret: &[u8]) -> String {
    let step = totp::step_at((state.clock)());
    ["000000", "111111", "222222"]
        .into_iter()
        .find(|c| (step - 1..=step).all(|s| totp::code_at(secret, s) != *c))
        .unwrap()
        .to_string()
}

async fn try_unlock(
    app: &Router,
    cookie: &str,
    password: &str,
    code: &str,
    minutes: Value,
) -> (StatusCode, String, Value) {
    let body = json!({"password": password, "code": code, "minutes": minutes});
    send(app, "POST", &format!("{API}/unlock"), cookie, Some(body)).await
}

/// Like `common::unlock`, for an account whose password is not the usual one.
async fn unlock_with(
    app: &Router,
    state: &AppState,
    t: &Arc<AtomicI64>,
    cookie: &str,
    secret: &[u8],
    password: &str,
) {
    advance(t, 30_000);
    let code = code_now(state, secret);
    let (st, _, v) = try_unlock(app, cookie, password, &code, json!(5)).await;
    assert_eq!(st, StatusCode::OK, "{v}");
}

/// A harmless call that only an unlocked admin may make.
async fn touch(app: &Router, cookie: &str) -> (StatusCode, String) {
    post(app, cookie, "/signup", Some(json!({"open": true}))).await
}

async fn signin(app: &Router, username: &str, password: &str, code: &str) -> (StatusCode, Value) {
    let body = json!({"username": username, "password": password, "totp": code,
                      "code_challenge": CHALLENGE, "code_challenge_method": "S256"});
    let (st, _, v) = call(app, json_post("/orcaslicer-login/api/signin", body)).await;
    (st, v)
}

async fn signups_open(app: &Router) -> Value {
    let req = Request::get("/orcaslicer-login/api/config")
        .body(Body::empty())
        .unwrap();
    let (st, _, v) = call(app, req).await;
    assert_eq!(st, StatusCode::OK);
    v["registration_open"].clone()
}

/// Status plus everything a client can read: the headers and the body.
async fn raw(app: &Router, req: Request<Body>) -> (StatusCode, String) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let (status, headers) = (resp.status(), format!("{:?}", resp.headers()));
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8_lossy(&bytes).into_owned();
    (status, format!("{headers}\n{body}"))
}

#[tokio::test]
async fn users_get_403_everywhere() {
    let (app, state, t) = test_app();
    let (duck_id, duck, _) = admin_pane(&app, &state, &t, "duck").await;
    let (_, mallard) = pane_session(&app, &state, "mallard").await;
    let (_, teal) = pane_session(&app, &state, "teal").await;
    let mallard_id = user_id(&state, "mallard");
    let teal_id = user_id(&state, "teal");

    for (method, path, body) in every_call(&teal_id, "000000") {
        let (st, error, _) = send(&app, method, &format!("{API}{path}"), &mallard, body).await;
        assert_eq!(
            (st, error.as_str()),
            (StatusCode::FORBIDDEN, "not_admin"),
            "{method} {path}"
        );
    }

    // Neither two-step verification nor an unlock time on the session row
    // makes a user an admin: the role decides.
    let secret = enable_two_step(&state, &t, "mallard");
    db::lock(&state.db)
        .execute(
            "UPDATE web_sessions SET elevated_until = ?1",
            [(state.clock)() + 3_600_000],
        )
        .unwrap();
    let (st, _, me) = send(&app, "GET", "/web/api/me", &mallard, None).await;
    assert_eq!((st, &me["elevated_until"]), (StatusCode::OK, &json!(0)));
    let code = code_now(&state, &secret);
    for id in [&teal_id, &mallard_id, &duck_id] {
        for (method, path, body) in every_call(id, &code) {
            let (st, error, _) = send(&app, method, &format!("{API}{path}"), &mallard, body).await;
            assert_eq!(
                (st, error.as_str()),
                (StatusCode::FORBIDDEN, "not_admin"),
                "{method} {path}"
            );
        }
    }

    // Nothing happened.
    let o = overview(&app, &duck).await;
    assert_eq!(o["accounts"].as_array().unwrap().len(), 3);
    assert_eq!(o["registration_open"], true);
    assert_eq!(account(&o, "duck").unwrap()["role"], "admin");
    assert_eq!(account(&o, "mallard").unwrap()["totp_enabled"], true);
    let (st, _, _) = send(&app, "GET", "/web/api/me", &teal, None).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn admin_calls_need_cookie_and_header() {
    let (app, state, t) = test_app();
    let (duck_id, duck, secret) = admin_pane(&app, &state, &t, "duck").await;
    unlock(&app, &state, &t, &duck, &secret, 5).await;
    for (method, path, body) in every_call(&duck_id, "000000") {
        let uri = format!("{API}{path}");
        let body = body.map(|b| b.to_string()).unwrap_or_default();
        let no_cookie = Request::builder()
            .method(method)
            .uri(&uri)
            .header("x-loc-web", "1")
            .header("content-type", "application/json")
            .body(Body::from(body.clone()))
            .unwrap();
        let (st, _, v) = call(&app, no_cookie).await;
        assert_eq!(
            (st, v["error"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("signed_out")),
            "{method} {path}"
        );
        if method == "GET" {
            continue;
        }
        let no_header = Request::builder()
            .method(method)
            .uri(&uri)
            .header("cookie", &duck)
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let (st, _, v) = call(&app, no_header).await;
        assert_eq!(
            (st, v["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("missing_header")),
            "{method} {path}"
        );
    }
    // The unlock is still there: none of those requests got as far as `lock`.
    assert_eq!(touch(&app, &duck).await, done(StatusCode::NO_CONTENT));
}

#[tokio::test]
async fn locked_admin_can_look_but_not_touch() {
    let (app, state, t) = test_app();
    let (duck_id, duck, _) = admin_pane(&app, &state, &t, "duck").await;
    pane_session(&app, &state, "mallard").await;
    let (teal_token, teal) = pane_session(&app, &state, "teal").await;
    let teal_id = user_id(&state, "teal");

    let before = overview(&app, &duck).await;
    assert_eq!(before["registration_open"], true);
    assert_eq!(before["elevated_until"], 0);
    let accounts = before["accounts"].as_array().unwrap();
    let names: Vec<_> = accounts.iter().map(|a| a["username"].clone()).collect();
    assert_eq!(names, ["duck", "mallard", "teal"]);
    assert_eq!(
        accounts[0],
        json!({"id": duck_id, "username": "duck", "display_name": "DUCK", "role": "admin",
               "totp_enabled": true, "created_at": NOW_MS})
    );
    assert_eq!(accounts[1]["role"], "user");
    assert_eq!(accounts[1]["totp_enabled"], false);
    assert_eq!(accounts[2]["id"], teal_id);
    for a in accounts {
        assert_eq!(a.as_object().unwrap().len(), 6, "{a}");
    }

    for (method, path, body) in guarded_calls(&teal_id) {
        let (st, error, _) = send(&app, method, &format!("{API}{path}"), &duck, body).await;
        assert_eq!(
            (st, error.as_str()),
            (StatusCode::FORBIDDEN, "locked"),
            "{method} {path}"
        );
    }
    assert_eq!(overview(&app, &duck).await, before);
    assert_eq!(signups_open(&app).await, true);
    let (st, _, _) = send(&app, "GET", "/web/api/me", &teal, None).await;
    assert_eq!(st, StatusCode::OK);

    // Signing an account out needs no unlock: the desktop session and the pane session end.
    let uri = format!("{API}/users/{teal_id}/signout");
    let (st, _, v) = send(&app, "POST", &uri, &duck, None).await;
    assert_eq!((st, &v), (StatusCode::OK, &json!({"sessions": 2})));
    let (st, error, _) = send(&app, "GET", "/web/api/me", &teal, None).await;
    assert_eq!(
        (st, error.as_str()),
        (StatusCode::UNAUTHORIZED, "signed_out")
    );
    let pull = authed("GET", "/api/v1/sync/pull", &teal_token, None);
    assert_eq!(call(&app, pull).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        post(&app, &duck, "/users/nope/signout", None).await,
        refused(StatusCode::NOT_FOUND, "not_found")
    );

    // An admin may sign out their own account, which ends this session too.
    let uri = format!("{API}/users/{duck_id}/signout");
    let (st, _, v) = send(&app, "POST", &uri, &duck, None).await;
    assert_eq!((st, &v), (StatusCode::OK, &json!({"sessions": 2})));
    let (st, error, _) = send(&app, "GET", &format!("{API}/overview"), &duck, None).await;
    assert_eq!(
        (st, error.as_str()),
        (StatusCode::UNAUTHORIZED, "signed_out")
    );
}

#[tokio::test]
async fn unlock_needs_password_and_code() {
    let (app, state, t) = test_app();
    let (_, duck, secret) = admin_pane(&app, &state, &t, "duck").await;
    advance(&t, 30_000);
    let code = code_now(&state, &secret);
    let wrong = wrong_code(&state, &secret);

    for minutes in [json!(7), json!(0), json!(-5), json!(481), json!("5")] {
        let (st, error, _) = try_unlock(&app, &duck, PW, &code, minutes.clone()).await;
        assert_eq!(
            (st, error.as_str()),
            (StatusCode::BAD_REQUEST, "invalid_request"),
            "{minutes}"
        );
    }
    let body = json!({"password": PW, "minutes": 5});
    assert_eq!(
        post(&app, &duck, "/unlock", Some(body)).await,
        refused(StatusCode::BAD_REQUEST, "invalid_request")
    );

    let (st, _, wrong_password) =
        try_unlock(&app, &duck, "not the password", &code, json!(5)).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(wrong_password, json!({"error": "wrong_password_or_code"}));
    let (st, _, wrong_code) = try_unlock(&app, &duck, PW, &wrong, json!(5)).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(wrong_code, wrong_password);
    assert_eq!(overview(&app, &duck).await["elevated_until"], 0);
    assert_eq!(
        touch(&app, &duck).await,
        refused(StatusCode::FORBIDDEN, "locked")
    );

    // The code was not used up by the refused attempts.
    let until = (state.clock)() + 5 * 60_000;
    let (st, _, v) = try_unlock(&app, &duck, PW, &code, json!(5)).await;
    assert_eq!(
        (st, &v),
        (StatusCode::OK, &json!({"elevated_until": until}))
    );
    assert_eq!(overview(&app, &duck).await["elevated_until"], until);
    let (_, _, me) = send(&app, "GET", "/web/api/me", &duck, None).await;
    assert_eq!(me["elevated_until"], until);
    assert_eq!(touch(&app, &duck).await, done(StatusCode::NO_CONTENT));

    // A code works once.
    let (st, error, _) = try_unlock(&app, &duck, PW, &code, json!(480)).await;
    assert_eq!(
        (st, error.as_str()),
        (StatusCode::FORBIDDEN, "wrong_password_or_code")
    );
    assert_eq!(overview(&app, &duck).await["elevated_until"], until);
}

#[tokio::test]
async fn unlock_lengths() {
    let (app, state, t) = test_app();
    let (_, duck, secret) = admin_pane(&app, &state, &t, "duck").await;
    for minutes in [5, 10, 15, 480] {
        unlock(&app, &state, &t, &duck, &secret, minutes).await;
        let until = (state.clock)() + minutes * 60_000;
        assert_eq!(overview(&app, &duck).await["elevated_until"], until);

        advance(&t, minutes * 60_000 - 1);
        assert_eq!(
            touch(&app, &duck).await,
            done(StatusCode::NO_CONTENT),
            "{minutes}"
        );
        advance(&t, 1);
        assert_eq!((state.clock)(), until);
        assert_eq!(
            touch(&app, &duck).await,
            refused(StatusCode::FORBIDDEN, "locked"),
            "{minutes}"
        );
        assert_eq!(overview(&app, &duck).await["elevated_until"], 0);
    }
}

#[tokio::test]
async fn wrong_password_does_not_burn_the_code_lockout() {
    let (app, state, t) = test_app();
    let (duck_id, duck, secret) = admin_pane(&app, &state, &t, "duck").await;
    advance(&t, 30_000);
    let code = code_now(&state, &secret);
    for _ in 0..6 {
        let (st, error, _) = try_unlock(&app, &duck, "not the password", &code, json!(5)).await;
        assert_eq!(
            (st, error.as_str()),
            (StatusCode::FORBIDDEN, "wrong_password_or_code")
        );
    }
    let counted: (i64, i64) = db::lock(&state.db)
        .query_row(
            "SELECT failures, locked_until FROM user_totp WHERE user_id = ?1",
            [&duck_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(counted, (0, 0));
    let (st, _, v) = try_unlock(&app, &duck, PW, &code, json!(5)).await;
    assert_eq!(st, StatusCode::OK, "{v}");
}

#[tokio::test]
async fn unlock_password_guessing_is_throttled() {
    let (app, state, t) = test_app();
    let (_, duck, secret) = admin_pane(&app, &state, &t, "duck").await;
    advance(&t, 30_000);
    let code = code_now(&state, &secret);
    let too_many = (StatusCode::TOO_MANY_REQUESTS, "too_many_attempts");
    for i in 0..10 {
        let (st, error, _) = try_unlock(&app, &duck, "not the password", &code, json!(5)).await;
        assert_eq!(
            (st, error.as_str()),
            (StatusCode::FORBIDDEN, "wrong_password_or_code"),
            "attempt {i}"
        );
    }
    let (st, error, _) = try_unlock(&app, &duck, "not the password", &code, json!(5)).await;
    assert_eq!((st, error.as_str()), too_many);
    // The right password and code do not get through while blocked.
    let (st, error, _) = try_unlock(&app, &duck, PW, &code, json!(5)).await;
    assert_eq!((st, error.as_str()), too_many);
    assert_eq!(overview(&app, &duck).await["elevated_until"], 0);

    advance(&t, 60_000);
    unlock(&app, &state, &t, &duck, &secret, 5).await;
}

#[tokio::test]
async fn five_wrong_codes_lock_unlocking() {
    let (app, state, t) = test_app();
    let (_, duck, secret) = admin_pane(&app, &state, &t, "duck").await;
    advance(&t, 30_000);
    let code = code_now(&state, &secret);
    let wrong = wrong_code(&state, &secret);
    for _ in 0..5 {
        let (st, error, _) = try_unlock(&app, &duck, PW, &wrong, json!(5)).await;
        assert_eq!(
            (st, error.as_str()),
            (StatusCode::FORBIDDEN, "wrong_password_or_code")
        );
    }
    let (st, error, _) = try_unlock(&app, &duck, PW, &code, json!(5)).await;
    assert_eq!(
        (st, error.as_str()),
        (StatusCode::TOO_MANY_REQUESTS, "totp_locked")
    );
    // Without the password nobody learns that the code is locked.
    let (st, error, _) = try_unlock(&app, &duck, "not the password", &code, json!(5)).await;
    assert_eq!(
        (st, error.as_str()),
        (StatusCode::FORBIDDEN, "wrong_password_or_code")
    );
    assert_eq!(overview(&app, &duck).await["elevated_until"], 0);

    advance(&t, twostep::LOCK_MS);
    unlock(&app, &state, &t, &duck, &secret, 5).await;
}

#[tokio::test]
async fn unlock_is_per_pane_session() {
    let (app, state, t) = test_app();
    let (_, first, secret) = admin_pane(&app, &state, &t, "duck").await;
    let second = another_pane(&app, &state, "duck").await;
    unlock(&app, &state, &t, &first, &secret, 15).await;

    assert_eq!(touch(&app, &first).await, done(StatusCode::NO_CONTENT));
    assert_eq!(
        touch(&app, &second).await,
        refused(StatusCode::FORBIDDEN, "locked")
    );
    assert_eq!(overview(&app, &second).await["elevated_until"], 0);
    assert_ne!(overview(&app, &first).await["elevated_until"], 0);

    // Locking one session leaves the other alone.
    assert_eq!(
        post(&app, &second, "/lock", None).await,
        done(StatusCode::NO_CONTENT)
    );
    assert_eq!(touch(&app, &first).await, done(StatusCode::NO_CONTENT));
}

#[tokio::test]
async fn unlock_ends_on_lock_signout_reset_and_demotion() {
    let (app, state, t) = test_app();
    let (duck_id, first, secret) = admin_pane(&app, &state, &t, "duck").await;
    let locked = refused(StatusCode::FORBIDDEN, "locked");
    let signed_out = refused(StatusCode::UNAUTHORIZED, "signed_out");
    let not_admin = refused(StatusCode::FORBIDDEN, "not_admin");
    let ok = done(StatusCode::NO_CONTENT);

    // Locking by hand.
    unlock(&app, &state, &t, &first, &secret, 480).await;
    assert_eq!(touch(&app, &first).await, ok);
    assert_eq!(post(&app, &first, "/lock", None).await, ok);
    assert_eq!(touch(&app, &first).await, locked);
    assert_eq!(overview(&app, &first).await["elevated_until"], 0);

    // Signing out of the pane.
    unlock(&app, &state, &t, &first, &secret, 480).await;
    assert_eq!(touch(&app, &first).await, ok);
    let (st, _, _) = send(&app, "POST", "/web/api/signout", &first, None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(touch(&app, &first).await, signed_out);

    // A password reset from the command line.
    let second = another_pane(&app, &state, "duck").await;
    assert_eq!(touch(&app, &second).await, locked);
    unlock(&app, &state, &t, &second, &secret, 480).await;
    assert_eq!(touch(&app, &second).await, ok);
    let new_pw = accounts::reset_password(&state.db, "duck").unwrap();
    assert_eq!(touch(&app, &second).await, signed_out);

    // Two-step verification turned off from the command line.
    let third = another_pane(&app, &state, "duck").await;
    unlock_with(&app, &state, &t, &third, &secret, &new_pw).await;
    assert_eq!(touch(&app, &third).await, ok);
    accounts::disable_two_step(&state.db, "duck").unwrap();
    assert_eq!(touch(&app, &third).await, not_admin);
    let (st, error, _) = send(&app, "GET", &format!("{API}/overview"), &third, None).await;
    assert_eq!((st, error), not_admin);
    // Becoming an admin again does not bring the old unlock back.
    let secret = enable_two_step(&state, &t, "duck");
    accounts::set_role(&state.db, "duck", Role::Admin).unwrap();
    assert_eq!(touch(&app, &third).await, locked);

    // Being made a normal user from the command line.
    unlock_with(&app, &state, &t, &third, &secret, &new_pw).await;
    assert_eq!(touch(&app, &third).await, ok);
    accounts::set_role(&state.db, "duck", Role::User).unwrap();
    assert_eq!(touch(&app, &third).await, not_admin);
    accounts::set_role(&state.db, "duck", Role::Admin).unwrap();
    assert_eq!(touch(&app, &third).await, locked);

    // An admin without two-step verification cannot come about through the
    // server; if the row is lost anyway, the session counts as locked and
    // cannot be unlocked.
    unlock_with(&app, &state, &t, &third, &secret, &new_pw).await;
    assert_eq!(touch(&app, &third).await, ok);
    db::lock(&state.db)
        .execute("DELETE FROM user_totp WHERE user_id = ?1", [&duck_id])
        .unwrap();
    assert_eq!(touch(&app, &third).await, locked);
    let code = code_now(&state, &secret);
    let (st, error, _) = try_unlock(&app, &third, &new_pw, &code, json!(5)).await;
    assert_eq!(
        (st, error.as_str()),
        (StatusCode::CONFLICT, "totp_not_set_up")
    );
}

#[tokio::test]
async fn change_is_refused_when_the_unlock_runs_out_during_the_request() {
    let (app, state, t) = test_app();
    let (_, duck, secret) = admin_pane(&app, &state, &t, "duck").await;
    let (_, teal) = pane_session(&app, &state, "teal").await;
    let teal_id = user_id(&state, "teal");
    unlock(&app, &state, &t, &duck, &secret, 5).await;
    let before = overview(&app, &duck).await;

    // The same server on a clock that is five minutes ahead from one of its
    // readings on. A request reads the clock three times: to find its
    // session, to see that the session is unlocked, and for the change.
    let (reads, late_from) = (Arc::new(AtomicI64::new(0)), Arc::new(AtomicI64::new(0)));
    let clock = {
        let (t, reads, late_from) = (t.clone(), reads.clone(), late_from.clone());
        move || {
            let reading = reads.fetch_add(1, Ordering::SeqCst) + 1;
            let late = reading >= late_from.load(Ordering::SeqCst);
            t.load(Ordering::SeqCst) + if late { 5 * 60_000 } else { 0 }
        }
    };
    let racing = build_router(AppState {
        clock: Arc::new(clock),
        ..state.clone()
    });
    let set_late_from = |reading: i64| {
        reads.store(0, Ordering::SeqCst);
        late_from.store(reading, Ordering::SeqCst);
    };

    // The unlock runs out after the request was let in.
    for (method, path, body) in guarded_calls(&teal_id) {
        set_late_from(3);
        let (st, error, _) = send(&racing, method, &format!("{API}{path}"), &duck, body).await;
        assert_eq!(
            (st, error.as_str()),
            (StatusCode::FORBIDDEN, "locked"),
            "{method} {path}"
        );
    }
    assert_eq!(overview(&app, &duck).await, before);
    assert_eq!(signups_open(&app).await, true);
    let (st, _, _) = send(&app, "GET", "/web/api/me", &teal, None).await;
    assert_eq!(st, StatusCode::OK);

    // It is the third reading that counts: one later and the change is made.
    set_late_from(4);
    assert_eq!(
        post(&racing, &duck, "/signup", Some(json!({"open": false}))).await,
        done(StatusCode::NO_CONTENT)
    );
    assert_eq!(signups_open(&app).await, false);
}

#[tokio::test]
async fn signup_switch_needs_unlock_and_works() {
    let (app, state, t) = test_app();
    let (_, duck, secret) = admin_pane(&app, &state, &t, "duck").await;
    let switch = |open: Value| post(&app, &duck, "/signup", Some(json!({"open": open})));

    assert_eq!(
        switch(json!(false)).await,
        refused(StatusCode::FORBIDDEN, "locked")
    );
    assert_eq!(signups_open(&app).await, true);

    unlock(&app, &state, &t, &duck, &secret, 5).await;
    assert_eq!(switch(json!(false)).await, done(StatusCode::NO_CONTENT));
    assert_eq!(signups_open(&app).await, false);
    assert_eq!(overview(&app, &duck).await["registration_open"], false);

    for bad in [Some(json!({"open": "yes"})), Some(json!({})), None] {
        assert_eq!(
            post(&app, &duck, "/signup", bad).await,
            refused(StatusCode::BAD_REQUEST, "invalid_request")
        );
    }
    assert_eq!(signups_open(&app).await, false);

    assert_eq!(switch(json!(true)).await, done(StatusCode::NO_CONTENT));
    assert_eq!(signups_open(&app).await, true);
    assert_eq!(overview(&app, &duck).await["registration_open"], true);
}

#[tokio::test]
async fn role_changes() {
    let (app, state, t) = test_app();
    let (duck_id, duck, secret) = admin_pane(&app, &state, &t, "duck").await;
    let (_, mallard) = pane_session(&app, &state, "mallard").await;
    let mallard_id = user_id(&state, "mallard");
    unlock(&app, &state, &t, &duck, &secret, 15).await;
    let set = |id: &str, role: &str| {
        let path = format!("/users/{id}/role");
        let body = Some(json!({"role": role}));
        let (app, duck) = (&app, &duck);
        async move { post(app, duck, &path, body).await }
    };

    assert_eq!(
        set(&mallard_id, "admin").await,
        refused(StatusCode::CONFLICT, "needs_two_step")
    );
    let o = overview(&app, &duck).await;
    assert_eq!(account(&o, "mallard").unwrap()["role"], "user");

    enable_two_step(&state, &t, "mallard");
    assert_eq!(
        set(&mallard_id, "admin").await,
        done(StatusCode::NO_CONTENT)
    );
    let o = overview(&app, &duck).await;
    assert_eq!(account(&o, "mallard").unwrap()["role"], "admin");
    assert_eq!(overview(&app, &mallard).await["elevated_until"], 0);

    assert_eq!(set(&mallard_id, "user").await, done(StatusCode::NO_CONTENT));
    let o = overview(&app, &duck).await;
    assert_eq!(account(&o, "mallard").unwrap()["role"], "user");
    assert_eq!(account(&o, "mallard").unwrap()["totp_enabled"], true);
    let (st, error, _) = send(&app, "GET", &format!("{API}/overview"), &mallard, None).await;
    assert_eq!((st, error.as_str()), (StatusCode::FORBIDDEN, "not_admin"));

    for role in ["user", "admin"] {
        assert_eq!(
            set(&duck_id, role).await,
            refused(StatusCode::CONFLICT, "not_on_yourself")
        );
    }
    assert_eq!(
        set("nope", "user").await,
        refused(StatusCode::NOT_FOUND, "not_found")
    );
    assert_eq!(
        set(&mallard_id, "owner").await,
        refused(StatusCode::BAD_REQUEST, "invalid_request")
    );
    let path = format!("/users/{mallard_id}/role");
    assert_eq!(
        post(&app, &duck, &path, None).await,
        refused(StatusCode::BAD_REQUEST, "invalid_request")
    );
    let o = overview(&app, &duck).await;
    assert_eq!(account(&o, "duck").unwrap()["role"], "admin");
}

#[tokio::test]
async fn reset_password_returns_it_once_and_signs_out() {
    let (app, state, t) = test_app();
    let (duck_id, duck, secret) = admin_pane(&app, &state, &t, "duck").await;
    let (mallard_token, mallard) = pane_session(&app, &state, "mallard").await;
    let mallard_id = user_id(&state, "mallard");
    let mallard_secret = enable_two_step(&state, &t, "mallard");
    unlock(&app, &state, &t, &duck, &secret, 15).await;

    let uri = format!("{API}/users/{mallard_id}/reset-password");
    let (st, h, v) = call(&app, web_req("POST", &uri, &duck, None)).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(h["cache-control"], "no-store");
    assert_eq!(v.as_object().unwrap().len(), 1);
    let new_pw = v["password"].as_str().unwrap().to_string();
    assert_eq!(new_pw.len(), 20);
    assert!(new_pw.chars().all(|c| c.is_ascii_alphanumeric()));

    // Signed out everywhere: the pane and the desktop.
    let (st, error, _) = send(&app, "GET", "/web/api/me", &mallard, None).await;
    assert_eq!(
        (st, error.as_str()),
        (StatusCode::UNAUTHORIZED, "signed_out")
    );
    let pull = authed("GET", "/api/v1/sync/pull", &mallard_token, None);
    assert_eq!(call(&app, pull).await.0, StatusCode::UNAUTHORIZED);

    // The old password is gone, the new one works, and two-step verification
    // is what it was: sign-in still asks for a code of the same secret.
    assert!(twostep::is_enabled(&state.db, &mallard_id).unwrap());
    let code = code_now(&state, &mallard_secret);
    let (st, v) = signin(&app, "mallard", PW, &code).await;
    assert_eq!(
        (st, v["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("bad_credentials"))
    );
    let (st, v) = signin(&app, "mallard", &new_pw, "").await;
    assert_eq!(
        (st, v["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("totp_required"))
    );
    let (st, v) = signin(&app, "mallard", &new_pw, &code).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(v["code"].is_string());

    // Every reset makes a new password; the server keeps none of them.
    let (st, _, v) = send(&app, "POST", &uri, &duck, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_ne!(v["password"], new_pw.as_str());

    let path = format!("/users/{duck_id}/reset-password");
    assert_eq!(
        post(&app, &duck, &path, None).await,
        refused(StatusCode::CONFLICT, "not_on_yourself")
    );
    assert_eq!(
        post(&app, &duck, "/users/nope/reset-password", None).await,
        refused(StatusCode::NOT_FOUND, "not_found")
    );
    // The admin's own password and session are untouched.
    unlock(&app, &state, &t, &duck, &secret, 5).await;
}

/// Redeems an auth code the way OrcaSlicer does; returns the status and the body.
async fn redeem(app: &Router, code: &str) -> (StatusCode, Value) {
    let body = json!({"auth_code": code, "code_verifier": VERIFIER});
    let (st, _, v) = call(app, json_post("/auth/v1/token?grant_type=pkce", body)).await;
    (st, v)
}

/// Signs in with the password alone and returns the auth code, not redeemed.
async fn signin_code(app: &Router, username: &str, password: &str) -> String {
    let (st, v) = signin(app, username, password, "").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    v["code"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn auth_code_issued_before_reset_is_void() {
    let (app, state, t) = test_app();
    let (_, duck, secret) = admin_pane(&app, &state, &t, "duck").await;
    pane_session(&app, &state, "mallard").await;
    pane_session(&app, &state, "teal").await;
    let mallard_id = user_id(&state, "mallard");
    unlock(&app, &state, &t, &duck, &secret, 15).await;
    let teal_code = signin_code(&app, "teal", PW).await;
    let unknown = redeem(&app, "no-such-code").await;
    assert_eq!(unknown.0, StatusCode::BAD_REQUEST);
    assert_eq!(unknown.1["error_code"], "invalid_grant");

    // Somebody signs in as mallard and holds on to the code. Then the
    // password is reset: the code must not turn into a session any more.
    let kept = signin_code(&app, "mallard", PW).await;
    let uri = format!("{API}/users/{mallard_id}/reset-password");
    let (st, _, v) = send(&app, "POST", &uri, &duck, None).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let new_pw = v["password"].as_str().unwrap().to_string();
    assert_eq!(redeem(&app, &kept).await, unknown);

    // The same for a code held across "Sign out everywhere".
    let kept = signin_code(&app, "mallard", &new_pw).await;
    let uri = format!("{API}/users/{mallard_id}/signout");
    let (st, _, v) = send(&app, "POST", &uri, &duck, None).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(redeem(&app, &kept).await, unknown);

    // Signing in afterwards works as before.
    let fresh = signin_code(&app, "mallard", &new_pw).await;
    let (st, v) = redeem(&app, &fresh).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(v["access_token"].is_string());
    // Another account's code was not touched by any of this.
    assert_eq!(redeem(&app, &teal_code).await.0, StatusCode::OK);
}

#[tokio::test]
async fn reset_two_step_and_demotion() {
    let (app, state, t) = test_app();
    let (duck_id, duck, secret) = admin_pane(&app, &state, &t, "duck").await;
    let (mallard_id, mallard, _) = admin_pane(&app, &state, &t, "mallard").await;
    let (_, teal) = pane_session(&app, &state, "teal").await;
    let teal_id = user_id(&state, "teal");
    enable_two_step(&state, &t, "teal");
    unlock(&app, &state, &t, &duck, &secret, 15).await;
    let reset = |id: &str| {
        let uri = format!("{API}/users/{id}/reset-2fa");
        let (app, duck) = (&app, &duck);
        async move {
            let (st, error, v) = send(app, "POST", &uri, duck, None).await;
            (st, error, v)
        }
    };

    let (st, _, v) = reset(&teal_id).await;
    assert_eq!((st, &v), (StatusCode::OK, &json!({"demoted": false})));
    assert!(!twostep::is_enabled(&state.db, &teal_id).unwrap());
    let o = overview(&app, &duck).await;
    assert_eq!(account(&o, "teal").unwrap()["totp_enabled"], false);
    assert_eq!(account(&o, "teal").unwrap()["role"], "user");
    // The account stays signed in.
    let (st, _, me) = send(&app, "GET", "/web/api/me", &teal, None).await;
    assert_eq!((st, &me["totp_enabled"]), (StatusCode::OK, &json!(false)));
    // Nothing left to reset is not an error.
    let (st, _, v) = reset(&teal_id).await;
    assert_eq!((st, &v), (StatusCode::OK, &json!({"demoted": false})));

    let (st, _, v) = reset(&mallard_id).await;
    assert_eq!((st, &v), (StatusCode::OK, &json!({"demoted": true})));
    let o = overview(&app, &duck).await;
    assert_eq!(account(&o, "mallard").unwrap()["role"], "user");
    assert_eq!(account(&o, "mallard").unwrap()["totp_enabled"], false);
    let (st, error, _) = send(&app, "GET", &format!("{API}/overview"), &mallard, None).await;
    assert_eq!((st, error.as_str()), (StatusCode::FORBIDDEN, "not_admin"));

    let (st, error, _) = reset(&duck_id).await;
    assert_eq!(
        (st, error.as_str()),
        (StatusCode::CONFLICT, "not_on_yourself")
    );
    let (st, error, _) = reset("nope").await;
    assert_eq!((st, error.as_str()), (StatusCode::NOT_FOUND, "not_found"));
    let o = overview(&app, &duck).await;
    assert_eq!(account(&o, "duck").unwrap()["role"], "admin");
    assert_eq!(account(&o, "duck").unwrap()["totp_enabled"], true);
}

#[tokio::test]
async fn delete_needs_matching_username() {
    let (app, state, t) = test_app();
    let (duck_id, duck, secret) = admin_pane(&app, &state, &t, "duck").await;
    let (_, mallard) = pane_session(&app, &state, "mallard").await;
    pane_session(&app, &state, "teal").await;
    let mallard_id = user_id(&state, "mallard");
    unlock(&app, &state, &t, &duck, &secret, 15).await;
    let delete = |id: &str, body: Option<Value>| {
        let uri = format!("{API}/users/{id}");
        let (app, duck) = (&app, &duck);
        async move {
            let (st, error, _) = send(app, "DELETE", &uri, duck, body).await;
            (st, error)
        }
    };
    let confirm = |name: &str| Some(json!({"confirm": name}));

    for wrong in ["teal", "", "mallard2", "duck"] {
        assert_eq!(
            delete(&mallard_id, confirm(wrong)).await,
            refused(StatusCode::BAD_REQUEST, "confirm_mismatch"),
            "{wrong:?}"
        );
    }
    for bad in [None, Some(json!({})), Some(json!({"confirm": 1}))] {
        assert_eq!(
            delete(&mallard_id, bad).await,
            refused(StatusCode::BAD_REQUEST, "invalid_request")
        );
    }
    let o = overview(&app, &duck).await;
    assert_eq!(o["accounts"].as_array().unwrap().len(), 3);

    assert_eq!(
        delete(&mallard_id, confirm(" Mallard ")).await,
        done(StatusCode::NO_CONTENT)
    );
    let o = overview(&app, &duck).await;
    assert_eq!(o["accounts"].as_array().unwrap().len(), 2);
    assert!(account(&o, "mallard").is_none());
    let (st, v) = signin(&app, "mallard", PW, "").await;
    assert_eq!(
        (st, v["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("bad_credentials"))
    );
    let (st, error, _) = send(&app, "GET", "/web/api/me", &mallard, None).await;
    assert_eq!(
        (st, error.as_str()),
        (StatusCode::UNAUTHORIZED, "signed_out")
    );

    for id in ["nope", &"x".repeat(300), &mallard_id] {
        assert_eq!(
            delete(id, confirm("mallard")).await,
            refused(StatusCode::NOT_FOUND, "not_found")
        );
    }
    assert_eq!(
        delete(&duck_id, confirm("duck")).await,
        refused(StatusCode::CONFLICT, "not_on_yourself")
    );
    let o = overview(&app, &duck).await;
    assert_eq!(o["accounts"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn two_admins_cannot_remove_each_other() {
    let (app, state, t) = test_app();
    let (duck_id, duck, duck_secret) = admin_pane(&app, &state, &t, "duck").await;
    let (teal_id, teal, teal_secret) = admin_pane(&app, &state, &t, "teal").await;
    unlock(&app, &state, &t, &duck, &duck_secret, 15).await;
    unlock(&app, &state, &t, &teal, &teal_secret, 15).await;
    let not_admin = refused(StatusCode::FORBIDDEN, "not_admin");

    let path = format!("/users/{teal_id}/role");
    assert_eq!(
        post(&app, &duck, &path, Some(json!({"role": "user"}))).await,
        done(StatusCode::NO_CONTENT)
    );

    let path = format!("/users/{duck_id}/role");
    assert_eq!(
        post(&app, &teal, &path, Some(json!({"role": "user"}))).await,
        not_admin
    );
    for (method, path, body) in guarded_calls(&duck_id) {
        let (st, error, _) = send(&app, method, &format!("{API}{path}"), &teal, body).await;
        assert_eq!((st, error), not_admin, "{method} {path}");
    }

    // The pane is refused because the role is read on every request. The
    // change itself checks again, in its own transaction, so it also holds
    // for a request that was already past that point.
    use localorcacloud::admin::{self, AdminError};
    let (db, d, tl) = (&state.db, duck_id.as_str(), teal_id.as_str());
    let now = (state.clock)();
    let session: String = db::lock(db)
        .query_row(
            "SELECT token_hash FROM web_sessions WHERE user_id = ?1",
            [tl],
            |r| r.get(0),
        )
        .unwrap();
    let s = session.as_str();
    assert_eq!(
        admin::set_role(db, tl, s, now, d, Role::User),
        Err(AdminError::NotAdmin)
    );
    assert_eq!(
        admin::reset_two_step(db, tl, s, now, d),
        Err(AdminError::NotAdmin)
    );
    assert_eq!(
        admin::reset_password(db, tl, s, || now, d),
        Err(AdminError::NotAdmin)
    );
    assert_eq!(
        admin::delete_account(db, tl, s, now, d, "duck"),
        Err(AdminError::NotAdmin)
    );
    assert_eq!(
        admin::set_signups(db, tl, s, now, false),
        Err(AdminError::NotAdmin)
    );
    assert_eq!(admin::sign_out(db, tl, d), Err(AdminError::NotAdmin));

    let o = overview(&app, &duck).await;
    let admins: Vec<_> = o["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["role"] == "admin")
        .map(|a| a["username"].clone())
        .collect();
    assert_eq!(admins, ["duck"]);
}

#[tokio::test]
async fn admin_never_sees_presets() {
    const MARKER: &str = "MARKER-7731";
    // The sync API only takes UUIDs as preset ids.
    const PRESET_ID: &str = "77317731-7731-4731-8731-773177317731";
    const ODD_ID: &str = "MARKER-7731-preset";

    let (app, state, t) = test_app();
    let (_, duck, secret) = admin_pane(&app, &state, &t, "duck").await;
    let (mallard_token, mallard) = pane_session(&app, &state, "mallard").await;
    let mallard_id = user_id(&state, "mallard");
    // What the admin is shown while nothing is stored yet.
    let without_presets = overview(&app, &duck).await;

    let content = json!({"name": "MARKER-7731 PETG", "type": "print", "note": MARKER});
    let push = json!({"id": PRESET_ID, "name": "MARKER-7731 PETG", "content": content});
    let (st, _, _) = call(
        &app,
        authed("POST", "/api/v1/sync/push", &mallard_token, Some(push)),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // A second one whose id carries the marker too, stored directly.
    db::lock(&state.db)
        .execute(
            "INSERT INTO profiles(user_id, id, name, content, created_time, updated_time)
             VALUES (?1, ?2, ?3, ?4, 1, 1)",
            [&mallard_id, ODD_ID, "MARKER-7731 PLA", &content.to_string()],
        )
        .unwrap();
    let stored = |state: &AppState| -> (i64, i64) {
        db::lock(&state.db)
            .query_row(
                "SELECT (SELECT count(*) FROM profiles WHERE user_id = ?1),
                        (SELECT count(*) FROM profiles)",
                [&mallard_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
    };
    assert_eq!(stored(&state), (2, 2));
    // The owner does see them, so the marker would show up in a leak.
    let (_, own) = raw(&app, web_req("GET", "/web/api/profiles", &mallard, None)).await;
    assert!(own.contains(MARKER) && own.contains(PRESET_ID) && own.contains(ODD_ID));

    // The admin is shown exactly the same as before: no content, no name and
    // no count either. There is no field one could hide in.
    let with_presets = overview(&app, &duck).await;
    assert_eq!(with_presets, without_presets);
    assert_eq!(
        keys(&with_presets),
        ["accounts", "elevated_until", "registration_open"]
    );
    let listed = with_presets["accounts"].as_array().unwrap();
    assert_eq!(listed.len(), 2);
    for account in listed {
        assert_eq!(
            keys(account),
            [
                "created_at",
                "display_name",
                "id",
                "role",
                "totp_enabled",
                "username"
            ],
            "{account}"
        );
    }

    let mut seen = Vec::new();
    let mut look = async |method: &str, uri: String, body: Option<Value>, expect: StatusCode| {
        let (st, text) = raw(&app, web_req(method, &uri, &duck, body)).await;
        assert_eq!(st, expect, "{method} {uri}: {text}");
        // What the server sent back, next to what was asked (for the message).
        seen.push((format!("{method} {uri}"), text));
    };
    let user = |action: &str| format!("{API}/users/{mallard_id}{action}");
    let (ok, no_content) = (StatusCode::OK, StatusCode::NO_CONTENT);

    advance(&t, 30_000);
    let unlock_body = json!({"password": PW, "code": code_now(&state, &secret), "minutes": 15});
    look("POST", format!("{API}/unlock"), Some(unlock_body), ok).await;
    look("GET", format!("{API}/overview"), None, ok).await;
    look("GET", "/web/api/me".into(), None, ok).await;
    look("GET", "/web/api/profiles".into(), None, ok).await;
    for id in [PRESET_ID, ODD_ID] {
        let uri = format!("/web/api/profiles/{id}");
        look("GET", uri.clone(), None, StatusCode::NOT_FOUND).await;
        look("DELETE", uri, None, StatusCode::NOT_FOUND).await;
    }
    look("POST", user("/signout"), None, ok).await;
    let admin = Some(json!({"role": "admin"}));
    look("POST", user("/role"), admin.clone(), StatusCode::CONFLICT).await;
    enable_two_step(&state, &t, "mallard");
    look("POST", user("/role"), admin, no_content).await;
    look(
        "POST",
        user("/role"),
        Some(json!({"role": "user"})),
        no_content,
    )
    .await;
    look("POST", user("/reset-2fa"), None, ok).await;
    look("POST", user("/reset-password"), None, ok).await;
    let signup = format!("{API}/signup");
    look(
        "POST",
        signup.clone(),
        Some(json!({"open": false})),
        no_content,
    )
    .await;
    look("POST", signup, Some(json!({"open": true})), no_content).await;
    look("GET", format!("{API}/overview"), None, ok).await;
    look("POST", format!("{API}/lock"), None, no_content).await;
    assert_eq!(seen.len(), 18);
    for (asked, text) in &seen {
        assert!(
            !text.contains(MARKER) && !text.contains(PRESET_ID),
            "{asked}: {text}"
        );
    }
    // None of that touched the presets.
    assert_eq!(stored(&state), (2, 2));

    // Deleting the account removes them, unseen.
    unlock(&app, &state, &t, &duck, &secret, 5).await;
    let delete = web_req(
        "DELETE",
        &user(""),
        &duck,
        Some(json!({"confirm": "mallard"})),
    );
    let (st, text) = raw(&app, delete).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert!(!text.contains(MARKER) && !text.contains(PRESET_ID));
    assert_eq!(stored(&state), (0, 0));
}

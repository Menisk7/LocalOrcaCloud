//! What the admin API writes to the log.
//!
//! This file holds a single test on purpose. The log is captured for the
//! test's own thread, and whether a log statement is switched on is decided
//! once per process, by whichever thread reaches it first: a second test here
//! could reach it without a capture and switch it off for this one.

mod common;

use axum::{body::Body, http::Request, http::StatusCode};
use common::*;
use localorcacloud::{
    app::{AppState, build_router},
    passkeys::Passkeys,
    totp, twostep,
};
use serde_json::json;
use std::sync::{Arc, Mutex};

const PW: &str = "correct horse battery";
const WRONG_PW: &str = "not the password";

/// Collects, as bare `message field=value` lines, what this thread logs
/// while the returned guard is alive.
fn capture_log() -> (Arc<Mutex<Vec<u8>>>, tracing::subscriber::DefaultGuard) {
    #[derive(Clone)]
    struct Sink(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let log = Arc::new(Mutex::new(Vec::new()));
    let sink = Sink(log.clone());
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_level(false)
        .with_target(false)
        .with_writer(move || sink.clone())
        .finish();
    (log, tracing::subscriber::set_default(subscriber))
}

#[tokio::test]
async fn refused_unlocks_are_logged_with_the_username_only() {
    let (_, state, t) = test_app();
    let origin = "https://orca.example.org".parse().unwrap();
    let state = AppState {
        passkeys: Some(Arc::new(Passkeys::new(&origin).unwrap())),
        ..state
    };
    let app = build_router(state.clone());
    let (uid, duck, secret) = admin_pane(&app, &state, &t, "duck").await;
    advance(&t, 30_000);
    let code = code_now(&state, &secret);
    // Six digits that are not a valid code right now.
    let step = totp::step_at((state.clock)());
    let wrong = ["000000", "111111", "222222"]
        .into_iter()
        .find(|c| (step - 1..=step).all(|s| totp::code_at(&secret, s) != *c))
        .unwrap();

    let (log, _guard) = capture_log();
    let logged = || String::from_utf8(log.lock().unwrap().clone()).unwrap();
    let refusals = || logged().matches("unlock refused").count();
    let try_unlock = |password: &'static str, code: &str, minutes: i64| {
        let body = json!({"password": password, "code": code, "minutes": minutes});
        let req = web_req("POST", "/web/api/admin/unlock", &duck, Some(body));
        let app = &app;
        async move { call(app, req).await.0 }
    };

    // A request that is not an unlock attempt at all is not a refused one.
    assert_eq!(try_unlock(PW, &code, 7).await, StatusCode::BAD_REQUEST);
    assert_eq!(refusals(), 0);

    // A wrong password, wrong codes, and the lock that five of those cause.
    assert_eq!(try_unlock(WRONG_PW, &code, 5).await, StatusCode::FORBIDDEN);
    assert_eq!(refusals(), 1);
    for n in 2..=6 {
        assert_eq!(try_unlock(PW, wrong, 5).await, StatusCode::FORBIDDEN);
        assert_eq!(refusals(), n);
    }
    let locked = try_unlock(PW, &code, 5).await;
    assert_eq!(locked, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refusals(), 7);
    // Wrong passwords until the account is throttled, and once more.
    for n in 8..=16 {
        assert_eq!(try_unlock(WRONG_PW, &code, 5).await, StatusCode::FORBIDDEN);
        assert_eq!(refusals(), n);
    }
    let throttled = try_unlock(WRONG_PW, &code, 5).await;
    assert_eq!(throttled, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refusals(), 17);

    // An unlock that goes through is logged as that, not as refused.
    advance(&t, twostep::LOCK_MS);
    unlock(&app, &state, &t, &duck, &secret, 5).await;
    assert_eq!(refusals(), 17);

    // The same for a passkey: a link, and an answer that does not pass.
    let mut key = common::soft_key::SoftKey::new();
    let pk = state.passkeys.as_ref().unwrap();
    let login = localorcacloud::accounts::verify_login_by_id(&state.db, &uid, PW).unwrap();
    let now = (state.clock)();
    let link = pk.issue_ticket(&state.db, now, &login).unwrap();
    let (ceremony, _, options) = pk.begin_add(&state.db, now, &link).unwrap();
    let made = key.create("https://orca.example.org", &options).await;
    pk.finish_add(&state.db, now, &link, &ceremony, "Key", &made)
        .unwrap();
    let mut tickets = Vec::new();
    for (good, refused) in [(false, 18), (true, 18)] {
        let body = Some(json!({"minutes": 5}));
        let req = web_req("POST", "/web/api/admin/unlock-link", &duck, body);
        let (st, _, v) = call(&app, req).await;
        assert_eq!(st, StatusCode::OK);
        let ticket = v["url"].as_str().unwrap().split_once("#t=").unwrap().1;
        tickets.push(ticket.to_string());
        let page = |path: &str, body: serde_json::Value| {
            let req = Request::post(format!("/passkey/api/unlock/{path}"))
                .header("content-type", "application/json")
                .header("origin", "https://orca.example.org")
                .body(Body::from(body.to_string()))
                .unwrap();
            let app = app.clone();
            async move { call(&app, req).await }
        };
        let (_, _, v) = page("begin", json!({"ticket": ticket})).await;
        let options = serde_json::from_value(json!({"publicKey": v["options"]})).unwrap();
        let mut answer = key.get("https://orca.example.org", &options).await;
        if !good {
            answer.response.signature.reverse();
        }
        let body = json!({"ticket": ticket, "ceremony": v["ceremony"], "credential": answer});
        let before = logged().matches("action=\"unlock\"").count();
        let (st, _, _) = page("finish", body.clone()).await;
        assert_eq!(st.is_success(), good);
        assert_eq!(refusals(), refused);
        let after = logged().matches("action=\"unlock\"").count();
        assert_eq!(after - before, usize::from(good));
        // A link nobody can be found for names nobody.
        if good {
            assert_eq!(page("finish", body).await.0, StatusCode::GONE);
            assert_eq!(refusals(), refused);
        }
    }

    let text = logged();
    for ticket in &tickets {
        assert!(!text.contains(ticket.as_str()), "{text}");
    }
    for line in text.lines().filter(|l| l.contains("unlock refused")) {
        assert_eq!(line.trim(), "admin unlock refused actor=duck");
    }
    assert!(text.contains("action=\"unlock\""), "{text}");
    // Nothing that was typed is in any line.
    for typed in [PW, WRONG_PW, code.as_str(), wrong] {
        assert!(!text.contains(typed), "{text}");
    }
}

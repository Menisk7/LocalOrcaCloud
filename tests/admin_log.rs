//! What the admin API writes to the log.
//!
//! This file holds a single test on purpose. The log is captured for the
//! test's own thread, and whether a log statement is switched on is decided
//! once per process, by whichever thread reaches it first: a second test here
//! could reach it without a capture and switch it off for this one.

mod common;

use axum::http::StatusCode;
use common::*;
use localorcacloud::{totp, twostep};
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
    let (app, state, t) = test_app();
    let (_, duck, secret) = admin_pane(&app, &state, &t, "duck").await;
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

    let text = logged();
    for line in text.lines().filter(|l| l.contains("unlock refused")) {
        assert_eq!(line.trim(), "admin unlock refused actor=duck");
    }
    assert!(text.contains("action=\"unlock\""), "{text}");
    // Nothing that was typed is in any line.
    for typed in [PW, WRONG_PW, code.as_str(), wrong] {
        assert!(!text.contains(typed), "{text}");
    }
}

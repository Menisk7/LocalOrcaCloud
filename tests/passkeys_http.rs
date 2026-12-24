//! Passkeys over HTTP: the browser pages and their API, and the OrcaCloud
//! tab's calls, with a software authenticator in place of the browser.

mod common;

use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{HeaderMap, Request, StatusCode, header},
};
use common::soft_key::SoftKey;
use common::*;
use http_body_util::BodyExt;
use localorcacloud::{
    accounts, admin,
    app::{AppState, build_router},
    db::lock,
    passkeys::{CEREMONY_TTL_MS, MAX_PER_ACCOUNT, Passkeys, UNLOCK_TTL_MS},
};
use serde_json::{Value, json};
use std::{
    net::SocketAddr,
    sync::{Arc, atomic::AtomicI64},
};
use tower::ServiceExt;
use webauthn_rs::prelude::Url;

const ORIGIN: &str = "https://orca.example.org";
const PW: &str = "correct horse battery";
const UNLOCK_LINK: &str = "/web/api/admin/unlock-link";
const LOOPBACK: &str = "http://localhost:13618/callback";

fn passkey_app() -> (Router, AppState, Arc<AtomicI64>) {
    let (_, state, t) = test_app();
    let state = AppState {
        passkeys: Some(Arc::new(
            Passkeys::new(&Url::parse(ORIGIN).unwrap()).unwrap(),
        )),
        ..state
    };
    (build_router(state.clone()), state, t)
}

fn get(uri: &str) -> Request<Body> {
    Request::get(uri).body(Body::empty()).unwrap()
}

/// What the page at `ORIGIN` sends.
fn browser(path: &str, body: &Value) -> Request<Body> {
    Request::post(format!("/passkey/api/{path}"))
        .header("content-type", "application/json")
        .header("origin", ORIGIN)
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn api(app: &Router, path: &str, body: Value) -> (StatusCode, Value) {
    let (st, _, v) = call(app, browser(path, &body)).await;
    (st, v)
}

fn refused(status: StatusCode, code: &str) -> (StatusCode, Value) {
    (status, json!({"error": code}))
}

async fn pane(app: &Router, uri: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let (st, _, v) = call(app, web_req("POST", uri, cookie, Some(body))).await;
    (st, v)
}

/// The ticket in a fresh link, made in the OrcaCloud tab.
async fn new_ticket(app: &Router, cookie: &str, body: Value) -> String {
    let (st, v) = pane(app, "/web/api/passkeys/link", cookie, body).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let url = v["url"].as_str().unwrap();
    let ticket = url
        .strip_prefix("https://orca.example.org/passkey/add#t=")
        .unwrap_or_else(|| panic!("{url}"));
    assert!(ticket.len() >= 32);
    ticket.to_string()
}

/// Opens the link and makes the passkey, up to what the page sends last.
async fn make(app: &Router, key: &mut SoftKey, ticket: &str) -> Value {
    let (st, v) = api(app, "add/begin", json!({"ticket": ticket})).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let options = serde_json::from_value(json!({"publicKey": v["options"]})).unwrap();
    let made = key.create(ORIGIN, &options).await;
    // As the page sends it.
    let mut credential = serde_json::to_value(&made).unwrap();
    credential["response"]["transports"] = json!(["internal", "made-up"]);
    credential["extensions"] = json!({"credProps": {"rk": true}});
    json!({"ticket": ticket, "ceremony": v["ceremony"], "name": "Laptop", "credential": credential})
}

/// Adds the passkey of a new key to the account of the pane `cookie`.
async fn add(app: &Router, cookie: &str, proof: Value) -> SoftKey {
    let mut key = SoftKey::new();
    let ticket = new_ticket(app, cookie, proof).await;
    let body = make(app, &mut key, &ticket).await;
    let (st, v) = api(app, "add/finish", body).await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{v}");
    key
}

fn from_orca() -> Value {
    json!({"code_challenge": CHALLENGE, "state": "orca & state", "redirect_uri": LOOPBACK})
}

/// The body of `sign-in/finish` for a sign-in started now.
async fn answer(app: &Router, key: &mut SoftKey) -> Value {
    let (st, v) = api(app, "sign-in/begin", from_orca()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(v.get("mediation").is_none());
    let options = serde_json::from_value(json!({"publicKey": v["options"]})).unwrap();
    let credential = key.get(ORIGIN, &options).await;
    json!({"ceremony": v["ceremony"], "credential": credential})
}

/// Signs in with the key and trades the code like OrcaSlicer does.
async fn sign_in_with(app: &Router, key: &mut SoftKey) -> Value {
    let body = answer(app, key).await;
    let (st, v) = api(app, "sign-in/finish", body).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let to = Url::parse(v["redirect"].as_str().unwrap()).unwrap();
    assert!(to.as_str().starts_with("http://localhost:13618/callback?"));
    let query: Vec<(String, String)> = to.query_pairs().into_owned().collect();
    assert_eq!(query.len(), 2);
    assert_eq!(query[0].0, "code");
    assert_eq!(query[1], ("state".into(), "orca & state".into()));
    let (st, _, v) = call(
        app,
        json_post(
            "/auth/v1/token?grant_type=pkce",
            json!({"auth_code": query[0].1, "code_verifier": VERIFIER}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    v
}

async fn rows(app: &Router, cookie: &str) -> Vec<Value> {
    let (st, _, v) = call(app, web_req("GET", "/web/api/passkeys", cookie, None)).await;
    assert_eq!(st, StatusCode::OK);
    v["data"].as_array().unwrap().clone()
}

#[tokio::test]
async fn off_means_not_found() {
    let (app, state, t) = test_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    for uri in [
        "/passkey/add",
        "/passkey/sign-in",
        "/passkey/unlock",
        "/passkey/app.js",
        "/passkey/app.css",
        "/web/api/passkeys",
    ] {
        assert_eq!(call(&app, get(uri)).await.0, StatusCode::NOT_FOUND, "{uri}");
    }
    for path in [
        "add/begin",
        "add/finish",
        "sign-in/begin",
        "sign-in/finish",
        "unlock/begin",
        "unlock/finish",
    ] {
        let (st, _) = api(&app, path, from_orca()).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{path}");
    }
    for uri in ["/web/api/passkeys/link", "/web/api/passkeys/x/remove"] {
        // Signed in or not.
        for cookie in [cookie.as_str(), "loc_web=none"] {
            let got = pane(&app, uri, cookie, json!({"password": PW})).await;
            assert_eq!(got, refused(StatusCode::NOT_FOUND, "not_found"), "{uri}");
        }
    }
    let (_, admins, _) = admin_pane(&app, &state, &t, "teal").await;
    for cookie in [admins.as_str(), cookie.as_str(), "loc_web=none"] {
        let got = pane(&app, UNLOCK_LINK, cookie, json!({"minutes": 5})).await;
        assert_eq!(got, refused(StatusCode::NOT_FOUND, "not_found"));
    }
}

#[tokio::test]
async fn full_add_and_sign_in_over_http() {
    let (app, state, _) = passkey_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    assert_eq!(rows(&app, &cookie).await, Vec::<Value>::new());

    let ticket = new_ticket(&app, &cookie, json!({"password": PW})).await;
    let (st, v) = api(&app, "add/begin", json!({"ticket": ticket})).await;
    assert_eq!((st, &v["username"]), (StatusCode::OK, &json!("duck")));
    assert_eq!(v["options"]["rp"]["id"], "orca.example.org");
    assert_eq!(
        v["options"]["authenticatorSelection"]["userVerification"],
        "required"
    );

    let mut key = SoftKey::new();
    let body = make(&app, &mut key, &ticket).await;
    assert_eq!(
        api(&app, "add/finish", body).await.0,
        StatusCode::NO_CONTENT
    );
    let list = rows(&app, &cookie).await;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["name"], "Laptop");
    assert_eq!(
        (&list[0]["created_at"], &list[0]["last_used_at"]),
        (&json!(NOW_MS), &Value::Null)
    );

    let session = sign_in_with(&app, &mut key).await;
    assert_eq!(session["user"]["user_metadata"]["username"], "duck");
    assert_eq!(rows(&app, &cookie).await[0]["last_used_at"], json!(NOW_MS));

    // Nothing of it works twice.
    let body = answer(&app, &mut key).await;
    assert_eq!(
        api(&app, "sign-in/finish", body.clone()).await.0,
        StatusCode::OK
    );
    assert_eq!(
        api(&app, "sign-in/finish", body).await,
        refused(StatusCode::GONE, "expired")
    );
}

#[tokio::test]
async fn add_link_survives_a_cancel_and_dies_after_success() {
    let (app, state, _) = passkey_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    let ticket = new_ticket(&app, &cookie, json!({"password": PW})).await;
    let mut key = SoftKey::new();
    // The prompt was cancelled: the page never came back with this one.
    make(&app, &mut key, &ticket).await;
    let body = make(&app, &mut key, &ticket).await;
    assert_eq!(
        api(&app, "add/finish", body.clone()).await.0,
        StatusCode::NO_CONTENT
    );
    let expired = refused(StatusCode::GONE, "expired");
    assert_eq!(api(&app, "add/finish", body).await, expired);
    assert_eq!(
        api(&app, "add/begin", json!({"ticket": ticket})).await,
        expired
    );
    assert_eq!(rows(&app, &cookie).await.len(), 1);
}

#[tokio::test]
async fn an_old_link_is_refused() {
    let (app, state, t) = passkey_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    let ticket = new_ticket(&app, &cookie, json!({"password": PW})).await;
    advance(&t, CEREMONY_TTL_MS);
    for ticket in [ticket.as_str(), "", "made up"] {
        assert_eq!(
            api(&app, "add/begin", json!({"ticket": ticket})).await,
            refused(StatusCode::GONE, "expired")
        );
    }
}

/// Also for the content type a plain form of another site could send.
#[tokio::test]
async fn wrong_origin_is_refused() {
    let (app, state, _) = passkey_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    let ticket = new_ticket(&app, &cookie, json!({"password": PW})).await;
    let mut key = add_with_ticket(&app, &ticket).await;
    let ticket = new_ticket(&app, &cookie, json!({"password": PW})).await;
    let bodies = [
        ("add/begin", json!({"ticket": ticket})),
        ("add/finish", make(&app, &mut SoftKey::new(), &ticket).await),
        ("sign-in/begin", from_orca()),
        ("sign-in/finish", answer(&app, &mut key).await),
    ];
    let json = Some("application/json");
    for (path, body) in &bodies {
        for (origins, content_type) in [
            (vec![], json),
            (vec!["https://192.0.2.7"], json),
            (vec!["https://orca.example.org:8443"], json),
            (vec!["http://orca.example.org"], json),
            (vec!["https://evil.orca.example.org"], json),
            (vec!["https://orca.example.org.evil.example.net"], json),
            (vec!["null"], json),
            (vec![""], json),
            (vec![ORIGIN, "https://evil.example.net"], json),
            (vec![ORIGIN], None),
            (vec![ORIGIN], Some("text/plain")),
            (vec![ORIGIN], Some("application/jsonx")),
        ] {
            let mut req = Request::post(format!("/passkey/api/{path}"));
            for o in &origins {
                req = req.header("origin", *o);
            }
            if let Some(t) = content_type {
                req = req.header("content-type", t);
            }
            let req = req.body(Body::from(body.to_string())).unwrap();
            let (st, _, v) = call(&app, req).await;
            assert_eq!(
                (st, v),
                (
                    StatusCode::FORBIDDEN,
                    json!({"error": "wrong_origin", "origin": ORIGIN})
                ),
                "{path} {origins:?} {content_type:?}"
            );
        }
    }
    // None of that used anything up.
    for (path, body) in bodies.into_iter().filter(|(p, _)| p.ends_with("finish")) {
        let mut req = browser(path, &body);
        req.headers_mut().insert(
            header::CONTENT_TYPE,
            "application/json; charset=utf-8".parse().unwrap(),
        );
        let (st, _, v) = call(&app, req).await;
        assert!(st.is_success(), "{path}: {v}");
    }
}

async fn add_with_ticket(app: &Router, ticket: &str) -> SoftKey {
    let mut key = SoftKey::new();
    let body = make(app, &mut key, ticket).await;
    assert_eq!(api(app, "add/finish", body).await.0, StatusCode::NO_CONTENT);
    key
}

#[tokio::test]
async fn link_needs_password_and_code() {
    let (app, state, t) = passkey_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    let link = |body: Value| pane(&app, "/web/api/passkeys/link", &cookie, body);
    let wrong_password = refused(StatusCode::FORBIDDEN, "wrong_password");
    assert_eq!(link(json!({"password": "wrong"})).await, wrong_password);
    assert_eq!(
        link(json!({})).await,
        refused(StatusCode::BAD_REQUEST, "invalid_request")
    );
    // Not signed in, and without the header a form cannot send.
    let body = json!({"password": PW});
    assert_eq!(
        pane(&app, "/web/api/passkeys/link", "loc_web=none", body.clone()).await,
        refused(StatusCode::UNAUTHORIZED, "signed_out")
    );
    let mut req = web_req("POST", "/web/api/passkeys/link", &cookie, Some(body));
    req.headers_mut().remove("x-loc-web");
    assert_eq!(call(&app, req).await.0, StatusCode::FORBIDDEN);
    assert_eq!(link(json!({"password": PW})).await.0, StatusCode::OK);

    let secret = enable_two_step(&state, &t, "duck");
    // Whether two-step is on shows only once the password is right.
    assert_eq!(link(json!({"password": "wrong"})).await, wrong_password);
    let code_required = refused(StatusCode::FORBIDDEN, "code_required");
    assert_eq!(link(json!({"password": PW})).await, code_required);
    assert_eq!(
        link(json!({"password": PW, "code": " "})).await,
        code_required
    );
    let code = code_now(&state, &secret);
    let wrong = if code == "000000" { "000001" } else { "000000" };
    assert_eq!(
        link(json!({"password": PW, "code": wrong})).await,
        refused(StatusCode::FORBIDDEN, "wrong_code")
    );
    let right = json!({"password": PW, "code": code});
    assert_eq!(link(right.clone()).await.0, StatusCode::OK);
    // A code works once.
    assert_eq!(
        link(right).await,
        refused(StatusCode::FORBIDDEN, "wrong_code")
    );

    // Wrong passwords count toward the account's limit.
    for _ in 0..10 {
        link(json!({"password": "wrong"})).await;
    }
    assert_eq!(
        link(json!({"password": PW})).await,
        refused(StatusCode::TOO_MANY_REQUESTS, "too_many_attempts")
    );
}

#[tokio::test]
async fn link_is_refused_at_the_limit() {
    let (app, state, _) = passkey_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    let uid = user_id(&state, "duck");
    for n in 0..MAX_PER_ACCOUNT {
        lock(&state.db)
            .execute(
                "INSERT INTO passkeys(id, user_id, cred_id, name, credential, created_at)
                 VALUES (?1, ?2, ?3, 'Key', '{}', 1)",
                (format!("k{n}"), &uid, vec![n as u8]),
            )
            .unwrap();
    }
    let body = json!({"password": PW});
    assert_eq!(
        pane(&app, "/web/api/passkeys/link", &cookie, body.clone()).await,
        refused(StatusCode::CONFLICT, "limit_reached")
    );
    let (st, _) = pane(&app, "/web/api/passkeys/k3/remove", &cookie, body.clone()).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    new_ticket(&app, &cookie, body).await;
}

#[tokio::test]
async fn remove_needs_password_and_is_per_account() {
    let (app, state, t) = passkey_app();
    let (_, duck) = pane_session(&app, &state, "duck").await;
    let (_, teal) = pane_session(&app, &state, "teal").await;
    let body = json!({"password": PW});
    let mut key = add(&app, &duck, body.clone()).await;
    let id = rows(&app, &duck).await[0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let uri = format!("/web/api/passkeys/{id}/remove");
    let not_found = refused(StatusCode::NOT_FOUND, "not_found");

    assert_eq!(rows(&app, &teal).await, Vec::<Value>::new());
    assert_eq!(pane(&app, &uri, &teal, body.clone()).await, not_found);
    assert_eq!(
        pane(&app, &uri, &duck, json!({"password": "wrong"})).await,
        refused(StatusCode::FORBIDDEN, "wrong_password")
    );
    let secret = enable_two_step(&state, &t, "duck");
    assert_eq!(
        pane(&app, &uri, &duck, body).await,
        refused(StatusCode::FORBIDDEN, "code_required")
    );
    assert_eq!(rows(&app, &duck).await.len(), 1);

    // Removed while a sign-in with it is under way.
    let started = answer(&app, &mut key).await;
    let proof = json!({"password": PW, "code": code_now(&state, &secret)});
    assert_eq!(
        pane(&app, &uri, &duck, proof).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(rows(&app, &duck).await, Vec::<Value>::new());
    assert_eq!(
        api(&app, "sign-in/finish", started).await,
        refused(StatusCode::UNAUTHORIZED, "unknown_passkey")
    );
    advance(&t, 30_000);
    let proof = json!({"password": PW, "code": code_now(&state, &secret)});
    assert_eq!(pane(&app, &uri, &duck, proof).await, not_found);
}

#[tokio::test]
async fn bad_loopback_is_refused() {
    let (app, _, _) = passkey_app();
    let bad = refused(StatusCode::BAD_REQUEST, "bad_request");
    let long = format!("http://{}@localhost:13618/callback", "a".repeat(1000));
    for uri in [
        "",
        "https://localhost:13618/callback",
        "http://evil.example.net:13618/callback",
        "http://localhost.evil.example.net:13618/callback",
        "http://localhost/callback",
        "http://localhost:13618/other",
        "http://localhost:13618/callback?x=1",
        &long,
    ] {
        let mut body = from_orca();
        body["redirect_uri"] = json!(uri);
        assert_eq!(api(&app, "sign-in/begin", body).await, bad, "{uri}");
    }
    for (field, value) in [
        ("code_challenge", json!("short")),
        ("code_challenge", json!("a".repeat(44))),
        ("state", json!("")),
        ("state", json!("s".repeat(513))),
        ("state", json!(7)),
        ("state", Value::Null),
    ] {
        let mut body = from_orca();
        body[field] = value;
        assert_eq!(api(&app, "sign-in/begin", body).await, bad, "{field}");
    }
    let mut body = from_orca();
    body["state"] = json!("s".repeat(512));
    assert_eq!(api(&app, "sign-in/begin", body).await.0, StatusCode::OK);
}

#[tokio::test]
async fn bodies_are_limited() {
    let (app, _, _) = passkey_app();
    for path in [
        "add/begin",
        "add/finish",
        "sign-in/begin",
        "sign-in/finish",
        "unlock/begin",
        "unlock/finish",
    ] {
        assert_eq!(
            api(&app, path, json!({"x": "x".repeat(64 * 1024)})).await,
            refused(StatusCode::PAYLOAD_TOO_LARGE, "too_large"),
            "{path}"
        );
        assert_eq!(
            api(&app, path, json!([])).await,
            refused(StatusCode::BAD_REQUEST, "bad_request"),
            "{path}"
        );
    }
}

async fn text(app: &Router, uri: &str) -> (HeaderMap, String) {
    let resp = app.clone().oneshot(get(uri)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "{uri}");
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (headers, String::from_utf8(bytes.to_vec()).unwrap())
}

/// The library does not check `crossOrigin` when signing in, so these headers
/// are what keeps another site from framing the pages.
#[tokio::test]
async fn page_headers() {
    let (app, _, _) = passkey_app();
    for uri in [
        "/passkey/add",
        "/passkey/sign-in?code_challenge=x&state=y",
        "/passkey/unlock",
    ] {
        let (h, body) = text(&app, uri).await;
        for (name, value) in [
            ("content-type", "text/html; charset=utf-8"),
            ("cache-control", "no-store"),
            ("x-frame-options", "DENY"),
            ("referrer-policy", "same-origin"),
            ("x-content-type-options", "nosniff"),
            (
                "content-security-policy",
                "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
                 base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            ),
        ] {
            assert_eq!(h[name], value, "{uri} {name}");
        }
        // Everything comes from this server, and nothing is inline.
        assert!(!body.contains("http://") && !body.contains("https://"));
        assert!(!body.contains("<style") && !body.contains("style="));
        assert_eq!(body.matches("<script").count(), 1);
        assert!(body.contains("<script src=\"/passkey/app.js\" defer></script>"));
        assert!(body.contains("href=\"/passkey/app.css\""));
        assert!(body.contains("role=\"alert\"") && body.contains("role=\"status\""));
    }
    let (h, js) = text(&app, "/passkey/app.js").await;
    assert_eq!(h["content-type"], "text/javascript; charset=utf-8");
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert!(!js.contains("innerHTML") && !js.contains("http"));
    let (h, _) = text(&app, "/passkey/app.css").await;
    assert_eq!(h["content-type"], "text/css; charset=utf-8");
    assert_eq!(h["x-content-type-options"], "nosniff");
}

#[tokio::test]
async fn sign_in_skips_two_step_but_admin_unlock_does_not() {
    let (app, state, t) = passkey_app();
    let (_, cookie, secret) = admin_pane(&app, &state, &t, "duck").await;
    let proof = json!({"password": PW, "code": code_now(&state, &secret)});
    let mut key = add(&app, &cookie, proof).await;

    let session = sign_in_with(&app, &mut key).await;
    let th = mint_handoff(&app, session["access_token"].as_str().unwrap()).await;
    let (_, h, _) = call(&app, redeem_req(&th)).await;
    let set = h[header::SET_COOKIE].to_str().unwrap();
    let cookie = set.split(';').next().unwrap();
    let (_, _, me) = call(&app, web_req("GET", "/web/api/me", cookie, None)).await;
    assert_eq!(
        (&me["role"], &me["elevated_until"]),
        (&json!("admin"), &json!(0))
    );
    let unlock = json!({"password": PW, "code": "", "minutes": 5});
    let (st, _) = pane(&app, "/web/api/admin/unlock", cookie, unlock).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = pane(
        &app,
        "/web/api/admin/signup",
        cookie,
        json!({"open": false}),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    common::unlock(&app, &state, &t, cookie, &secret, 5).await;
}

/// The page at `ORIGIN` on the PC with address `ip`.
async fn api_from(app: &Router, ip: [u8; 4], path: &str, body: &Value) -> (StatusCode, Value) {
    let mut req = browser(path, body);
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((ip, 4000))));
    let (st, _, v) = call(app, req).await;
    (st, v)
}

#[tokio::test]
async fn begin_is_rate_limited() {
    let (app, state, t) = passkey_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    let ticket = json!({"ticket": new_ticket(&app, &cookie, json!({"password": PW})).await});
    let (one, two) = ([192, 0, 2, 1], [192, 0, 2, 2]);
    let too_many = refused(StatusCode::TOO_MANY_REQUESTS, "too_many_attempts");
    for _ in 0..15 {
        let (st, _) = api_from(&app, one, "sign-in/begin", &from_orca()).await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = api_from(&app, one, "add/begin", &ticket).await;
        assert_eq!(st, StatusCode::OK);
    }
    assert_eq!(
        api_from(&app, one, "sign-in/begin", &from_orca()).await,
        too_many
    );
    assert_eq!(api_from(&app, one, "add/begin", &ticket).await, too_many);
    // Another PC is not held up, and a minute later this one is not either.
    let (st, _) = api_from(&app, two, "sign-in/begin", &from_orca()).await;
    assert_eq!(st, StatusCode::OK);
    advance(&t, 60_000);
    let (st, _) = api_from(&app, one, "add/begin", &ticket).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn failed_sign_ins_count_per_address() {
    let (app, state, t) = passkey_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    let mut key = add(&app, &cookie, json!({"password": PW})).await;
    let (one, two) = ([192, 0, 2, 1], [192, 0, 2, 2]);
    // Signing in with success does not count.
    for _ in 0..3 {
        let body = answer(&app, &mut key).await;
        let (st, _) = api_from(&app, one, "sign-in/finish", &body).await;
        assert_eq!(st, StatusCode::OK);
    }
    let first = answer(&app, &mut key).await;
    let mut forged = answer(&app, &mut key).await;
    forged["credential"]["response"]["signature"] =
        first["credential"]["response"]["signature"].clone();
    assert_eq!(
        api_from(&app, one, "sign-in/finish", &forged).await,
        refused(StatusCode::UNAUTHORIZED, "rejected")
    );
    for _ in 1..30 {
        let (st, _) = api_from(&app, one, "sign-in/finish", &forged).await;
        assert_eq!(st, StatusCode::GONE);
    }
    let too_many = refused(StatusCode::TOO_MANY_REQUESTS, "too_many_attempts");
    assert_eq!(
        api_from(&app, one, "sign-in/finish", &first).await,
        too_many
    );
    // The same count as for passwords.
    let mut req = json_post(
        "/orcaslicer-login/api/signin",
        json!({"username": "duck", "password": PW, "code_challenge": CHALLENGE,
               "code_challenge_method": "S256"}),
    );
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((one, 4000))));
    assert_eq!(call(&app, req).await.0, StatusCode::TOO_MANY_REQUESTS);
    // It did not use the ceremony up.
    let (st, _) = api_from(&app, two, "sign-in/finish", &first).await;
    assert_eq!(st, StatusCode::OK);
    advance(&t, 60_000);
    let body = answer(&app, &mut key).await;
    let (st, _) = api_from(&app, one, "sign-in/finish", &body).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn a_reset_kills_the_link_and_the_passkeys() {
    let (app, state, _) = passkey_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    let mut key = add(&app, &cookie, json!({"password": PW})).await;
    let ticket = new_ticket(&app, &cookie, json!({"password": PW})).await;
    let started = make(&app, &mut SoftKey::new(), &ticket).await;
    accounts::reset_password(&state.db, "duck").unwrap();
    assert_eq!(
        api(&app, "add/finish", started).await,
        refused(StatusCode::GONE, "expired")
    );
    let body = answer(&app, &mut key).await;
    assert_eq!(
        api(&app, "sign-in/finish", body).await,
        refused(StatusCode::UNAUTHORIZED, "unknown_passkey")
    );
}

#[tokio::test]
async fn config_and_me_report_passkeys() {
    for (on, (app, state, _)) in [(false, test_app()), (true, passkey_app())] {
        let (_, _, v) = call(&app, get("/orcaslicer-login/api/config")).await;
        // Not there at all while they are off.
        assert_eq!(v.get("passkeys"), on.then(|| json!(ORIGIN)).as_ref());
        let (_, cookie) = pane_session(&app, &state, "duck").await;
        let (_, _, me) = call(&app, web_req("GET", "/web/api/me", &cookie, None)).await;
        assert_eq!(me["passkeys_enabled"], json!(on));
        assert_eq!(me.get("passkey_unlock"), on.then(|| json!(false)).as_ref());
    }
}

/// An admin `duck` with a passkey: the pane cookie and the key.
async fn admin_with_key(app: &Router, state: &AppState, t: &Arc<AtomicI64>) -> (String, SoftKey) {
    let (_, cookie, secret) = admin_pane(app, state, t, "duck").await;
    let proof = json!({"password": PW, "code": code_now(state, &secret)});
    let key = add(app, &cookie, proof).await;
    (cookie, key)
}

/// The ticket in a fresh link that unlocks the pane `cookie`.
async fn unlock_ticket(app: &Router, cookie: &str, minutes: i64) -> String {
    let req = web_req(
        "POST",
        UNLOCK_LINK,
        cookie,
        Some(json!({"minutes": minutes})),
    );
    let (st, h, v) = call(app, req).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(h["cache-control"], "no-store");
    let url = v["url"].as_str().unwrap();
    let ticket = url
        .strip_prefix("https://orca.example.org/passkey/unlock#t=")
        .unwrap_or_else(|| panic!("{url}"));
    assert!(ticket.len() >= 32);
    ticket.to_string()
}

/// Opens the link and answers, up to what the page sends last.
async fn answer_unlock(app: &Router, key: &mut SoftKey, ticket: &str) -> Value {
    let (st, h, v) = call(app, browser("unlock/begin", &json!({"ticket": ticket}))).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(h["cache-control"], "no-store");
    let options = serde_json::from_value(json!({"publicKey": v["options"]})).unwrap();
    let credential = key.get(ORIGIN, &options).await;
    json!({"ticket": ticket, "ceremony": v["ceremony"], "credential": credential})
}

async fn me(app: &Router, cookie: &str) -> Value {
    let (st, _, v) = call(app, web_req("GET", "/web/api/me", cookie, None)).await;
    assert_eq!(st, StatusCode::OK);
    v
}

async fn close_signups(app: &Router, cookie: &str) -> (StatusCode, Value) {
    pane(app, "/web/api/admin/signup", cookie, json!({"open": false})).await
}

#[tokio::test]
async fn unlock_with_a_passkey_opens_the_admin_actions() {
    let (app, state, t) = passkey_app();
    let (_, cookie, secret) = admin_pane(&app, &state, &t, "duck").await;
    let other = another_pane(&app, &state, "duck").await;
    assert_eq!(me(&app, &cookie).await["passkey_unlock"], json!(false));
    let proof = json!({"password": PW, "code": code_now(&state, &secret)});
    let mut key = add(&app, &cookie, proof).await;
    assert_eq!(me(&app, &cookie).await["passkey_unlock"], json!(true));

    let locked = refused(StatusCode::FORBIDDEN, "locked");
    let ticket = unlock_ticket(&app, &cookie, 10).await;
    let (st, v) = api(&app, "unlock/begin", json!({"ticket": ticket})).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        (&v["username"], &v["minutes"]),
        (&json!("duck"), &json!(10))
    );
    assert_eq!(v["options"]["userVerification"], "required");
    assert_eq!(
        v["options"]["allowCredentials"].as_array().unwrap().len(),
        1
    );
    // Opening the page unlocks nothing.
    assert_eq!(close_signups(&app, &cookie).await, locked);

    let body = answer_unlock(&app, &mut key, &ticket).await;
    let done = api(&app, "unlock/finish", body.clone()).await;
    assert_eq!(done, (StatusCode::NO_CONTENT, Value::Null));
    let until = json!(NOW_MS + 30_000 + 600_000);
    assert_eq!(me(&app, &cookie).await["elevated_until"], until);
    assert_eq!(close_signups(&app, &cookie).await.0, StatusCode::NO_CONTENT);
    assert_eq!(close_signups(&app, &other).await, locked);

    // Nothing of it works twice.
    let expired = refused(StatusCode::GONE, "expired");
    assert_eq!(api(&app, "unlock/finish", body).await, expired);
    let again = api(&app, "unlock/begin", json!({"ticket": ticket})).await;
    assert_eq!(again, expired);
    advance(&t, 600_000);
    assert_eq!(close_signups(&app, &cookie).await, locked);
}

/// What the tab is told and what the link route says go together.
#[tokio::test]
async fn passkey_from_before_two_step_does_not_unlock() {
    let (app, state, t) = passkey_app();
    let (_, cookie) = pane_session(&app, &state, "duck").await;
    let mut old = add(&app, &cookie, json!({"password": PW})).await;
    advance(&t, 1000);
    let secret = enable_two_step(&state, &t, "duck");
    accounts::set_role(&state.db, "duck", accounts::Role::Admin).unwrap();
    let five = json!({"minutes": 5});
    let no_passkey = refused(StatusCode::CONFLICT, "no_passkey");
    assert_eq!(me(&app, &cookie).await["passkey_unlock"], json!(false));
    assert_eq!(
        pane(&app, UNLOCK_LINK, &cookie, five.clone()).await,
        no_passkey
    );
    sign_in_with(&app, &mut old).await;

    advance(&t, 30_000);
    let proof = json!({"password": PW, "code": code_now(&state, &secret)});
    let mut new = add(&app, &cookie, proof).await;
    assert_eq!(me(&app, &cookie).await["passkey_unlock"], json!(true));
    let ticket = unlock_ticket(&app, &cookie, 5).await;
    let (_, v) = api(&app, "unlock/begin", json!({"ticket": ticket})).await;
    let offered = v["options"]["allowCredentials"].as_array().unwrap();
    assert_eq!(offered.len(), 1);
    let body = answer_unlock(&app, &mut new, &ticket).await;
    let (st, _) = api(&app, "unlock/finish", body).await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Set up again: neither unlocks.
    accounts::disable_two_step(&state.db, "duck").unwrap();
    assert_eq!(me(&app, &cookie).await["passkey_unlock"], json!(false));
    advance(&t, 30_000);
    enable_two_step(&state, &t, "duck");
    accounts::set_role(&state.db, "duck", accounts::Role::Admin).unwrap();
    assert_eq!(me(&app, &cookie).await["passkey_unlock"], json!(false));
    assert_eq!(pane(&app, UNLOCK_LINK, &cookie, five).await, no_passkey);
}

#[tokio::test]
async fn unlock_minutes_come_only_from_the_link() {
    let (app, state, t) = passkey_app();
    let (cookie, mut key) = admin_with_key(&app, &state, &t).await;
    let ticket = unlock_ticket(&app, &cookie, 5).await;
    let (_, v) = api(
        &app,
        "unlock/begin",
        json!({"ticket": ticket, "minutes": 480}),
    )
    .await;
    assert_eq!(v["minutes"], json!(5));
    let mut body = answer_unlock(&app, &mut key, &ticket).await;
    body["minutes"] = json!(480);
    let (st, _) = api(&app, "unlock/finish", body).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let until = json!((state.clock)() + 300_000);
    assert_eq!(me(&app, &cookie).await["elevated_until"], until);
}

#[tokio::test]
async fn unlock_link_needs_an_admin_two_step_and_a_passkey() {
    let (app, state, t) = passkey_app();
    let link = |cookie: String, body: Value| {
        let app = app.clone();
        async move { pane(&app, UNLOCK_LINK, &cookie, body).await }
    };
    let five = json!({"minutes": 5});
    let (_, user) = pane_session(&app, &state, "mallard").await;
    let signed_out = refused(StatusCode::UNAUTHORIZED, "signed_out");
    assert_eq!(link("loc_web=none".into(), five.clone()).await, signed_out);
    let not_admin = refused(StatusCode::FORBIDDEN, "not_admin");
    assert_eq!(link(user, five.clone()).await, not_admin);

    let (_, cookie, secret) = admin_pane(&app, &state, &t, "duck").await;
    let mut req = web_req("POST", UNLOCK_LINK, &cookie, Some(five.clone()));
    req.headers_mut().remove("x-loc-web");
    let (st, _, v) = call(&app, req).await;
    assert_eq!((st, v), refused(StatusCode::FORBIDDEN, "missing_header"));
    let invalid = refused(StatusCode::BAD_REQUEST, "invalid_request");
    for body in [
        json!({}),
        json!([]),
        json!({"minutes": 0}),
        json!({"minutes": -5}),
        json!({"minutes": 6}),
        json!({"minutes": 100_000}),
        json!({"minutes": "5"}),
        Value::Null,
    ] {
        assert_eq!(link(cookie.clone(), body.clone()).await, invalid, "{body}");
    }
    let no_passkey = refused(StatusCode::CONFLICT, "no_passkey");
    assert_eq!(link(cookie.clone(), five.clone()).await, no_passkey);
    let proof = json!({"password": PW, "code": code_now(&state, &secret)});
    add(&app, &cookie, proof).await;
    for minutes in admin::UNLOCK_MINUTES {
        unlock_ticket(&app, &cookie, minutes).await;
    }
    // An admin whose two-step row is lost (never through the server).
    lock(&state.db)
        .execute("DELETE FROM user_totp", [])
        .unwrap();
    let not_set_up = refused(StatusCode::CONFLICT, "totp_not_set_up");
    assert_eq!(link(cookie, five).await, not_set_up);
}

#[tokio::test]
async fn unlock_is_refused_from_another_origin() {
    let (app, state, t) = passkey_app();
    let (cookie, mut key) = admin_with_key(&app, &state, &t).await;
    let ticket = unlock_ticket(&app, &cookie, 5).await;
    let body = answer_unlock(&app, &mut key, &ticket).await;
    for path in ["unlock/begin", "unlock/finish"] {
        for origin in ["https://evil.example.net", "https://192.0.2.7", "null"] {
            let mut req = browser(path, &body);
            req.headers_mut().insert("origin", origin.parse().unwrap());
            let (st, _, v) = call(&app, req).await;
            assert_eq!(st, StatusCode::FORBIDDEN);
            assert_eq!(v, json!({"error": "wrong_origin", "origin": ORIGIN}));
        }
        let mut req = browser(path, &body);
        req.headers_mut()
            .insert(header::CONTENT_TYPE, "text/plain".parse().unwrap());
        assert_eq!(call(&app, req).await.0, StatusCode::FORBIDDEN);
    }
    let (st, _) = api(&app, "unlock/finish", body).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn unlock_link_is_void_after_lock_now_and_reset() {
    let (app, state, t) = passkey_app();
    let (cookie, mut key) = admin_with_key(&app, &state, &t).await;
    let closed = refused(StatusCode::CONFLICT, "no_longer_open");
    let ticket = unlock_ticket(&app, &cookie, 480).await;
    let body = answer_unlock(&app, &mut key, &ticket).await;
    let (st, _) = pane(&app, "/web/api/admin/lock", &cookie, json!({})).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(api(&app, "unlock/finish", body).await, closed);
    let again = api(&app, "unlock/begin", json!({"ticket": ticket})).await;
    assert_eq!(again, closed);
    assert_eq!(me(&app, &cookie).await["elevated_until"], json!(0));

    let ticket = unlock_ticket(&app, &cookie, 480).await;
    let body = answer_unlock(&app, &mut key, &ticket).await;
    accounts::reset_password(&state.db, "duck").unwrap();
    assert_eq!(api(&app, "unlock/finish", body).await, closed);
}

#[tokio::test]
async fn an_old_unlock_link_is_refused() {
    let (app, state, t) = passkey_app();
    let (cookie, _) = admin_with_key(&app, &state, &t).await;
    let ticket = unlock_ticket(&app, &cookie, 5).await;
    advance(&t, UNLOCK_TTL_MS);
    for ticket in [ticket.as_str(), "", "made up"] {
        assert_eq!(
            api(&app, "unlock/begin", json!({"ticket": ticket})).await,
            refused(StatusCode::GONE, "expired")
        );
    }
}

#[tokio::test]
async fn unlocking_is_rate_limited() {
    let (app, state, t) = passkey_app();
    let (cookie, mut key) = admin_with_key(&app, &state, &t).await;
    let (one, two) = ([192, 0, 2, 1], [192, 0, 2, 2]);
    let too_many = refused(StatusCode::TOO_MANY_REQUESTS, "too_many_attempts");
    let link_from = |ip: [u8; 4]| {
        let mut req = web_req("POST", UNLOCK_LINK, &cookie, Some(json!({"minutes": 5})));
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((ip, 4000))));
        let app = app.clone();
        async move {
            let (st, _, v) = call(&app, req).await;
            (st, v)
        }
    };
    let ticket = json!({"ticket": unlock_ticket(&app, &cookie, 5).await});
    for _ in 0..15 {
        let (st, _) = api_from(&app, one, "unlock/begin", &ticket).await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = api_from(&app, one, "sign-in/begin", &from_orca()).await;
        assert_eq!(st, StatusCode::OK);
    }
    assert_eq!(api_from(&app, one, "unlock/begin", &ticket).await, too_many);
    assert_eq!(link_from(one).await, too_many);
    assert_eq!(link_from(two).await.0, StatusCode::OK);

    // Unlocking with success does not count as a failure; failures do.
    for _ in 0..3 {
        let ticket = unlock_ticket(&app, &cookie, 5).await;
        let body = answer_unlock(&app, &mut key, &ticket).await;
        let (st, _) = api_from(&app, one, "unlock/finish", &body).await;
        assert_eq!(st, StatusCode::NO_CONTENT);
    }
    let ticket = unlock_ticket(&app, &cookie, 5).await;
    let good = answer_unlock(&app, &mut key, &ticket).await;
    let mut bad = good.clone();
    bad["ticket"] = json!("made up");
    bad["ceremony"] = json!("made up");
    for _ in 0..30 {
        let (st, _) = api_from(&app, one, "unlock/finish", &bad).await;
        assert_eq!(st, StatusCode::GONE);
    }
    assert_eq!(api_from(&app, one, "unlock/finish", &good).await, too_many);
    // It did not use the link up.
    let (st, _) = api_from(&app, two, "unlock/finish", &good).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
}

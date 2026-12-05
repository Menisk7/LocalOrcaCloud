mod common;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use common::{authed, call, sign_in, test_app};
use http_body_util::BodyExt;
use serde_json::json;
use tower::ServiceExt;

async fn token() -> (axum::Router, String) {
    let (app, state, _) = test_app();
    let v = sign_in(&app, &state, "duck").await;
    let t = v["access_token"].as_str().unwrap().to_string();
    (app, t)
}

async fn check(method: &str, uri: &str, status: StatusCode, body: serde_json::Value) {
    let (app, t) = token().await;
    let (s, _, v) = call(&app, authed(method, uri, &t, None)).await;
    assert_eq!(s, status, "{method} {uri}: {v}");
    assert_eq!(v, body, "{method} {uri}");
}

#[tokio::test]
async fn subscriptions_empty() {
    let (app, t) = token().await;
    let (s, h, v) = call(&app, authed("GET", "/api/v1/subscriptions", &t, None)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!({"data": []}));
    assert_eq!(h["etag"], "\"loc-empty-v1\"");
}

#[tokio::test]
async fn subscriptions_etag_304() {
    let (app, t) = token().await;
    let req = Request::get("/api/v1/subscriptions")
        .header("authorization", format!("Bearer {t}"))
        .header("if-none-match", "\"loc-empty-v1\"")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(body.is_empty());
}

#[tokio::test]
async fn subscriptions_delete_204() {
    check(
        "DELETE",
        "/api/v1/subscriptions/abc",
        StatusCode::NO_CONTENT,
        serde_json::Value::Null,
    )
    .await;
}

#[tokio::test]
async fn plugin_subscriptions() {
    let empty = json!({"data": []});
    check(
        "GET",
        "/api/v1/plugins/subscriptions?include=changelog",
        StatusCode::OK,
        empty.clone(),
    )
    .await;
    check(
        "POST",
        "/api/v1/plugins/subscriptions",
        StatusCode::OK,
        empty,
    )
    .await;
    for uri in [
        "/api/v1/plugins/subscriptions",
        "/api/v1/plugins/subscriptions?x=1",
        "/api/v1/plugins/subscriptions/abc",
        "/api/v1/plugins/subscriptions/abc?x=1",
    ] {
        check(
            "DELETE",
            uri,
            StatusCode::NO_CONTENT,
            serde_json::Value::Null,
        )
        .await;
    }
}

#[tokio::test]
async fn plugins_mine_empty() {
    check(
        "GET",
        "/api/v1/plugins/mine?limit=20&offset=0&include=changelog",
        StatusCode::OK,
        json!({"data": [], "next_offset": null}),
    )
    .await;
}

#[tokio::test]
async fn plugin_changelog_and_download_404() {
    let failed = json!({"status": "failed"});
    for uri in [
        "/api/v1/plugins/1234/changelog",
        "/api/v1/plugins/download",
        "/api/v1/plugins/download/abc",
        "/api/v1/plugins/download/abc/1.0",
    ] {
        check("GET", uri, StatusCode::NOT_FOUND, failed.clone()).await;
    }
    // The slicer POSTs a JSON body with os/arch in the query.
    let (app, t) = token().await;
    let (s, _, v) = call(
        &app,
        authed(
            "POST",
            "/api/v1/plugins/download?os=windows&arch=x64",
            &t,
            Some(json!({"plugin": "x"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(v, failed);
}

#[tokio::test]
async fn wrong_method_on_stub_path_is_logged_404() {
    check(
        "POST",
        "/api/v1/printers",
        StatusCode::NOT_FOUND,
        json!({"status": "failed"}),
    )
    .await;
}

#[tokio::test]
async fn printers_empty() {
    check(
        "GET",
        "/api/v1/printers",
        StatusCode::OK,
        json!({"data": []}),
    )
    .await;
}

#[tokio::test]
async fn web_session_handoff_404() {
    check(
        "POST",
        "/api/v1/account/web-session-handoff",
        StatusCode::NOT_FOUND,
        json!({"status": "failed"}),
    )
    .await;
}

#[tokio::test]
async fn unknown_api_route_404_failed() {
    check(
        "GET",
        "/api/v1/something/new",
        StatusCode::NOT_FOUND,
        json!({"status": "failed"}),
    )
    .await;
    // No auth needed, so the call is always visible in logs.
    let (app, _, _) = test_app();
    let (s, _, v) = call(
        &app,
        Request::post("/api/v1/other").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(v, json!({"status": "failed"}));
}

#[tokio::test]
async fn stubs_require_auth() {
    let (app, _, _) = test_app();
    for (m, u) in [
        ("GET", "/api/v1/printers"),
        ("GET", "/api/v1/subscriptions"),
        ("GET", "/api/v1/plugins/download"),
        ("POST", "/api/v1/account/web-session-handoff"),
    ] {
        let req = Request::builder()
            .method(m)
            .uri(u)
            .body(Body::empty())
            .unwrap();
        let (s, _, _) = call(&app, req).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{m} {u}");
    }
}

#[tokio::test]
async fn cloud_pane_pages_render() {
    let (app, _, _) = test_app();
    for uri in ["/", "/auth/handoff?signout=1", "/auth/handoff", "/app/x/y"] {
        let resp = app
            .clone()
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        assert!(
            resp.headers()["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/html")
        );
        assert_eq!(resp.headers()["cache-control"], "no-store");
        let body = String::from_utf8(
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(body.contains("LocalOrcaCloud is running"), "{uri}");
        assert!(!body.contains("http://") && !body.contains("https://"));
    }
}

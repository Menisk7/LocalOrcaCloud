mod common;
use axum::{body::Body, http::Request, http::StatusCode};
use common::*;
use serde_json::{Value, json};

const I32: i64 = 2_147_483_648;
const ID: &str = "11111111-2222-4333-8444-555555555555";

fn content() -> Value {
    json!({"name":"PETG fast","type":"print","inherits":"Generic PETG","nozzle_temperature":["245"],"note":"ünïcode ✓"})
}

fn body(id: &str, orig: Option<Value>) -> Value {
    let mut b = json!({"id": id, "name": "PETG fast", "content": content()});
    if let Some(o) = orig {
        b["original_updated_time"] = o;
    }
    b
}

async fn push(app: &axum::Router, tok: &str, uri: &str, b: Value) -> (StatusCode, Value) {
    let (s, _, v) = call(app, authed("POST", uri, tok, Some(b))).await;
    (s, v)
}

async fn pull(app: &axum::Router, tok: &str, cursor: Option<i64>) -> (StatusCode, Value) {
    let uri = match cursor {
        Some(c) => format!("/api/v1/sync/pull?cursor={c}"),
        None => "/api/v1/sync/pull".into(),
    };
    let (s, _, v) = call(app, authed("GET", &uri, tok, None)).await;
    (s, v)
}

async fn del(app: &axum::Router, tok: &str, q: &str) -> StatusCode {
    call(
        app,
        authed("DELETE", &format!("/api/v1/sync/delete?{q}"), tok, None),
    )
    .await
    .0
}

async fn setup() -> (axum::Router, String) {
    let (app, st, _t) = test_app();
    let tok = sign_in(&app, &st, "duck").await["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    (app, tok)
}

async fn raw_get(app: &axum::Router, uri: &str, tok: &str) -> (StatusCode, String) {
    let resp = tower::ServiceExt::oneshot(app.clone(), authed("GET", uri, tok, None))
        .await
        .unwrap();
    let s = resp.status();
    let bytes = http_body_util::BodyExt::collect(resp.into_body())
        .await
        .unwrap()
        .to_bytes();
    (s, String::from_utf8(bytes.to_vec()).unwrap())
}

#[tokio::test]
async fn first_pull_is_empty() {
    let (app, tok) = setup().await;
    let (s, v) = pull(&app, &tok, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!({"next_cursor":0,"upserts":[],"deletes":[]}));
}

#[tokio::test]
async fn create_then_pull_round_trips_content_verbatim() {
    let (app, tok) = setup().await;
    let (s, v) = push(&app, &tok, "/api/v1/sync/push", body(ID, None)).await;
    assert_eq!(s, StatusCode::OK);
    let t1 = v["updated_time"].as_i64().unwrap();
    assert!(t1 > 0 && t1 < I32);
    assert_eq!(t1, NOW_MS / 1000);
    let (s, v) = pull(&app, &tok, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["upserts"][0]["id"], ID);
    assert_eq!(v["upserts"][0]["name"], "PETG fast");
    assert_eq!(v["upserts"][0]["content"], content());
    assert_eq!(v["upserts"][0]["updated_time"], t1);
    assert_eq!(v["upserts"][0]["created_time"], t1);
    assert_eq!(v["next_cursor"], t1);
    assert!(v["upserts"][0]["created_time"].as_i64().unwrap() < I32);
    assert_eq!(v["deletes"], json!([]));
}

#[tokio::test]
async fn cursor_pull_304_when_unchanged() {
    let (app, tok) = setup().await;
    let (_, v) = push(&app, &tok, "/api/v1/sync/push", body(ID, None)).await;
    let t1 = v["updated_time"].as_i64().unwrap();
    let (s, b) = raw_get(&app, &format!("/api/v1/sync/pull?cursor={t1}"), &tok).await;
    assert_eq!(s, StatusCode::NOT_MODIFIED);
    assert!(b.is_empty());
}

#[tokio::test]
async fn update_with_string_original_time() {
    let (app, tok) = setup().await;
    let (_, v) = push(&app, &tok, "/api/v1/sync/push", body(ID, None)).await;
    let t1 = v["updated_time"].as_i64().unwrap();
    let (s, v) = push(
        &app,
        &tok,
        "/api/v1/sync/push",
        body(ID, Some(json!(t1.to_string()))),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let t2 = v["updated_time"].as_i64().unwrap();
    assert!(t2 > t1);
    // numeric form also accepted
    let (s, v) = push(&app, &tok, "/api/v1/sync/push", body(ID, Some(json!(t2)))).await;
    assert_eq!(s, StatusCode::OK);
    assert!(v["updated_time"].as_i64().unwrap() > t2);
    // created_time kept
    let (_, p) = pull(&app, &tok, None).await;
    assert_eq!(p["upserts"][0]["created_time"], t1);
}

#[tokio::test]
async fn stale_update_is_409_minus_1() {
    let (app, tok) = setup().await;
    let (_, v) = push(&app, &tok, "/api/v1/sync/push", body(ID, None)).await;
    let t1 = v["updated_time"].as_i64().unwrap();
    let (_, v) = push(
        &app,
        &tok,
        "/api/v1/sync/push",
        body(ID, Some(json!(t1.to_string()))),
    )
    .await;
    let t2 = v["updated_time"].as_i64().unwrap();
    let (s, v) = push(
        &app,
        &tok,
        "/api/v1/sync/push",
        body(ID, Some(json!(t1.to_string()))),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(v["code"], -1);
    assert_eq!(v["server_profile"]["updated_time"], t2);
    assert!(t2 < I32);
    assert!(v["server_profile"]["updated_time"].as_i64().unwrap() < I32);
    assert_eq!(v["server_profile"]["id"], ID);
    assert_eq!(v["server_profile"]["name"], "PETG fast");
}

#[tokio::test]
async fn duplicate_create_is_409_minus_2() {
    let (app, tok) = setup().await;
    push(&app, &tok, "/api/v1/sync/push", body(ID, None)).await;
    let (s, v) = push(&app, &tok, "/api/v1/sync/push", body(ID, None)).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(v["code"], -2);
    assert_eq!(v["server_profile"]["id"], ID);
}

#[tokio::test]
async fn create_over_tombstone_is_409_minus_3_and_force_push_revives() {
    let (app, tok) = setup().await;
    push(&app, &tok, "/api/v1/sync/push", body(ID, None)).await;
    let q = format!("resource=profiles&id={ID}");
    assert_eq!(del(&app, &tok, &q).await, StatusCode::OK);
    let (s, v) = push(&app, &tok, "/api/v1/sync/push", body(ID, None)).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(v, json!({"code":-3,"server_profile":null}));
    // update path over tombstone is also -3
    let (s, v) = push(&app, &tok, "/api/v1/sync/push", body(ID, Some(json!("5")))).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(v["code"], -3);
    let (s, v) = push(&app, &tok, "/api/v1/sync/force-push", body(ID, None)).await;
    assert_eq!(s, StatusCode::OK);
    let t = v["updated_time"].as_i64().unwrap();
    let (_, p) = pull(&app, &tok, None).await;
    assert_eq!(p["upserts"][0]["id"], ID);
    assert_eq!(p["upserts"][0]["created_time"], t);
    assert_eq!(p["next_cursor"], t);
}

#[tokio::test]
async fn delete_propagates_and_never_resurrects() {
    let (app, tok) = setup().await;
    let (_, v) = push(&app, &tok, "/api/v1/sync/push", body(ID, None)).await;
    let t1 = v["updated_time"].as_i64().unwrap();
    let q = format!("resource=profiles&id={ID}");
    assert_eq!(del(&app, &tok, &q).await, StatusCode::OK);
    let (s, v) = pull(&app, &tok, Some(t1)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["deletes"], json!([ID]));
    assert_eq!(v["upserts"], json!([]));
    assert!(v["next_cursor"].as_i64().unwrap() > t1);
    let (_, v) = pull(&app, &tok, None).await;
    assert_eq!(v["upserts"], json!([]));
    assert!(v["next_cursor"].as_i64().unwrap() > t1);
    assert_eq!(del(&app, &tok, &q).await, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn accounts_are_isolated() {
    let (app, st, _t) = test_app();
    let duck = sign_in(&app, &st, "duck").await["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let goose = sign_in(&app, &st, "goose").await["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let mut b = body(ID, None);
    push(&app, &duck, "/api/v1/sync/push", b.clone()).await;
    b["content"] = json!({"who":"goose"});
    let (s, _) = push(&app, &goose, "/api/v1/sync/push", b).await;
    assert_eq!(s, StatusCode::OK);
    let (_, d) = pull(&app, &duck, None).await;
    let (_, g) = pull(&app, &goose, None).await;
    assert_eq!(d["upserts"][0]["content"], content());
    assert_eq!(g["upserts"][0]["content"], json!({"who":"goose"}));
    // goose cannot delete a duck-only id
    let other = "99999999-2222-4333-8444-555555555555";
    push(&app, &duck, "/api/v1/sync/push", body(other, None)).await;
    let q = format!("resource=profiles&id={other}");
    assert_eq!(del(&app, &goose, &q).await, StatusCode::NO_CONTENT);
    let (_, d) = pull(&app, &duck, None).await;
    assert_eq!(d["upserts"].as_array().unwrap().len(), 2);
    // goose update with duck's time: goose has no such row, so it is an insert
    let dt = d["upserts"][1]["updated_time"].as_i64().unwrap();
    let (s, _) = push(
        &app,
        &goose,
        "/api/v1/sync/push",
        body(other, Some(json!(dt.to_string()))),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, d2) = pull(&app, &duck, None).await;
    assert_eq!(d2["upserts"], d["upserts"]);
}

#[tokio::test]
async fn updated_time_strictly_increases_with_frozen_clock() {
    let (app, tok) = setup().await;
    let mut ts = vec![];
    for i in 0..3 {
        let id = format!("1111111{i}-2222-4333-8444-555555555555");
        let (s, v) = push(&app, &tok, "/api/v1/sync/push", body(&id, None)).await;
        assert_eq!(s, StatusCode::OK);
        ts.push(v["updated_time"].as_i64().unwrap());
    }
    assert!(ts[0] < ts[1] && ts[1] < ts[2], "{ts:?}");
    assert_eq!(
        ts,
        vec![NOW_MS / 1000, NOW_MS / 1000 + 1, NOW_MS / 1000 + 2]
    );
}

#[tokio::test]
async fn rejects_bad_input() {
    let (app, tok) = setup().await;
    let failed = json!({"status":"failed"});
    let (s, v) = push(&app, &tok, "/api/v1/sync/push", body("abc", None)).await;
    assert_eq!((s, v), (StatusCode::BAD_REQUEST, failed.clone()));
    let mut b = body(ID, None);
    b["content"] = json!("str");
    let (s, v) = push(&app, &tok, "/api/v1/sync/force-push", b).await;
    assert_eq!((s, v), (StatusCode::BAD_REQUEST, failed.clone()));
    let mut b = body(ID, None);
    b.as_object_mut().unwrap().remove("name");
    let (s, _) = push(&app, &tok, "/api/v1/sync/push", b).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let req = Request::post("/api/v1/sync/push")
        .header("authorization", format!("Bearer {tok}"))
        .body(Body::from("{not json"))
        .unwrap();
    assert_eq!(call(&app, req).await.0, StatusCode::BAD_REQUEST);
    let big = Request::post("/api/v1/sync/push")
        .header("authorization", format!("Bearer {tok}"))
        .body(Body::from(vec![b' '; 1_048_577]))
        .unwrap();
    assert_eq!(call(&app, big).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        del(&app, &tok, &format!("resource=bundles&id={ID}")).await,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn pull_requires_auth() {
    let (app, _, _) = test_app();
    let req = Request::get("/api/v1/sync/pull")
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&app, req).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn content_key_order_round_trips() {
    let (app, tok) = setup().await;
    let raw =
        format!(r#"{{"id":"{ID}","name":"n","content":{{"z":1,"a":2,"m":{{"y":1,"b":2}}}}}}"#);
    let req = Request::post("/api/v1/sync/push")
        .header("authorization", format!("Bearer {tok}"))
        .body(Body::from(raw))
        .unwrap();
    assert_eq!(call(&app, req).await.0, StatusCode::OK);
    let (_, s) = raw_get(&app, "/api/v1/sync/pull", &tok).await;
    assert!(
        s.contains(r#""content":{"z":1,"a":2,"m":{"y":1,"b":2}}"#),
        "{s}"
    );
}

//! The pane's plugin API: the account's list, adding, checking, removing.

mod common;

use axum::Router;
use axum::http::StatusCode;
use common::fake_github::{FakeGithub, FakeRelease};
use common::{advance, call, pane_session, test_app, test_app_with_plugins, web_req};
use localorcacloud::app::AppState;
use localorcacloud::plugins::repo::{RepoRef, plugin_id};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::AtomicI64;

const BAMBOO_URL: &str = "https://github.com/persano/bamboo-network-plugin";
const WHEEL: &str = "bamboo_network_linux_x86_64.whl";

struct Env {
    fake: FakeGithub,
    app: Router,
    state: AppState,
    t: Arc<AtomicI64>,
    mallard: (String, String),
    teal: (String, String),
    _dir: tempfile::TempDir,
}

impl Env {
    async fn new() -> Env {
        let fake = FakeGithub::start().await;
        let dir = tempfile::tempdir().unwrap();
        let (app, state, t) = test_app_with_plugins(&fake.url, &dir.path().join("plugin-cache"));
        let mallard = pane_session(&app, &state, "mallard").await;
        let teal = pane_session(&app, &state, "teal").await;
        fake.add_release_repo(
            "persano",
            "bamboo-network-plugin",
            vec![FakeRelease::new("v0.2.79", [WHEEL])],
        );
        Env {
            fake,
            app,
            state,
            t,
            mallard,
            teal,
            _dir: dir,
        }
    }

    async fn web(
        &self,
        method: &str,
        uri: &str,
        who: &(String, String),
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let (s, _, v) = call(&self.app, web_req(method, uri, &who.1, body)).await;
        (s, v)
    }

    async fn add(&self, who: &(String, String), repo: &str) -> (StatusCode, Value) {
        self.web("POST", "/web/api/plugins", who, Some(json!({"repo": repo})))
            .await
    }

    /// The slicer downloads `version` of bamboo.
    async fn install(&self, who: &(String, String), id: &str, version: &str) {
        let req = axum::http::Request::post("/api/v1/plugins/download?os=linux&arch=x86_64")
            .header("authorization", format!("Bearer {}", who.0))
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                json!({"data": [{"plugin_id": id, "version": version}]}).to_string(),
            ))
            .unwrap();
        let (s, _, v) = call(&self.app, req).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["not_found"], json!([]), "{v}");
    }
}

fn id_of(owner: &str, repo: &str) -> String {
    plugin_id(&RepoRef {
        owner: owner.into(),
        repo: repo.into(),
    })
}

fn bamboo_id() -> String {
    id_of("persano", "bamboo-network-plugin")
}

#[tokio::test]
async fn add_list_remove() {
    let e = Env::new().await;
    let (s, row) = e.add(&e.mallard, BAMBOO_URL).await;
    assert_eq!(s, StatusCode::OK, "{row}");
    assert_eq!(row["id"], bamboo_id());
    assert_eq!(row["kind"], "release");
    let (s, v) = e.web("GET", "/web/api/plugins", &e.mallard, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["enabled"], true);
    assert_eq!(v["updates"], 0);
    let r = &v["data"][0];
    assert_eq!(r["owner"], "persano");
    assert_eq!(r["repo"], "bamboo-network-plugin");
    assert_eq!(r["url"], BAMBOO_URL);
    assert_eq!(r["kind"], "release");
    assert_eq!(r["latest_version"], "0.2.79");
    assert_eq!(r["installed_version"], Value::Null);
    assert_eq!(r["update_available"], false);
    assert_eq!(r["error"], Value::Null);
    assert!(r["checked_at"].is_i64());

    let uri = format!("/web/api/plugins/{}", bamboo_id());
    let (s, _) = e.web("DELETE", &uri, &e.mallard, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, v) = e.web("GET", "/web/api/plugins", &e.mallard, None).await;
    assert_eq!(v["data"], json!([]));
}

#[tokio::test]
async fn add_errors() {
    let e = Env::new().await;
    let (s, v) = e.add(&e.mallard, "nonsense").await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("bad_repo")),
        "{v}"
    );
    assert!(v["message"].as_str().unwrap().contains("owner/repo"));

    assert_eq!(
        e.add(&e.mallard, "persano/bamboo-network-plugin").await.0,
        StatusCode::OK
    );
    let (s, v) = e.add(&e.mallard, BAMBOO_URL).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("already")),
        "{v}"
    );

    e.fake.add_release_repo(
        "zed",
        "zip-only",
        vec![FakeRelease::new("v1.0.0", ["plugin.zip"])],
    );
    let (s, v) = e.add(&e.mallard, "zed/zip-only").await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("unusable")),
        "{v}"
    );
    assert_eq!(v["message"], localorcacloud::plugins::check::UNUSABLE);

    let (s, v) = e.add(&e.mallard, "zed/missing").await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found")),
        "{v}"
    );

    e.fake.rate_limit(true, 1_700_003_600);
    let (s, v) = e.add(&e.mallard, "zed/other").await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_GATEWAY, Some("github")),
        "{v}"
    );
    assert!(v["message"].as_str().unwrap().contains("request limit"));
}

#[tokio::test]
async fn csrf_required() {
    let e = Env::new().await;
    let req = axum::http::Request::post("/web/api/plugins")
        .header("cookie", &e.mallard.1)
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({"repo": BAMBOO_URL}).to_string(),
        ))
        .unwrap();
    let (s, _, _) = call(&e.app, req).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn pill_count_in_me() {
    let e = Env::new().await;
    assert_eq!(e.add(&e.mallard, BAMBOO_URL).await.0, StatusCode::OK);
    e.install(&e.mallard, &bamboo_id(), "0.2.79").await;
    let (_, v) = e.web("GET", "/web/api/me", &e.mallard, None).await;
    assert_eq!(
        (v["plugin_updates"].clone(), v["plugins_enabled"].clone()),
        (json!(0), json!(true))
    );

    e.fake.set_releases(
        "persano",
        "bamboo-network-plugin",
        vec![
            FakeRelease::new("v0.2.80", [WHEEL]),
            FakeRelease::new("v0.2.79", [WHEEL]),
        ],
    );
    advance(&e.t, 61_000);
    let uri = format!("/web/api/plugins/{}/check", bamboo_id());
    let (s, row) = e.web("POST", &uri, &e.mallard, None).await;
    assert_eq!(s, StatusCode::OK, "{row}");
    assert_eq!(row["latest_version"], "0.2.80");
    assert_eq!(row["installed_version"], "0.2.79");
    assert_eq!(row["update_available"], true);

    let (_, v) = e.web("GET", "/web/api/me", &e.mallard, None).await;
    assert_eq!(v["plugin_updates"], 1);
    let (_, v) = e.web("GET", "/web/api/plugins", &e.mallard, None).await;
    assert_eq!(v["updates"], 1);
    assert_eq!(v["data"][0]["update_available"], true);

    e.install(&e.mallard, &bamboo_id(), "0.2.80").await;
    let (_, v) = e.web("GET", "/web/api/me", &e.mallard, None).await;
    assert_eq!(v["plugin_updates"], 0);
}

#[tokio::test]
async fn manual_check_rate_limited() {
    let e = Env::new().await;
    assert_eq!(e.add(&e.mallard, BAMBOO_URL).await.0, StatusCode::OK);
    let uri = format!("/web/api/plugins/{}/check", bamboo_id());
    assert_eq!(
        e.web("POST", &uri, &e.mallard, None).await.0,
        StatusCode::OK
    );
    let (s, v) = e.web("POST", &uri, &e.mallard, None).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("too_soon")),
        "{v}"
    );
    advance(&e.t, 61_000);
    assert_eq!(
        e.web("POST", &uri, &e.mallard, None).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn disabled_mode() {
    let (app, state, _t) = test_app();
    let who = pane_session(&app, &state, "mallard").await;
    let (s, _, v) = call(&app, web_req("GET", "/web/api/plugins", &who.1, None)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!({"enabled": false, "data": [], "updates": 0}));
    let body = json!({"repo": BAMBOO_URL});
    let (s, _, v) = call(
        &app,
        web_req("POST", "/web/api/plugins", &who.1, Some(body)),
    )
    .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::NOT_FOUND, Some("disabled")),
        "{v}"
    );
    let id = bamboo_id();
    for (method, uri) in [
        ("POST", format!("/web/api/plugins/{id}/check")),
        ("DELETE", format!("/web/api/plugins/{id}")),
    ] {
        let (s, _, v) = call(&app, web_req(method, &uri, &who.1, None)).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::NOT_FOUND, Some("disabled")),
            "{method} {v}"
        );
    }
    let (_, _, v) = call(&app, web_req("GET", "/web/api/me", &who.1, None)).await;
    assert_eq!(
        (v["plugins_enabled"].clone(), v["plugin_updates"].clone()),
        (json!(false), json!(0))
    );
}

#[tokio::test]
async fn other_account_isolated() {
    let e = Env::new().await;
    assert_eq!(e.add(&e.mallard, BAMBOO_URL).await.0, StatusCode::OK);
    let id = bamboo_id();
    let (s, v) = e
        .web(
            "POST",
            &format!("/web/api/plugins/{id}/check"),
            &e.teal,
            None,
        )
        .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found")),
        "{v}"
    );
    let (s, _) = e
        .web("DELETE", &format!("/web/api/plugins/{id}"), &e.teal, None)
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, v) = e.web("GET", "/web/api/plugins", &e.mallard, None).await;
    assert_eq!(v["data"].as_array().unwrap().len(), 1);
}

/// Adds a release repository `pond/<name>` to the fake.
fn add_pond(e: &Env, name: &str) -> String {
    e.fake.add_release_repo(
        "pond",
        name,
        vec![FakeRelease::new("v1.0.0", ["plugin.py"])],
    );
    format!("pond/{name}")
}

fn over_budget(minutes: i64) -> Value {
    json!({
        "error": "too_many_requests",
        "message": format!("GitHub allows only so many requests; try again in {minutes} minutes"),
    })
}

#[tokio::test]
async fn adds_per_hour_are_limited_per_account() {
    let e = Env::new().await;
    for i in 0..10 {
        add_pond(&e, &format!("p{i}"));
    }
    // Eight at 5 requests each use up the 40 of an hour.
    for i in 0..8 {
        advance(&e.t, 60_000);
        let (s, v) = e.add(&e.mallard, &format!("pond/p{i}")).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let hits = e.fake.hits().len();
    let (s, v) = e.add(&e.mallard, "pond/p8").await;
    assert_eq!((s, v), (StatusCode::TOO_MANY_REQUESTS, over_budget(53)));
    let uri = format!("/web/api/plugins/{}/check", id_of("pond", "p0"));
    for _ in 0..2 {
        // Refused for the same reason again: it was not a check.
        let (s, v) = e.web("POST", &uri, &e.mallard, None).await;
        assert_eq!((s, v), (StatusCode::TOO_MANY_REQUESTS, over_budget(53)));
    }
    assert_eq!(e.fake.hits().len(), hits, "refused without asking GitHub");

    // Another account has its own hour, and a plugin the server already
    // knows is free.
    assert_eq!(e.add(&e.teal, "pond/p8").await.0, StatusCode::OK);
    let (s, v) = e.add(&e.mallard, "pond/p8").await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // An hour after the first add its share is back.
    advance(&e.t, 53 * 60_000 - 1);
    let (_, v) = e.add(&e.mallard, "pond/p9").await;
    assert_eq!(v, over_budget(1));
    advance(&e.t, 1);
    let (s, v) = e.add(&e.mallard, "pond/p9").await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

#[tokio::test]
async fn checks_per_hour_are_limited_per_account() {
    let e = Env::new().await;
    assert_eq!(e.add(&e.mallard, BAMBOO_URL).await.0, StatusCode::OK);
    let uri = format!("/web/api/plugins/{}/check", bamboo_id());
    // 5 for the add and 4 a check: eight fit, a ninth would make 41.
    for _ in 0..8 {
        advance(&e.t, 61_000);
        let (s, v) = e.web("POST", &uri, &e.mallard, None).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    advance(&e.t, 61_000);
    let (s, v) = e.web("POST", &uri, &e.mallard, None).await;
    assert_eq!((s, v), (StatusCode::TOO_MANY_REQUESTS, over_budget(51)));
}

#[tokio::test]
async fn too_many_plugins() {
    let e = Env::new().await;
    let uid = common::user_id(&e.state, "mallard");
    {
        let conn = localorcacloud::db::lock(&e.state.db);
        for i in 0..50 {
            conn.execute(
                "INSERT INTO plugin_sources(id, owner, repo, kind, name, created_at)
                 VALUES(?1, 'pond', ?1, 'release', ?1, 1)",
                [format!("p{i}")],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO plugin_subscriptions(user_id, source_id, added_at)
                 VALUES(?1, ?2, 1)",
                [&uid, &format!("p{i}")],
            )
            .unwrap();
        }
    }
    let hits = e.fake.hits().len();
    let (s, v) = e.add(&e.mallard, BAMBOO_URL).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(
        v,
        json!({"error": "too_many", "message": "an account can have at most 50 plugins"})
    );
    assert_eq!(e.fake.hits().len(), hits);
}

#[tokio::test]
async fn failed_check_shows_on_the_row() {
    let e = Env::new().await;
    assert_eq!(e.add(&e.mallard, BAMBOO_URL).await.0, StatusCode::OK);
    let uri = format!("/web/api/plugins/{}/check", bamboo_id());
    let error = async || {
        let (_, v) = e.web("GET", "/web/api/plugins", &e.mallard, None).await;
        assert_eq!(v["data"][0]["latest_version"], "0.2.79");
        v["data"][0]["error"].clone()
    };
    e.fake.set_releases(
        "persano",
        "bamboo-network-plugin",
        vec![FakeRelease::new("v0.2.80", ["plugin.zip"])],
    );
    let (s, v) = e.web("POST", &uri, &e.mallard, None).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("unusable")),
        "{v}"
    );
    assert_eq!(error().await, localorcacloud::plugins::check::UNUSABLE);

    advance(&e.t, 61_000);
    e.fake.down(true);
    let (s, v) = e.web("POST", &uri, &e.mallard, None).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_GATEWAY, Some("github")),
        "{v}"
    );
    assert_eq!(error().await, v["message"]);

    // Asking again at once is refused and changes nothing.
    let (s, _) = e.web("POST", &uri, &e.mallard, None).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(error().await, v["message"]);

    advance(&e.t, 61_000);
    e.fake.down(false);
    e.fake.set_releases(
        "persano",
        "bamboo-network-plugin",
        vec![FakeRelease::new("v0.2.79", [WHEEL])],
    );
    let (s, row) = e.web("POST", &uri, &e.mallard, None).await;
    assert_eq!(s, StatusCode::OK, "{row}");
    assert_eq!(error().await, Value::Null);
}

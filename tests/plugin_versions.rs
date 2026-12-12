//! Choosing a plugin's version and taking pre-releases: the pane's version
//! window, and what OrcaSlicer is then offered and handed.

mod common;

use axum::Router;
use axum::http::StatusCode;
use common::fake_github::{FakeGithub, FakeRelease};
use common::{authed, call, pane_session, test_app_with_plugins, web_req};
use localorcacloud::app::AppState;
use localorcacloud::plugins::repo::{RepoRef, plugin_id};
use serde_json::{Value, json};

const FEEDER: (&str, &str) = ("pond", "feeder");
const SPOOL: (&str, &str) = ("waif", "spool");
const SPOOL_PY: &str = "spool_plugin_win_x86_64.py";

struct Env {
    fake: FakeGithub,
    app: Router,
    _state: AppState,
    t: std::sync::Arc<std::sync::atomic::AtomicI64>,
    mallard: (String, String),
    teal: (String, String),
    _dir: tempfile::TempDir,
}

fn id_of((owner, repo): (&str, &str)) -> String {
    plugin_id(&RepoRef {
        owner: owner.into(),
        repo: repo.into(),
    })
}

/// feeder: a pre-release above two releases, and an old release without a
/// file OrcaSlicer can install.
fn feeder_releases(extra: Option<FakeRelease>) -> Vec<FakeRelease> {
    let mut v: Vec<FakeRelease> = extra.into_iter().collect();
    v.extend([
        FakeRelease::new("v1.1.0-rc1", ["feeder.py"])
            .prerelease()
            .body("Try the new hopper")
            .published(1_700_000_300),
        FakeRelease::new("v1.0.0", ["feeder.py"])
            .body("Stable feeder")
            .published(1_700_000_200),
        FakeRelease::new("v0.9.0", ["feeder.py"]).published(1_700_000_100),
        FakeRelease::new("v0.8.0", ["notes.txt"]).published(1_700_000_000),
    ]);
    v
}

impl Env {
    async fn new() -> Env {
        let fake = FakeGithub::start().await;
        let dir = tempfile::tempdir().unwrap();
        let (app, state, t) = test_app_with_plugins(&fake.url, &dir.path().join("plugin-cache"));
        let mallard = pane_session(&app, &state, "mallard").await;
        let teal = pane_session(&app, &state, "teal").await;
        fake.add_release_repo(FEEDER.0, FEEDER.1, feeder_releases(None));
        // Only pre-releases, with one script named after one system.
        fake.add_release_repo(
            SPOOL.0,
            SPOOL.1,
            vec![
                FakeRelease::new("v1.0.83", [SPOOL_PY]).prerelease(),
                FakeRelease::new("v1.0.79", [SPOOL_PY]).prerelease(),
            ],
        );
        Env {
            fake,
            app,
            _state: state,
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

    async fn add(&self, who: &(String, String), body: Value) -> Value {
        let (s, row) = self.web("POST", "/web/api/plugins", who, Some(body)).await;
        assert_eq!(s, StatusCode::OK, "{row}");
        row
    }

    async fn choose(&self, who: &(String, String), id: &str, body: Value) -> (StatusCode, Value) {
        let uri = format!("/web/api/plugins/{id}/version");
        self.web("POST", &uri, who, Some(body)).await
    }

    /// The entry OrcaSlicer lists for plugin `id`.
    async fn orca_entry(&self, who: &(String, String), id: &str) -> Value {
        let req = authed("GET", "/api/v1/plugins/subscriptions", &who.0, None);
        let (s, _, v) = call(&self.app, req).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == id)
            .cloned()
            .unwrap_or(Value::Null)
    }

    /// OrcaSlicer's download call for `version` of `id`.
    async fn download(&self, who: &(String, String), id: &str, version: &str, os: &str) -> Value {
        let body = json!({"data": [{"plugin_id": id, "version": version}]});
        let uri = format!("/api/v1/plugins/download?{os}");
        let (s, _, v) = call(&self.app, authed("POST", &uri, &who.0, Some(body))).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v
    }

    fn link(&self, (owner, repo): (&str, &str), tag: &str, name: &str) -> String {
        self.fake.asset_url(owner, repo, tag, name)
    }
}

fn versions(v: &Value) -> Vec<(String, bool)> {
    v["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["version"].as_str().unwrap().to_string(),
                r["prerelease"].as_bool().unwrap(),
            )
        })
        .collect()
}

fn changelog_versions(entry: &Value) -> Vec<String> {
    entry["changelog"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["version"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn version_window_lists_installable_releases_and_pre_releases() {
    let e = Env::new().await;
    let (s, v) = e
        .web(
            "GET",
            "/web/api/plugins/versions?repo=pond/feeder",
            &e.mallard,
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["kind"], "release");
    assert_eq!(
        versions(&v),
        [
            ("1.1.0-rc1".to_string(), true),
            ("1.0.0".to_string(), false),
            ("0.9.0".to_string(), false),
        ],
        "0.8.0 has nothing to install"
    );
    assert_eq!(
        (&v["newest"], &v["newest_any"]),
        (&json!("1.0.0"), &json!("1.1.0-rc1"))
    );
    // Looking is not adding.
    let (_, list) = e.web("GET", "/web/api/plugins", &e.mallard, None).await;
    assert_eq!(list["data"], json!([]));

    let (s, v) = e
        .web(
            "GET",
            "/web/api/plugins/versions?repo=not%20a%20repo",
            &e.mallard,
            None,
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
}

#[tokio::test]
async fn default_add_takes_no_pre_releases() {
    let e = Env::new().await;
    let id = id_of(FEEDER);
    let row = e.add(&e.mallard, json!({"repo": "pond/feeder"})).await;
    assert_eq!(row["latest_version"], "1.0.0");
    assert_eq!(row["prereleases"], false);
    assert_eq!(row["has_prereleases"], true);
    assert_eq!(row["chosen_version"], Value::Null);
    let entry = e.orca_entry(&e.mallard, &id).await;
    assert_eq!(entry["version"], "1.0.0");
    // Only versions it can install; 0.8.0 has no file for OrcaSlicer.
    assert_eq!(changelog_versions(&entry), ["1.0.0", "0.9.0"]);
    // A pre-release is not handed out to it.
    let v = e
        .download(&e.mallard, &id, "1.1.0-rc1", "os=linux&arch=x86_64")
        .await;
    assert_eq!(v["data"], json!([]), "{v}");
}

#[tokio::test]
async fn an_older_pick_is_kept_until_a_newer_release_appears() {
    let e = Env::new().await;
    let id = id_of(FEEDER);
    let row = e
        .add(
            &e.mallard,
            json!({"repo": "pond/feeder", "version": "0.9.0"}),
        )
        .await;
    assert_eq!(
        (&row["latest_version"], &row["chosen_version"]),
        (&json!("0.9.0"), &json!("0.9.0"))
    );
    assert_eq!(row["newest_version"], "1.0.0");
    assert_eq!(e.orca_entry(&e.mallard, &id).await["version"], "0.9.0");
    let v = e
        .download(&e.mallard, &id, "0.9.0", "os=linux&arch=x86_64")
        .await;
    assert_eq!(
        v["data"][0]["download_link"],
        e.link(FEEDER, "v0.9.0", "feeder.py")
    );
    let tags = format!("/repos/{}/{}/releases/tags/", FEEDER.0, FEEDER.1);
    assert_eq!(e.fake.hit_count(&tags), 0, "stored versions need no call");
    // Not an update: the PC has what the account picked.
    let (_, list) = e.web("GET", "/web/api/plugins", &e.mallard, None).await;
    assert_eq!(list["data"][0]["update_available"], false);

    // A pre-release above it does not end the pick of a stable-only account...
    e.fake.set_releases(
        FEEDER.0,
        FEEDER.1,
        feeder_releases(Some(
            FakeRelease::new("v1.2.0-rc1", ["feeder.py"]).prerelease(),
        )),
    );
    let check = format!("/web/api/plugins/{id}/check");
    let (s, row) = e.web("POST", &check, &e.mallard, None).await;
    assert_eq!(s, StatusCode::OK, "{row}");
    assert_eq!(row["latest_version"], "0.9.0");
    // ...a newer release does, and it becomes an update.
    e.fake.set_releases(
        FEEDER.0,
        FEEDER.1,
        feeder_releases(Some(FakeRelease::new("v1.2.0", ["feeder.py"]))),
    );
    common::advance(&e.t, 61_000);
    let (s, row) = e.web("POST", &check, &e.mallard, None).await;
    assert_eq!(s, StatusCode::OK, "{row}");
    assert_eq!(row["latest_version"], "1.2.0");
    assert_eq!(row["update_available"], true);
    assert_eq!(e.orca_entry(&e.mallard, &id).await["version"], "1.2.0");
}

#[tokio::test]
async fn picking_a_pre_release_takes_pre_releases() {
    let e = Env::new().await;
    let id = id_of(FEEDER);
    let row = e
        .add(
            &e.mallard,
            json!({"repo": "pond/feeder", "version": "1.1.0-rc1"}),
        )
        .await;
    assert_eq!(row["prereleases"], true);
    assert_eq!(row["latest_version"], "1.1.0-rc1");
    assert_eq!(
        row["chosen_version"],
        Value::Null,
        "the newest one is just followed"
    );
    let entry = e.orca_entry(&e.mallard, &id).await;
    assert_eq!(entry["version"], "1.1.0-rc1");
    assert_eq!(changelog_versions(&entry), ["1.1.0-rc1", "1.0.0", "0.9.0"]);
    let v = e
        .download(&e.mallard, &id, "1.1.0-rc1", "os=linux&arch=x86_64")
        .await;
    assert_eq!(
        v["data"][0]["download_link"],
        e.link(FEEDER, "v1.1.0-rc1", "feeder.py")
    );
}

#[tokio::test]
async fn a_plugin_with_only_pre_releases_reaches_every_system() {
    let e = Env::new().await;
    let id = id_of(SPOOL);
    let row = e.add(&e.mallard, json!({"repo": "waif/spool"})).await;
    assert_eq!(row["kind"], "release");
    assert_eq!(row["prereleases"], true, "nothing else to install");
    assert_eq!(row["latest_version"], "1.0.83");
    assert_eq!(e.orca_entry(&e.mallard, &id).await["version"], "1.0.83");
    for os in [
        "os=macosx&arch=arm64",
        "os=linux&arch=x86_64",
        "os=win&arch=x86_64",
    ] {
        let v = e.download(&e.mallard, &id, "1.0.83", os).await;
        assert_eq!(
            v["data"][0]["download_link"],
            e.link(SPOOL, "v1.0.83", SPOOL_PY),
            "{os}"
        );
    }
    // An older pre-release can be picked.
    let (s, row) = e
        .choose(
            &e.mallard,
            &id,
            json!({"version": "1.0.79", "prereleases": true}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{row}");
    assert_eq!(row["latest_version"], "1.0.79");
}

#[tokio::test]
async fn change_version_and_back_to_the_newest() {
    let e = Env::new().await;
    let id = id_of(FEEDER);
    e.add(&e.mallard, json!({"repo": "pond/feeder"})).await;
    let mine = format!("/web/api/plugins/{id}/version");

    let (s, row) = e
        .choose(
            &e.mallard,
            &id,
            json!({"version": "0.9.0", "prereleases": false}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{row}");
    assert_eq!(row["latest_version"], "0.9.0");
    let (_, v) = e.web("GET", &mine, &e.mallard, None).await;
    assert_eq!(v["chosen_version"], "0.9.0");
    assert_eq!(v["offered_version"], "0.9.0");
    assert_eq!(versions(&v).len(), 3);

    let (s, row) = e
        .choose(
            &e.mallard,
            &id,
            json!({"version": null, "prereleases": true}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{row}");
    assert_eq!(
        (&row["latest_version"], &row["chosen_version"]),
        (&json!("1.1.0-rc1"), &Value::Null)
    );

    let (s, v) = e
        .choose(
            &e.mallard,
            &id,
            json!({"version": "7.7.7", "prereleases": false}),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let (s, _) = e
        .choose(
            &e.teal,
            &id,
            json!({"version": "0.9.0", "prereleases": false}),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "not in teal's list");
    let (s, _) = e.choose(&e.mallard, &id, json!({"version": "0.9.0"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn choices_belong_to_one_account() {
    let e = Env::new().await;
    let id = id_of(FEEDER);
    e.add(
        &e.mallard,
        json!({"repo": "pond/feeder", "version": "1.1.0-rc1"}),
    )
    .await;
    let row = e.add(&e.teal, json!({"repo": "pond/feeder"})).await;
    assert_eq!(
        (&row["latest_version"], &row["prereleases"]),
        (&json!("1.0.0"), &json!(false))
    );
    assert_eq!(e.orca_entry(&e.mallard, &id).await["version"], "1.1.0-rc1");
    assert_eq!(e.orca_entry(&e.teal, &id).await["version"], "1.0.0");
    // The second account's window is answered from the database.
    let before = e.fake.hits().len();
    let (_, v) = e
        .web(
            "GET",
            "/web/api/plugins/versions?repo=pond/feeder",
            &e.teal,
            None,
        )
        .await;
    assert_eq!(versions(&v).len(), 3);
    assert_eq!(e.fake.hits().len(), before);
}

#[tokio::test]
async fn an_unknown_version_still_adds_the_plugin() {
    let e = Env::new().await;
    let row = e
        .add(
            &e.mallard,
            json!({"repo": "pond/feeder", "version": "9.9.9"}),
        )
        .await;
    assert_eq!(row["latest_version"], "1.0.0");
    assert!(
        row["note"].as_str().unwrap().contains("not available"),
        "{row}"
    );
}

/// Debug mode says which version an account's PCs are offered.
#[tokio::test]
async fn debug_mode_follows_version_choices() {
    use localorcacloud::debug::{Level, Reporter, observe};
    use std::sync::{Arc, Mutex};
    let mut e = Env::new().await;
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = lines.clone();
    let reporter = Arc::new(Reporter::new(move |_, line| {
        sink.lock().unwrap().push(line.to_string())
    }));
    reporter.set_level(Level::Steps);
    e.app = e
        .app
        .clone()
        .layer(axum::middleware::from_fn_with_state(reporter, observe));
    let expect = |what: &str| {
        let got = std::mem::take(&mut *lines.lock().unwrap()).join("\n");
        assert!(got.contains(what), "{what:?} is not in:\n{got}");
    };
    let id = id_of(FEEDER);
    e.add(
        &e.mallard,
        json!({"repo": "pond/feeder", "version": "0.9.0"}),
    )
    .await;
    expect("added pond/feeder: 0.9.0 (picked; it follows the newest once a newer version appears)");
    e.choose(
        &e.mallard,
        &id,
        json!({"version": null, "prereleases": true}),
    )
    .await;
    expect("changed the version of pond/feeder: 1.1.0-rc1, pre-releases included");
    e.choose(
        &e.mallard,
        &id,
        json!({"version": "7.7.7", "prereleases": false}),
    )
    .await;
    expect("PROBLEM: a version could not be chosen: that version is not available any more");
    e.add(&e.teal, json!({"repo": "pond/feeder", "version": "9.9.9"}))
        .await;
    expect("PROBLEM: the picked version was not used");
}

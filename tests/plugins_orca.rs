//! The Orca Cloud plugin endpoints with the plugin feature on, against the
//! fake GitHub.

mod common;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use common::fake_github::{FakeGithub, FakeRelease};
use common::{NOW_MS, advance, authed, call, sign_in, test_app_with_plugins, user_id};
use http_body_util::BodyExt;
use localorcacloud::app::{AppState, build_router};
use localorcacloud::db;
use localorcacloud::plugins::Plugins;
use localorcacloud::plugins::check;
use localorcacloud::plugins::repo::{RepoRef, plugin_id};
use localorcacloud::plugins::store;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::AtomicI64;
use tower::ServiceExt;

const NOW_S: i64 = NOW_MS / 1000;
const HOST: &str = "192.0.2.10:8080";

const BAMBOO: (&str, &str) = ("persano", "bamboo-network-plugin");
const BAMBOO_ASSETS: [&str; 7] = [
    "bamboo_network_linux_arm64.whl",
    "bamboo_network_linux_x86_64.whl",
    "bamboo_network_macosx_arm64.whl",
    "bamboo_network_macosx_x86_64.whl",
    "bamboo_network_win_arm64.whl",
    "bamboo_network_win_x86_64.whl",
    "bamboo_network_plugin.zip",
];

const SPOOLMAN: (&str, &str) = ("teal", "orcaslicer-plugin-spoolman");
const SPOOLMAN_PYPROJECT: &str = r#"[project]
name = "orcaslicer-plugin-spoolman"
version = "1.0.0"
description = "Spoolman for OrcaSlicer"
dependencies = ["requests"]
"#;
const SPOOLMAN_WHEEL: &str = "orcaslicer_plugin_spoolman-1.0.0-py3-none-any.whl";

/// The fake GitHub, an app with plugins on, and the accounts `mallard`
/// and `teal` signed in like the slicer.
struct Env {
    fake: FakeGithub,
    app: Router,
    state: AppState,
    t: Arc<AtomicI64>,
    mallard: String,
    teal: String,
    _dir: tempfile::TempDir,
}

impl Env {
    async fn new() -> Env {
        let fake = FakeGithub::start().await;
        let dir = tempfile::tempdir().unwrap();
        let (app, state, t) = test_app_with_plugins(&fake.url, &dir.path().join("plugin-cache"));
        let token = |v: Value| v["access_token"].as_str().unwrap().to_string();
        let mallard = token(sign_in(&app, &state, "mallard").await);
        let teal = token(sign_in(&app, &state, "teal").await);
        add_bamboo(&fake);
        fake.add_source_repo(
            SPOOLMAN.0,
            SPOOLMAN.1,
            SPOOLMAN_PYPROJECT,
            spoolman_files("one"),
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

    fn p(&self) -> &Plugins {
        self.state.plugins.as_deref().unwrap()
    }

    fn now(&self) -> i64 {
        (self.state.clock)()
    }

    /// Adds `owner/repo` to `username`'s list like the pane does.
    async fn add(&self, username: &str, (owner, repo): (&str, &str)) {
        let uid = user_id(&self.state, username);
        check::add_repo(
            self.p(),
            &self.state.db,
            self.now(),
            &uid,
            &format!("{owner}/{repo}"),
        )
        .await
        .unwrap();
    }

    async fn check(&self, repo: (&str, &str)) {
        check::check_source(self.p(), &self.state.db, self.now(), &id_of(repo))
            .await
            .unwrap();
    }

    async fn get(&self, uri: &str, token: &str) -> (StatusCode, Value) {
        let (s, _, v) = call(&self.app, authed("GET", uri, token, None)).await;
        (s, v)
    }

    /// The slicer's download call for one plugin.
    async fn download(
        &self,
        token: &str,
        id: &str,
        version: Option<&str>,
        os_arch: &str,
    ) -> (StatusCode, Value) {
        download_on(&self.app, token, id, version, os_arch, &[]).await
    }

    /// The `download_link` of a successful download.
    async fn link(&self, token: &str, id: &str, version: Option<&str>) -> String {
        let (s, v) = self
            .download(token, id, version, "os=linux&arch=x86_64")
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["not_found"], json!([]), "{v}");
        v["data"][0]["download_link"].as_str().unwrap().to_string()
    }

    /// GETs a file link without auth: status, headers, body.
    async fn fetch(&self, link: &str) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let path = link
            .strip_prefix(&format!("http://{HOST}"))
            .or_else(|| link.strip_prefix(&format!("https://{HOST}")))
            .unwrap_or(link);
        let resp = self
            .app
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let (s, h) = (resp.status(), resp.headers().clone());
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (s, h, body.to_vec())
    }

    /// The cached wheel of `version` of spoolman.
    fn cached_wheel(&self, version: &str) -> Vec<u8> {
        let s = store::source(&self.state.db, &id_of(SPOOLMAN)).unwrap();
        let b = s.built.iter().find(|b| b.version == version).unwrap();
        std::fs::read(check::wheel_path(self.p(), &s.id, b)).unwrap()
    }
}

async fn download_on(
    app: &Router,
    token: &str,
    id: &str,
    version: Option<&str>,
    os_arch: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut item = json!({"plugin_id": id});
    if let Some(v) = version {
        item["version"] = json!(v);
    }
    let mut b = Request::post(format!("/api/v1/plugins/download?{os_arch}"))
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("host", HOST);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let req = b
        .body(Body::from(json!({"data": [item]}).to_string()))
        .unwrap();
    let (s, _, v) = call(app, req).await;
    (s, v)
}

fn id_of((owner, repo): (&str, &str)) -> String {
    plugin_id(&RepoRef {
        owner: owner.into(),
        repo: repo.into(),
    })
}

/// Publishes v0.2.70 next to bamboo's two releases, after it was added: a
/// version the server has not stored, so a download of it asks GitHub.
fn add_unstored_bamboo_release(fake: &FakeGithub) {
    fake.set_releases(
        BAMBOO.0,
        BAMBOO.1,
        vec![
            FakeRelease::new("v0.2.80", BAMBOO_ASSETS).published(NOW_S - 100),
            FakeRelease::new("v0.2.79", BAMBOO_ASSETS).published(NOW_S - 1000),
            FakeRelease::new("v0.2.70", BAMBOO_ASSETS).published(NOW_S - 5000),
        ],
    );
}

fn add_bamboo(fake: &FakeGithub) {
    fake.add_release_repo(
        BAMBOO.0,
        BAMBOO.1,
        vec![
            FakeRelease::new("v0.2.80", BAMBOO_ASSETS)
                .body("Faster uploads")
                .published(NOW_S - 100),
            FakeRelease::new("v0.2.79", BAMBOO_ASSETS)
                .body("First release")
                .published(NOW_S - 1000),
        ],
    );
}

fn spoolman_files(marker: &str) -> Vec<(&'static str, String)> {
    vec![
        (
            "orcaslicer_plugin_spoolman/__init__.py",
            format!("MARKER = {marker:?}\n"),
        ),
        ("README.md", "# Spoolman for OrcaSlicer\n".to_string()),
    ]
}

fn ok_link(id: &str, link: &str) -> Value {
    json!({
        "data": [{"plugin_id": id, "download_link": link}],
        "not_found": [],
        "unauthorised": [],
    })
}

fn not_found(id: &str, reason: &str) -> Value {
    json!({"data": [], "not_found": [{"id": id, "reason": reason}], "unauthorised": []})
}

fn bamboo_changelog() -> Value {
    let id = id_of(BAMBOO);
    json!([
        {
            "id": format!("{id}-0.2.80"),
            "plugin_id": id,
            "version": "0.2.80",
            "changelog": "Faster uploads",
            "created_time": NOW_S - 100,
        },
        {
            "id": format!("{id}-0.2.79"),
            "plugin_id": id,
            "version": "0.2.79",
            "changelog": "First release",
            "created_time": NOW_S - 1000,
        },
    ])
}

#[tokio::test]
async fn lists_subscribed_plugins_like_orca_cloud() {
    let e = Env::new().await;
    e.add("mallard", BAMBOO).await;
    // Listed in the order added (`added_at` has whole seconds).
    advance(&e.t, 1000);
    e.add("mallard", SPOOLMAN).await;
    let (bamboo, spoolman) = (id_of(BAMBOO), id_of(SPOOLMAN));

    let (s, v) = e
        .get(
            "/api/v1/plugins/subscriptions?include=changelog",
            &e.mallard,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v,
        json!({
            "data": [
                {
                    "uuid": bamboo,
                    "id": bamboo,
                    "name": "bamboo-network-plugin",
                    "version": "0.2.80",
                    "creator_display_name": "persano",
                    "type_label": "GitHub",
                    "sharing_token": bamboo,
                    "changelog": bamboo_changelog(),
                },
                {
                    "uuid": spoolman,
                    "id": spoolman,
                    "name": "orcaslicer-plugin-spoolman",
                    "version": "1.0.0",
                    "creator_display_name": "teal",
                    "type_label": "GitHub",
                    "sharing_token": spoolman,
                    "entry_package": "orcaslicer_plugin_spoolman",
                    "changelog": [],
                },
            ],
            "not_found": [],
            "unauthorised": [],
        })
    );
    // OrcaSlicer reads created_time as a 32-bit int: seconds, not ms.
    for entry in v["data"][0]["changelog"].as_array().unwrap() {
        assert!(entry["created_time"].as_i64().unwrap() < 1 << 31);
    }

    let (s, v) = e
        .get(
            &format!("/api/v1/plugins/{bamboo}/changelog?limit=100"),
            &e.mallard,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!({"data": bamboo_changelog()}));

    // Another account sees nothing, and no changelog of plugins it lacks.
    let (_, v) = e.get("/api/v1/plugins/subscriptions", &e.teal).await;
    assert_eq!(v, json!({"data": [], "not_found": [], "unauthorised": []}));
    let (s, v) = e
        .get(&format!("/api/v1/plugins/{bamboo}/changelog"), &e.teal)
        .await;
    assert_eq!((s, v), (StatusCode::NOT_FOUND, json!({"status": "failed"})));

    // A row this version cannot read is left out.
    db::lock(&e.state.db)
        .execute(
            "UPDATE plugin_sources SET kind = 'later' WHERE id = ?1",
            [&spoolman],
        )
        .unwrap();
    let (_, v) = e.get("/api/v1/plugins/subscriptions", &e.mallard).await;
    let ids: Vec<&str> = v["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["uuid"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [bamboo.as_str()]);

    // The mine list stays empty.
    let (s, v) = e.get("/api/v1/plugins/mine", &e.mallard).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!({"data": [], "next_offset": null}));
}

#[tokio::test]
async fn download_release_per_platform() {
    let e = Env::new().await;
    e.add("mallard", BAMBOO).await;
    let id = id_of(BAMBOO);
    let before = e.fake.requests().len();

    for os in ["win", "macosx", "linux"] {
        for arch in ["x86_64", "arm64"] {
            let (s, v) = e
                .download(&e.mallard, &id, None, &format!("os={os}&arch={arch}"))
                .await;
            assert_eq!(s, StatusCode::OK, "{os}/{arch}: {v}");
            let url = e.fake.asset_url(
                BAMBOO.0,
                BAMBOO.1,
                "v0.2.80",
                &format!("bamboo_network_{os}_{arch}.whl"),
            );
            assert_eq!(v, ok_link(&id, &url), "{os}/{arch}");
        }
    }
    // The latest version asked for by name needs no GitHub call either.
    let (_, v) = e
        .download(&e.mallard, &id, Some("0.2.80"), "os=linux&arch=arm64")
        .await;
    assert_eq!(
        v["data"][0]["download_link"],
        e.fake.asset_url(
            BAMBOO.0,
            BAMBOO.1,
            "v0.2.80",
            "bamboo_network_linux_arm64.whl"
        )
    );

    let (s, v) = e.download(&e.mallard, &id, None, "os=win&arch=i386").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, not_found(&id, "requested os not found"));

    assert_eq!(e.fake.requests().len(), before, "{:?}", e.fake.hits());
}

#[tokio::test]
async fn download_old_release_version() {
    let e = Env::new().await;
    e.add("mallard", BAMBOO).await;
    let id = id_of(BAMBOO);

    let (s, v) = e
        .download(&e.mallard, &id, Some("0.2.79"), "os=macosx&arch=arm64")
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let url = e.fake.asset_url(
        BAMBOO.0,
        BAMBOO.1,
        "v0.2.79",
        "bamboo_network_macosx_arm64.whl",
    );
    assert_eq!(v, ok_link(&id, &url));
    let tags = format!("/repos/{}/{}/releases/tags/", BAMBOO.0, BAMBOO.1);
    assert_eq!(e.fake.hit_count(&tags), 0, "a stored version needs no call");

    // One the server has not stored is looked up.
    add_unstored_bamboo_release(&e.fake);
    let (s, v) = e
        .download(&e.mallard, &id, Some("0.2.70"), "os=macosx&arch=arm64")
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let url = e.fake.asset_url(
        BAMBOO.0,
        BAMBOO.1,
        "v0.2.70",
        "bamboo_network_macosx_arm64.whl",
    );
    assert_eq!(v, ok_link(&id, &url));
    assert!(e.fake.hit_count(&format!("{tags}v0.2.70")) > 0);

    let (s, v) = e
        .download(&e.mallard, &id, Some("0.1.0"), "os=macosx&arch=arm64")
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, not_found(&id, "requested version not found"));
}

#[tokio::test]
async fn download_source_wheel() {
    let e = Env::new().await;
    e.add("teal", SPOOLMAN).await;
    let id = id_of(SPOOLMAN);

    let link = e.link(&e.teal, &id, None).await;
    let prefix = format!("http://{HOST}/plugin-files/");
    assert!(link.starts_with(&prefix), "{link}");
    let (_, v) = e.download(&e.teal, &id, None, "os=win&arch=arm64").await;
    assert!(
        v["data"][0]["download_link"]
            .as_str()
            .unwrap()
            .starts_with(&prefix),
        "a built wheel fits every platform: {v}"
    );

    let (s, h, body) = e.fetch(&link).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["content-type"], "application/octet-stream");
    assert_eq!(
        h["content-disposition"],
        format!("attachment; filename=\"{SPOOLMAN_WHEEL}\"").as_str()
    );
    assert_eq!(body, e.cached_wheel("1.0.0"));

    // A changed character in the token's signature or its contents.
    let token = link.strip_prefix(&prefix).unwrap();
    let (payload, mac) = token.split_once('.').unwrap();
    let flip = |s: &str| {
        let mut c: Vec<char> = s.chars().collect();
        c[0] = if c[0] == 'A' { 'B' } else { 'A' };
        c.into_iter().collect::<String>()
    };
    for bad in [
        format!("{payload}.{}", flip(mac)),
        format!("{}.{mac}", flip(payload)),
        payload.to_string(),
        "x.y".to_string(),
    ] {
        let (s, _, _) = e.fetch(&format!("/plugin-files/{bad}")).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{bad}");
    }

    advance(&e.t, 16 * 60 * 1000);
    let (s, _, _) = e.fetch(&link).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "expired");
}

#[tokio::test]
async fn missing_wheel_is_rebuilt() {
    let e = Env::new().await;
    e.add("teal", SPOOLMAN).await;
    let id = id_of(SPOOLMAN);
    let wheel = e.cached_wheel("1.0.0");
    let s = store::source(&e.state.db, &id).unwrap();
    let path = check::wheel_path(e.p(), &id, &s.built[0]);
    std::fs::remove_file(&path).unwrap();

    let link = e.link(&e.teal, &id, None).await;
    let (s, _, body) = e.fetch(&link).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body, wheel);
    assert!(path.exists(), "the rebuilt wheel is kept");
}

#[tokio::test]
async fn source_previous_version_still_served() {
    let e = Env::new().await;
    e.add("teal", SPOOLMAN).await;
    let id = id_of(SPOOLMAN);
    let old = e.cached_wheel("1.0.0");
    e.fake.bump_source(
        SPOOLMAN.0,
        SPOOLMAN.1,
        &SPOOLMAN_PYPROJECT.replace("1.0.0", "1.0.1"),
        spoolman_files("two"),
    );
    e.check(SPOOLMAN).await;

    let link = e.link(&e.teal, &id, None).await;
    let (_, _, body) = e.fetch(&link).await;
    assert_eq!(body, e.cached_wheel("1.0.1"));

    let link = e.link(&e.teal, &id, Some("1.0.0")).await;
    let (s, h, body) = e.fetch(&link).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        h["content-disposition"],
        format!("attachment; filename=\"{SPOOLMAN_WHEEL}\"").as_str()
    );
    assert_eq!(body, old);

    let (s, v) = e
        .download(&e.teal, &id, Some("0.9.0"), "os=linux&arch=x86_64")
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, not_found(&id, "requested version not found"));
}

#[tokio::test]
async fn https_and_proxy_links() {
    let e = Env::new().await;
    e.add("teal", SPOOLMAN).await;
    let id = id_of(SPOOLMAN);
    let proto = [("x-forwarded-proto", "https")];
    let link_of = |v: Value| v["data"][0]["download_link"].as_str().unwrap().to_string();

    let tls = build_router(AppState {
        https: true,
        ..e.state.clone()
    });
    let (_, v) = download_on(&tls, &e.teal, &id, None, "os=linux", &[]).await;
    assert!(link_of(v).starts_with(&format!("https://{HOST}/plugin-files/")));

    let proxied = build_router(AppState {
        behind_proxy: true,
        ..e.state.clone()
    });
    let (_, v) = download_on(&proxied, &e.teal, &id, None, "os=linux", &proto).await;
    assert!(link_of(v).starts_with(&format!("https://{HOST}/plugin-files/")));
    let (_, v) = download_on(&proxied, &e.teal, &id, None, "os=linux", &[]).await;
    assert!(link_of(v).starts_with(&format!("http://{HOST}/plugin-files/")));

    // Without a proxy in front, the header is the client's own and ignored.
    let (_, v) = download_on(&e.app, &e.teal, &id, None, "os=linux", &proto).await;
    assert!(link_of(v).starts_with(&format!("http://{HOST}/plugin-files/")));
}

#[tokio::test]
async fn download_records_installed_version() {
    let e = Env::new().await;
    e.add("mallard", BAMBOO).await;
    let id = id_of(BAMBOO);
    let uid = user_id(&e.state, "mallard");

    e.download(&e.mallard, &id, Some("0.2.79"), "os=linux&arch=x86_64")
        .await;
    assert_eq!(store::updates_count(&e.state.db, &uid), 1);
    let sub = store::list_for_user(&e.state.db, &uid).remove(0);
    assert_eq!(sub.downloaded_version.as_deref(), Some("0.2.79"));

    e.download(&e.mallard, &id, None, "os=linux&arch=x86_64")
        .await;
    assert_eq!(store::updates_count(&e.state.db, &uid), 0);

    e.fake.set_releases(
        BAMBOO.0,
        BAMBOO.1,
        vec![
            FakeRelease::new("v0.2.81", BAMBOO_ASSETS),
            FakeRelease::new("v0.2.80", BAMBOO_ASSETS),
        ],
    );
    e.check(BAMBOO).await;
    assert_eq!(store::updates_count(&e.state.db, &uid), 1);

    // A failed download records nothing.
    e.download(&e.mallard, &id, None, "os=win&arch=i386").await;
    assert_eq!(store::updates_count(&e.state.db, &uid), 1);
}

#[tokio::test]
async fn unsubscribe_from_orca() {
    let e = Env::new().await;
    e.add("mallard", BAMBOO).await;
    e.add("mallard", SPOOLMAN).await;
    let (bamboo, spoolman) = (id_of(BAMBOO), id_of(SPOOLMAN));
    let unknown = "00000000-0000-4000-8000-000000000000";

    let (s, _, v) = call(
        &e.app,
        authed(
            "DELETE",
            &format!("/api/v1/plugins/subscriptions?ids={bamboo},{unknown}"),
            &e.mallard,
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!({"not_found": [unknown]}));
    let (_, v) = e.get("/api/v1/plugins/subscriptions", &e.mallard).await;
    let ids: Vec<&str> = v["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["uuid"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [spoolman.as_str()]);
    // Nobody has bamboo now: it is dropped with its files.
    assert!(store::source(&e.state.db, &bamboo).is_none());

    let (s, _, v) = call(
        &e.app,
        authed(
            "DELETE",
            &format!("/api/v1/plugins/subscriptions/{spoolman}"),
            &e.mallard,
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!({"not_found": []}));
    assert!(store::source(&e.state.db, &spoolman).is_none());
    assert!(!e.p().cache_dir.join(&spoolman).exists());
}

#[tokio::test]
async fn subscribe_from_project() {
    let e = Env::new().await;
    e.add("mallard", BAMBOO).await;
    let id = id_of(BAMBOO);

    for _ in 0..2 {
        let (s, _, v) = call(
            &e.app,
            authed(
                "POST",
                "/api/v1/plugins/subscriptions",
                &e.teal,
                Some(json!({"plugin_id": id})),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v, json!({}));
    }
    let (_, v) = e.get("/api/v1/plugins/subscriptions", &e.teal).await;
    assert_eq!(v["data"][0]["uuid"], json!(id));
    assert_eq!(v["data"].as_array().unwrap().len(), 1);

    let (s, _, v) = call(
        &e.app,
        authed(
            "POST",
            "/api/v1/plugins/subscriptions",
            &e.teal,
            Some(json!({"plugin_id": uuid::Uuid::new_v4().to_string()})),
        ),
    )
    .await;
    assert_eq!((s, v), (StatusCode::NOT_FOUND, json!({"status": "failed"})));
}

#[tokio::test]
async fn not_subscribed_is_unauthorised() {
    let e = Env::new().await;
    e.add("mallard", BAMBOO).await;
    let id = id_of(BAMBOO);

    let (s, v) = e.download(&e.teal, &id, None, "os=linux&arch=x86_64").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        v,
        json!({"data": [], "not_found": [], "unauthorised": [id]})
    );

    let unknown = "00000000-0000-4000-8000-000000000000";
    let (_, v) = e
        .download(&e.teal, unknown, None, "os=linux&arch=x86_64")
        .await;
    assert_eq!(v, not_found(unknown, "requested plugin not found"));
}

#[tokio::test]
async fn repo_redirect() {
    let e = Env::new().await;
    e.add("mallard", BAMBOO).await;

    let resp = e
        .app
        .clone()
        .oneshot(
            Request::get(format!("/p/{}", id_of(BAMBOO)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(
        resp.headers()["location"],
        "https://github.com/persano/bamboo-network-plugin"
    );

    let (s, _, _) = call(
        &e.app,
        Request::get("/p/00000000-0000-4000-8000-000000000000")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// HTTP/2 (which the built-in HTTPS offers) sends no `Host` header; the
/// address is in the request URI instead.
#[tokio::test]
async fn links_over_http2_and_odd_hosts() {
    let e = Env::new().await;
    e.add("teal", SPOOLMAN).await;
    let body = json!({"data": [{"plugin_id": id_of(SPOOLMAN)}]});

    let uri = format!("https://{HOST}/api/v1/plugins/download?os=linux&arch=x86_64");
    let req = authed("POST", &uri, &e.teal, Some(body.clone()));
    let (_, _, v) = call(&e.app, req).await;
    let link = v["data"][0]["download_link"].as_str().unwrap();
    assert!(
        link.starts_with(&format!("http://{HOST}/plugin-files/")),
        "{link}"
    );

    // Container names may have an underscore.
    for host in ["orca_cloud:8080", "[2001:db8::1]:8080"] {
        let mut req = authed(
            "POST",
            "/api/v1/plugins/download",
            &e.teal,
            Some(body.clone()),
        );
        req.headers_mut().insert("host", host.parse().unwrap());
        let (_, _, v) = call(&e.app, req).await;
        let link = v["data"][0]["download_link"].as_str().unwrap();
        assert!(
            link.starts_with(&format!("http://{host}/plugin-files/")),
            "{link}"
        );
    }
}

/// The row keeps `import_name` and `built` after the repository starts
/// publishing wheels; neither may be used then.
#[tokio::test]
async fn source_turned_release_serves_the_release() {
    let e = Env::new().await;
    e.add("teal", SPOOLMAN).await;
    let id = id_of(SPOOLMAN);
    let old_link = e.link(&e.teal, &id, None).await;
    let wheel = "orcaslicer_plugin_spoolman-2.0.0-py3-none-any.whl";
    e.fake
        .set_releases(SPOOLMAN.0, SPOOLMAN.1, vec![("v2.0.0", vec![wheel])]);
    e.check(SPOOLMAN).await;

    let s = store::source(&e.state.db, &id).unwrap();
    assert!(s.import_name.is_some() && !s.built.is_empty());
    let (_, v) = e.get("/api/v1/plugins/subscriptions", &e.teal).await;
    assert_eq!(v["data"][0]["version"], "2.0.0");
    assert!(v["data"][0].get("entry_package").is_none(), "{v}");
    assert_eq!(
        e.link(&e.teal, &id, None).await,
        e.fake.asset_url(SPOOLMAN.0, SPOOLMAN.1, "v2.0.0", wheel)
    );
    let (_, v) = e.download(&e.teal, &id, Some("1.0.0"), "os=linux").await;
    assert_eq!(v, not_found(&id, "requested version not found"));
    assert_eq!(e.fetch(&old_link).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn subscribe_from_project_respects_the_limit() {
    let e = Env::new().await;
    e.add("mallard", BAMBOO).await;
    let teal = user_id(&e.state, "teal");
    {
        let conn = db::lock(&e.state.db);
        for i in 0..check::MAX_PER_ACCOUNT {
            conn.execute(
                "INSERT INTO plugin_sources(id, owner, repo, kind, name, created_at)
                 VALUES(?1, 'mallard', ?1, 'release', ?1, 1)",
                [format!("p{i}")],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO plugin_subscriptions(user_id, source_id, added_at)
                 VALUES(?1, ?2, 1)",
                [&teal, &format!("p{i}")],
            )
            .unwrap();
        }
    }
    for (id, status) in [
        (id_of(BAMBOO), StatusCode::FORBIDDEN),
        ("p0".to_string(), StatusCode::OK),
    ] {
        let req = authed(
            "POST",
            "/api/v1/plugins/subscriptions",
            &e.teal,
            Some(json!({"plugin_id": id})),
        );
        assert_eq!(call(&e.app, req).await.0, status, "{id}");
    }
    assert_eq!(
        store::list_for_user(&e.state.db, &teal).len(),
        check::MAX_PER_ACCOUNT
    );
}

/// POSTs a download request for these `(plugin id, version)` items.
async fn download_items(e: &Env, token: &str, items: &[(&str, &str)]) -> (StatusCode, Value) {
    let data: Vec<Value> = items
        .iter()
        .map(|(id, version)| json!({"plugin_id": id, "version": version}))
        .collect();
    let uri = "/api/v1/plugins/download?os=linux&arch=x86_64";
    let req = authed("POST", uri, token, Some(json!({"data": data})));
    let (s, _, v) = call(&e.app, req).await;
    (s, v)
}

#[tokio::test]
async fn too_many_download_items_refused() {
    let e = Env::new().await;
    e.add("mallard", BAMBOO).await;
    let id = id_of(BAMBOO);
    let before = e.fake.requests().len();
    let versions: Vec<String> = (0..51).map(|i| format!("0.1.{i}")).collect();
    let items: Vec<(&str, &str)> = versions.iter().map(|v| (id.as_str(), v.as_str())).collect();

    let (s, v) = download_items(&e, &e.mallard, &items).await;
    assert_eq!(
        (s, v),
        (StatusCode::BAD_REQUEST, json!({"status": "failed"}))
    );
    assert_eq!(e.fake.requests().len(), before, "{:?}", e.fake.hits());

    // Fifty are still answered, each one.
    let (s, v) = download_items(&e, &e.mallard, &items[..50]).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["not_found"].as_array().unwrap().len(), 50);
}

#[tokio::test]
async fn duplicate_download_items_count_once() {
    let e = Env::new().await;
    e.add("mallard", BAMBOO).await;
    let id = id_of(BAMBOO);

    add_unstored_bamboo_release(&e.fake);
    let (s, v) = download_items(&e, &e.mallard, &[(id.as_str(), "0.2.70"); 60]).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let url = e.fake.asset_url(
        BAMBOO.0,
        BAMBOO.1,
        "v0.2.70",
        "bamboo_network_linux_x86_64.whl",
    );
    assert_eq!(v, ok_link(&id, &url));
    let tags = format!("/repos/{}/{}/releases/tags/", BAMBOO.0, BAMBOO.1);
    assert_eq!(e.fake.hit_count(&tags), 1);
}

#[tokio::test]
async fn old_version_lookups_are_limited_per_request() {
    let e = Env::new().await;
    e.add("mallard", BAMBOO).await;
    let id = id_of(BAMBOO);
    let tags = format!("/repos/{}/{}/releases/tags/", BAMBOO.0, BAMBOO.1);

    // Seven versions that do not exist, then one that does, past the limit;
    // the latest one needs no lookup and is still served.
    add_unstored_bamboo_release(&e.fake);
    let old = [
        "0.1.0", "0.1.1", "0.1.2", "0.1.3", "0.1.4", "0.1.5", "0.1.6", "0.2.70",
    ];
    let mut items: Vec<(&str, &str)> = old.iter().map(|v| (id.as_str(), *v)).collect();
    items.push((id.as_str(), "0.2.80"));
    let (s, v) = download_items(&e, &e.mallard, &items).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(e.fake.hit_count(&tags), 5 * 2, "{:?}", e.fake.hits());
    let missing = v["not_found"].as_array().unwrap();
    assert_eq!(missing.len(), 8);
    for m in missing {
        assert_eq!(m["reason"], "requested version not found");
    }
    assert_eq!(v["data"].as_array().unwrap().len(), 1, "{v}");

    // The limit is per request.
    let (_, v) = download_items(&e, &e.mallard, &[(id.as_str(), "0.2.70")]).await;
    assert_eq!(v["data"].as_array().unwrap().len(), 1, "{v}");
}

#[tokio::test]
async fn old_version_lookups_are_limited_per_hour() {
    let e = Env::new().await;
    e.add("mallard", BAMBOO).await;
    let id = id_of(BAMBOO);
    let tags = format!("/repos/{}/{}/releases/tags/", BAMBOO.0, BAMBOO.1);
    add_unstored_bamboo_release(&e.fake);
    let old = async || {
        e.download(&e.mallard, &id, Some("0.2.70"), "os=linux&arch=x86_64")
            .await
            .1
    };

    // 5 for the add, then 2 a lookup: seventeen fit in 40.
    for _ in 0..17 {
        assert_eq!(old().await["data"].as_array().unwrap().len(), 1);
    }
    assert_eq!(e.fake.hit_count(&tags), 17);
    assert_eq!(old().await, not_found(&id, "requested version not found"));
    assert_eq!(e.fake.hit_count(&tags), 17, "no call once over the limit");
    // The latest version needs no call and keeps working.
    e.link(&e.mallard, &id, None).await;

    advance(&e.t, 3_600_000);
    assert_eq!(old().await["data"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn version_with_leading_v() {
    let e = Env::new().await;
    e.fake.add_source_repo(
        SPOOLMAN.0,
        SPOOLMAN.1,
        &SPOOLMAN_PYPROJECT.replace("1.0.0", "v1.0.0"),
        spoolman_files("one"),
    );
    e.add("teal", SPOOLMAN).await;
    let id = id_of(SPOOLMAN);
    let (_, v) = e.get("/api/v1/plugins/subscriptions", &e.teal).await;
    assert_eq!(v["data"][0]["version"], "1.0.0");
    for version in [None, Some("1.0.0"), Some("v1.0.0")] {
        let link = e.link(&e.teal, &id, version).await;
        let (s, h, body) = e.fetch(&link).await;
        assert_eq!(s, StatusCode::OK);
        assert!(
            h["content-disposition"]
                .to_str()
                .unwrap()
                .contains(SPOOLMAN_WHEEL)
        );
        assert_eq!(body, e.cached_wheel("1.0.0"));
    }
}

/// Several PCs asking for a wheel that went missing: it is built once.
#[tokio::test]
async fn missing_wheel_is_rebuilt_once() {
    let e = Env::new().await;
    e.add("teal", SPOOLMAN).await;
    let id = id_of(SPOOLMAN);
    let s = store::source(&e.state.db, &id).unwrap();
    std::fs::remove_file(check::wheel_path(e.p(), &id, &s.built[0])).unwrap();
    let link = e.link(&e.teal, &id, None).await;
    e.fake.slow_tarballs(std::time::Duration::from_millis(200));
    let before = e.fake.hit_count("/codeload/");
    let (a, b, c) = tokio::join!(e.fetch(&link), e.fetch(&link), e.fetch(&link));
    for (s, _, body) in [a, b, c] {
        assert_eq!(s, StatusCode::OK);
        assert!(body.starts_with(b"PK"));
    }
    assert_eq!(e.fake.hit_count("/codeload/"), before + 1);
    assert_eq!(e.fake.most_parallel_tarballs(), 1);
}

/// What debug mode says about a plugin's way to a PC, and that the link's
/// token, which is enough to download the file, is not part of it.
#[tokio::test]
async fn debug_mode_follows_plugin_downloads() {
    use localorcacloud::debug::{Level, Reporter, observe};
    use std::sync::Mutex;

    let mut e = Env::new().await;
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sink = lines.clone();
    let reporter = Arc::new(Reporter::new(move |_, line| {
        sink.lock().unwrap().push(line.to_string())
    }));
    reporter.set_level(Level::Everything);
    e.app = e
        .app
        .clone()
        .layer(axum::middleware::from_fn_with_state(reporter, observe));
    let expect = |what: &str| {
        let got = std::mem::take(&mut *lines.lock().unwrap()).join("\n");
        assert!(got.contains(what), "{what:?} is not in:\n{got}");
        got
    };
    e.add("mallard", BAMBOO).await;
    e.add("mallard", SPOOLMAN).await;
    let (bamboo, spoolman) = (id_of(BAMBOO), id_of(SPOOLMAN));

    e.get("/api/v1/plugins/subscriptions", &e.mallard).await;
    expect("mallard] read the plugin list (2 plugins)");
    e.link(&e.mallard, &bamboo, None).await;
    expect("persano/bamboo-network-plugin 0.2.80 from GitHub. The PC does that by itself");
    let link = e.link(&e.mallard, &spoolman, None).await;
    expect("teal/orcaslicer-plugin-spoolman 1.0.0 from this server");
    e.fetch(&link).await;
    let token = link.rsplit('/').next().unwrap();
    let got = expect(&format!("downloading the plugin file {SPOOLMAN_WHEEL}"));
    assert!(!got.contains(token), "{got}");

    e.download(&e.mallard, &bamboo, None, "os=plan9&arch=mips")
        .await;
    expect("persano/bamboo-network-plugin has no file for this PC (plan9 mips)");
    e.download(&e.mallard, &spoolman, Some("9.9"), "os=linux&arch=x86_64")
        .await;
    expect("requested version of teal/orcaslicer-plugin-spoolman is not available");
    e.download(&e.teal, &bamboo, None, "os=linux&arch=x86_64")
        .await;
    expect("teal] PROBLEM: asked to download a plugin that is not on this account's list");
    advance(&e.t, 16 * 60_000);
    e.fetch(&link).await;
    expect("a plugin download failed: its link is over 15 minutes old");
    advance(&e.t, 3_600_000);
    e.get("/api/v1/plugins/subscriptions", &e.mallard).await;
    expect("the sign-in is over an hour old; OrcaSlicer renews it by itself");
}

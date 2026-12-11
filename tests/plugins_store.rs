mod common;

use common::NOW_MS;
use common::fake_github::{FakeGithub, FakeRelease};
use localorcacloud::accounts;
use localorcacloud::clock;
use localorcacloud::config::PluginSettings;
use localorcacloud::db::{self, Db};
use localorcacloud::plugins::Plugins;
use localorcacloud::plugins::check::{self, AddError, CheckError};
use localorcacloud::plugins::github::GhError;
use localorcacloud::plugins::repo::{RepoRef, plugin_id};
use localorcacloud::plugins::store::{self, Kind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicI64;

const NOW_S: i64 = NOW_MS / 1000;
const DAY_S: i64 = 86_400;
const DAY_MS: i64 = DAY_S * 1000;

const UNUSABLE: &str = "no release with a .whl or .py file, and no pyproject.toml with a version";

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

/// The fake, plugins pointed at it, a database with the accounts `mallard`
/// and `teal`, and the temp dir holding the cache.
struct Env {
    fake: FakeGithub,
    p: Plugins,
    db: Db,
    mallard: String,
    teal: String,
    _dir: tempfile::TempDir,
}

impl Env {
    async fn new() -> Env {
        let fake = FakeGithub::start().await;
        let dir = tempfile::tempdir().unwrap();
        let settings = PluginSettings {
            check_interval_s: DAY_S,
            github_token: None,
            github_api: fake.url.clone(),
        };
        let p = Plugins::new(settings, dir.path().join("plugin-cache")).unwrap();
        let db = db::open_in_memory();
        let mut ids = ["mallard", "teal"].map(|name| {
            accounts::create_user(&db, NOW_MS, name, name, "correct horse battery")
                .unwrap()
                .id
        });
        Env {
            fake,
            p,
            db,
            teal: std::mem::take(&mut ids[1]),
            mallard: std::mem::take(&mut ids[0]),
            _dir: dir,
        }
    }

    fn cache(&self, id: &str) -> PathBuf {
        self.p.cache_dir.join(id)
    }

    async fn add(&self, user: &str, input: &str) -> Result<store::Subscription, AddError> {
        check::add_repo(&self.p, &self.db, NOW_MS, user, input).await
    }

    fn count(&self, sql: &str) -> i64 {
        db::lock(&self.db).query_row(sql, [], |r| r.get(0)).unwrap()
    }

    /// Rows in `plugin_http_cache` for the repository `owner/repo`.
    fn cached_answers(&self, (owner, repo): (&str, &str)) -> i64 {
        let fragment = format!("/repos/{owner}/{repo}").to_lowercase();
        db::lock(&self.db)
            .query_row(
                "SELECT count(*) FROM plugin_http_cache
                 WHERE instr(lower(url), ?1 || '/') > 0 OR substr(lower(url), -length(?1)) = ?1",
                [fragment],
                |r| r.get(0),
            )
            .unwrap()
    }
}

fn id_of((owner, repo): (&str, &str)) -> String {
    plugin_id(&RepoRef {
        owner: owner.into(),
        repo: repo.into(),
    })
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

fn add_spoolman(fake: &FakeGithub) {
    fake.add_source_repo(
        SPOOLMAN.0,
        SPOOLMAN.1,
        SPOOLMAN_PYPROJECT,
        spoolman_files("one"),
    );
}

fn bump_spoolman(fake: &FakeGithub, version: &str, marker: &str) -> String {
    fake.bump_source(
        SPOOLMAN.0,
        SPOOLMAN.1,
        &SPOOLMAN_PYPROJECT.replace("1.0.0", version),
        spoolman_files(marker),
    )
}

/// File names in `dir`, sorted; empty when it does not exist.
fn files_in(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut v: Vec<String> = entries
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn wheel_file(version: &str, sha: &str) -> String {
    format!("{version}-{}.whl", &sha[..12])
}

#[tokio::test]
async fn add_release_repo() {
    let e = Env::new().await;
    add_bamboo(&e.fake);

    let sub = e
        .add(&e.mallard, "persano/bamboo-network-plugin")
        .await
        .unwrap();
    let s = &sub.source;
    assert_eq!(s.id, "9e4fef00-6128-5095-8225-d8b2d4fe40e6");
    assert_eq!((s.owner.as_str(), s.repo.as_str()), BAMBOO);
    assert_eq!(s.kind, Some(Kind::Release));
    assert_eq!(s.latest_version.as_deref(), Some("0.2.80"));
    assert_eq!(s.latest_ref.as_deref(), Some("v0.2.80"));
    assert_eq!(s.name.as_deref(), Some("bamboo-network-plugin"));
    assert_eq!(
        s.description.as_deref(),
        Some("bamboo-network-plugin, a plugin for tests")
    );
    assert_eq!(s.author.as_deref(), Some("persano"));
    assert_eq!(s.assets.len(), 7);
    for (asset, name) in s.assets.iter().zip(BAMBOO_ASSETS) {
        assert_eq!(asset.name, name);
        assert_eq!(
            asset.url,
            e.fake.asset_url(BAMBOO.0, BAMBOO.1, "v0.2.80", name)
        );
    }
    let log: Vec<(&str, &str, i64)> = s
        .changelog
        .iter()
        .map(|c| (c.version.as_str(), c.text.as_str(), c.created_s))
        .collect();
    assert_eq!(
        log,
        [
            ("0.2.80", "Faster uploads", NOW_S - 100),
            ("0.2.79", "First release", NOW_S - 1000)
        ]
    );
    assert!(s.built.is_empty());
    assert_eq!(s.import_name, None);
    assert_eq!(s.checked_at, Some(NOW_S));
    assert_eq!(s.error, None);
    assert_eq!(sub.added_at, NOW_S);
    assert_eq!(sub.downloaded_version, None);

    // Stored as returned, and listed for the account.
    assert_eq!(store::source(&e.db, &s.id).as_ref(), Some(s));
    assert_eq!(store::list_for_user(&e.db, &e.mallard), vec![sub.clone()]);
    assert!(store::list_for_user(&e.db, &e.teal).is_empty());
    // A release repo needs no cache files.
    assert!(!e.cache(&s.id).exists());

    // The same repository typed another way is the same plugin.
    assert_eq!(
        e.add(
            &e.mallard,
            "https://github.com/Persano/Bamboo-Network-Plugin.git"
        )
        .await
        .unwrap_err(),
        AddError::Already
    );
    assert_eq!(
        e.add(&e.mallard, "not a repo").await.unwrap_err(),
        AddError::BadRepo
    );
}

#[tokio::test]
async fn add_source_repo_builds_wheel() {
    let e = Env::new().await;
    add_spoolman(&e.fake);
    let sha = e.fake.head_sha(SPOOLMAN.0, SPOOLMAN.1);

    let sub = e
        .add(
            &e.teal,
            "https://github.com/teal/orcaslicer-plugin-spoolman",
        )
        .await
        .unwrap();
    let s = &sub.source;
    assert_eq!(s.kind, Some(Kind::Source));
    assert_eq!(s.latest_version.as_deref(), Some("1.0.0"));
    assert_eq!(s.latest_ref.as_deref(), Some(sha.as_str()));
    assert_eq!(s.import_name.as_deref(), Some("orcaslicer_plugin_spoolman"));
    assert_eq!(s.author.as_deref(), Some("teal"));
    assert!(s.assets.is_empty());
    assert!(s.changelog.is_empty());
    assert_eq!(s.built.len(), 1);
    assert_eq!(s.built[0].version, "1.0.0");
    assert_eq!(s.built[0].sha, sha);
    assert_eq!(
        s.built[0].file,
        "orcaslicer_plugin_spoolman-1.0.0-py3-none-any.whl"
    );

    // One wheel on disk, named after version and commit.
    let dir = e.cache(&s.id);
    assert_eq!(files_in(&dir), [wheel_file("1.0.0", &sha)]);
    let path = check::wheel_path(&e.p, &s.id, &s.built[0]);
    assert_eq!(path, dir.join(wheel_file("1.0.0", &sha)));
    let bytes = std::fs::read(&path).unwrap();
    assert!(bytes.starts_with(b"PK"), "a zip file");
    assert_eq!(store::source(&e.db, &s.id).as_ref(), Some(s));
}

#[tokio::test]
async fn source_without_bump_is_not_rebuilt() {
    let e = Env::new().await;
    add_spoolman(&e.fake);
    let sha1 = e.fake.head_sha(SPOOLMAN.0, SPOOLMAN.1);
    let id = e
        .add(&e.teal, "teal/orcaslicer-plugin-spoolman")
        .await
        .unwrap()
        .source
        .id;
    let tarballs = || {
        e.fake
            .hit_count("/repos/teal/orcaslicer-plugin-spoolman/tarball/")
    };
    assert_eq!(tarballs(), 1);
    let before = store::source(&e.db, &id).unwrap().built;

    // New commits without a version bump are not an update.
    let sha2 = bump_spoolman(&e.fake, "1.0.0", "two");
    assert_ne!(sha2, sha1);
    check::check_source(&e.p, &e.db, NOW_MS + 1000, &id)
        .await
        .unwrap();
    assert_eq!(tarballs(), 1, "no rebuild without a version bump");
    let s = store::source(&e.db, &id).unwrap();
    assert_eq!(s.built, before);
    assert_eq!(s.latest_version.as_deref(), Some("1.0.0"));
    assert_eq!(
        s.latest_ref.as_deref(),
        Some(sha1.as_str()),
        "the commit the wheel was built from"
    );
    assert_eq!(s.checked_at, Some(NOW_S + 1));
    assert_eq!(files_in(&e.cache(&id)), [wheel_file("1.0.0", &sha1)]);

    // A bump builds the new version and keeps the previous wheel.
    let sha3 = bump_spoolman(&e.fake, "1.0.1", "three");
    check::check_source(&e.p, &e.db, NOW_MS + 2000, &id)
        .await
        .unwrap();
    assert_eq!(tarballs(), 2);
    let s = store::source(&e.db, &id).unwrap();
    let built: Vec<(&str, &str)> = s
        .built
        .iter()
        .map(|b| (b.version.as_str(), b.sha.as_str()))
        .collect();
    assert_eq!(built, [("1.0.1", sha3.as_str()), ("1.0.0", sha1.as_str())]);
    assert_eq!(s.latest_version.as_deref(), Some("1.0.1"));
    assert_eq!(s.latest_ref.as_deref(), Some(sha3.as_str()));
    assert_eq!(
        files_in(&e.cache(&id)),
        [wheel_file("1.0.0", &sha1), wheel_file("1.0.1", &sha3)]
    );

    // Only the newest two are kept.
    let sha4 = bump_spoolman(&e.fake, "1.0.2", "four");
    check::check_source(&e.p, &e.db, NOW_MS + 3000, &id)
        .await
        .unwrap();
    assert_eq!(tarballs(), 3);
    let s = store::source(&e.db, &id).unwrap();
    let versions: Vec<&str> = s.built.iter().map(|b| b.version.as_str()).collect();
    assert_eq!(versions, ["1.0.2", "1.0.1"]);
    assert_eq!(
        files_in(&e.cache(&id)),
        [wheel_file("1.0.1", &sha3), wheel_file("1.0.2", &sha4)]
    );
}

#[tokio::test]
async fn failed_build_keeps_previous_wheel() {
    let e = Env::new().await;
    add_spoolman(&e.fake);
    let sha1 = e.fake.head_sha(SPOOLMAN.0, SPOOLMAN.1);
    let id = e
        .add(&e.teal, "teal/orcaslicer-plugin-spoolman")
        .await
        .unwrap()
        .source
        .id;
    let good = store::source(&e.db, &id).unwrap();

    // Version 1.0.1 ships C code, which cannot be built here.
    e.fake.bump_source(
        SPOOLMAN.0,
        SPOOLMAN.1,
        &SPOOLMAN_PYPROJECT.replace("1.0.0", "1.0.1"),
        vec![
            ("orcaslicer_plugin_spoolman/__init__.py", ""),
            ("orcaslicer_plugin_spoolman/fast.c", "int x;\n"),
        ],
    );
    let err = check::check_source(&e.p, &e.db, NOW_MS + 1000, &id)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        CheckError::Unusable("this plugin contains code that needs compiling".into())
    );
    let s = store::source(&e.db, &id).unwrap();
    assert_eq!(s.kind, Some(Kind::Source));
    assert_eq!(s.latest_version, good.latest_version);
    assert_eq!(s.latest_ref, good.latest_ref);
    assert_eq!(s.built, good.built);
    assert_eq!(s.error.as_deref(), Some(err.to_string().as_str()));
    assert_eq!(s.checked_at, Some(NOW_S + 1));
    assert_eq!(files_in(&e.cache(&id)), [wheel_file("1.0.0", &sha1)]);
}

#[tokio::test]
async fn unusable_repo_refused() {
    let e = Env::new().await;
    e.fake
        .add_release_repo("mallard", "zip-only", vec![("v1.0.0", vec!["plugin.zip"])]);
    e.fake
        .add_release_repo("mallard", "nothing", Vec::<FakeRelease>::new());

    for repo in ["zip-only", "nothing"] {
        let err = e
            .add(&e.mallard, &format!("mallard/{repo}"))
            .await
            .unwrap_err();
        assert_eq!(err, AddError::Unusable(UNUSABLE.into()), "{repo}");
        assert_eq!(err.to_string(), UNUSABLE);
        let id = id_of(("mallard", repo));
        assert_eq!(store::source(&e.db, &id), None);
        assert!(!e.cache(&id).exists());
        assert_eq!(e.cached_answers(("mallard", repo)), 0, "{repo}");
    }
    assert_eq!(e.count("SELECT count(*) FROM plugin_sources"), 0);
    assert_eq!(e.count("SELECT count(*) FROM plugin_subscriptions"), 0);
    assert!(store::list_for_user(&e.db, &e.mallard).is_empty());

    // A pyproject.toml whose version is not written out is refused with
    // its own reason.
    e.fake.add_source_repo(
        "mallard",
        "dynamic",
        "[project]\nname = \"dynamic\"\ndynamic = [\"version\"]\n",
        vec![("dynamic/__init__.py", "")],
    );
    assert_eq!(
        e.add(&e.mallard, "mallard/dynamic").await.unwrap_err(),
        AddError::Unusable("the version in pyproject.toml is not written out (dynamic)".into())
    );
    assert_eq!(e.count("SELECT count(*) FROM plugin_sources"), 0);
}

#[tokio::test]
async fn github_down_on_add() {
    let e = Env::new().await;
    add_bamboo(&e.fake);
    add_spoolman(&e.fake);
    let reset_s = NOW_S + 600;
    e.fake.rate_limit(true, reset_s);

    let err = e
        .add(&e.mallard, "persano/bamboo-network-plugin")
        .await
        .unwrap_err();
    assert_eq!(err, AddError::Github(GhError::RateLimited { reset_s }));
    assert!(err.to_string().contains("request limit"), "{err}");
    let err = e
        .add(&e.mallard, "teal/orcaslicer-plugin-spoolman")
        .await
        .unwrap_err();
    assert_eq!(err, AddError::Github(GhError::RateLimited { reset_s }));

    assert_eq!(e.count("SELECT count(*) FROM plugin_sources"), 0);
    assert_eq!(e.count("SELECT count(*) FROM plugin_subscriptions"), 0);
    assert_eq!(e.count("SELECT count(*) FROM plugin_http_cache"), 0);
    assert!(store::list_for_user(&e.db, &e.mallard).is_empty());
    assert_eq!(files_in(&e.p.cache_dir), Vec::<String>::new());

    // Once GitHub answers again, an unknown repository is refused too, and
    // leaves nothing.
    e.fake.rate_limit(false, 0);
    let later = (reset_s + 1) * 1000;
    let err = check::add_repo(&e.p, &e.db, later, &e.mallard, "mallard/missing")
        .await
        .unwrap_err();
    assert_eq!(err, AddError::Github(GhError::NotFound));
    assert_eq!(e.count("SELECT count(*) FROM plugin_sources"), 0);
}

#[tokio::test]
async fn failed_check_keeps_data() {
    let e = Env::new().await;
    add_bamboo(&e.fake);
    let id = e
        .add(&e.mallard, "persano/bamboo-network-plugin")
        .await
        .unwrap()
        .source
        .id;
    let good = store::source(&e.db, &id).unwrap();

    // A day later GitHub has a new release but refuses to answer.
    e.fake.set_releases(
        BAMBOO.0,
        BAMBOO.1,
        vec![
            FakeRelease::new("v0.2.81", BAMBOO_ASSETS),
            FakeRelease::new("v0.2.80", BAMBOO_ASSETS),
        ],
    );
    let reset_s = NOW_S + DAY_S + 600;
    e.fake.rate_limit(true, reset_s);
    let t1 = NOW_MS + DAY_MS;
    let err = check::check_source(&e.p, &e.db, t1, &id).await.unwrap_err();
    assert_eq!(err, CheckError::Github(GhError::RateLimited { reset_s }));
    let s = store::source(&e.db, &id).unwrap();
    assert_eq!(s.error.as_deref(), Some(err.to_string().as_str()));
    assert_eq!(
        store::Source {
            error: None,
            ..s.clone()
        },
        good,
        "everything else kept, also the time of the last check"
    );

    // The next good check takes the new data and clears the error.
    e.fake.rate_limit(false, 0);
    let t2 = reset_s * 1000;
    check::check_source(&e.p, &e.db, t2, &id).await.unwrap();
    let s = store::source(&e.db, &id).unwrap();
    assert_eq!(s.error, None);
    assert_eq!(s.checked_at, Some(reset_s));
    assert_eq!(s.latest_version.as_deref(), Some("0.2.81"));

    // A repository that stops being usable keeps its kind and data.
    e.fake
        .set_releases(BAMBOO.0, BAMBOO.1, vec![("v0.3.0", vec!["plugin.zip"])]);
    let err = check::check_source(&e.p, &e.db, t2 + 1000, &id)
        .await
        .unwrap_err();
    assert_eq!(err, CheckError::Unusable(UNUSABLE.into()));
    let s = store::source(&e.db, &id).unwrap();
    assert_eq!(s.kind, Some(Kind::Release));
    assert_eq!(s.latest_version.as_deref(), Some("0.2.81"));
    assert_eq!(s.assets.len(), 7);
    assert_eq!(s.error.as_deref(), Some(UNUSABLE));

    // Checking a plugin nobody has is an error and stores nothing.
    assert_eq!(
        check::check_source(&e.p, &e.db, t2, "00000000-0000-0000-0000-000000000000").await,
        Err(CheckError::UnknownSource)
    );
}

#[tokio::test]
async fn two_accounts_share_source() {
    let e = Env::new().await;
    add_spoolman(&e.fake);
    // A repository whose name starts like spoolman's, kept by mallard.
    e.fake.add_release_repo(
        SPOOLMAN.0,
        "orcaslicer-plugin-spoolman-extra",
        vec![("v1.0.0", vec!["extra.py"])],
    );
    e.add(&e.mallard, "teal/orcaslicer-plugin-spoolman-extra")
        .await
        .unwrap();

    let a = e
        .add(&e.mallard, "teal/orcaslicer-plugin-spoolman")
        .await
        .unwrap();
    let hits = e.fake.hits().len();
    let b = e
        .add(
            &e.teal,
            "https://github.com/Teal/OrcaSlicer-Plugin-Spoolman/tree/main/docs",
        )
        .await
        .unwrap();
    assert_eq!(
        e.fake.hits().len(),
        hits,
        "a watched repo is not fetched again"
    );
    let id = a.source.id.clone();
    assert_eq!(b.source.id, id);
    assert_eq!(b.source, a.source);
    assert_eq!(e.count("SELECT count(*) FROM plugin_sources"), 2);
    assert!(e.cache(&id).exists());
    assert!(e.cached_answers(SPOOLMAN) > 0);
    let extra = (SPOOLMAN.0, "orcaslicer-plugin-spoolman-extra");
    let extra_answers = e.cached_answers(extra);
    assert!(extra_answers > 0);

    // mallard removes it: teal keeps it, nothing is dropped.
    assert!(check::remove(&e.p, &e.db, &e.mallard, std::slice::from_ref(&id)).is_empty());
    let mine: Vec<String> = store::list_for_user(&e.db, &e.mallard)
        .into_iter()
        .map(|s| s.source.repo)
        .collect();
    assert_eq!(mine, ["orcaslicer-plugin-spoolman-extra"]);
    let theirs = store::list_for_user(&e.db, &e.teal);
    assert_eq!(theirs.len(), 1);
    assert_eq!(theirs[0].source.id, id);
    assert!(store::source(&e.db, &id).is_some());
    assert!(e.cache(&id).exists());
    // Removing it again reports it as not in the list.
    assert_eq!(
        check::remove(&e.p, &e.db, &e.mallard, std::slice::from_ref(&id)),
        vec![id.clone()]
    );

    // teal removes it too: row, cache files and stored answers are gone.
    let unknown = "00000000-0000-0000-0000-000000000000".to_string();
    assert_eq!(
        check::remove(&e.p, &e.db, &e.teal, &[id.clone(), unknown.clone()]),
        vec![unknown]
    );
    assert!(store::list_for_user(&e.db, &e.teal).is_empty());
    assert_eq!(store::source(&e.db, &id), None);
    assert!(!e.cache(&id).exists());
    assert_eq!(e.cached_answers(SPOOLMAN), 0);
    // The other repository is untouched.
    assert_eq!(e.cached_answers(extra), extra_answers);
    assert_eq!(e.count("SELECT count(*) FROM plugin_sources"), 1);
}

#[tokio::test]
async fn subscribe_by_id() {
    let e = Env::new().await;
    add_bamboo(&e.fake);
    let id = e
        .add(&e.mallard, "persano/bamboo-network-plugin")
        .await
        .unwrap()
        .source
        .id;

    assert_eq!(
        store::subscribe(&e.db, NOW_MS + 5000, &e.teal, &id),
        Ok(true)
    );
    // Again is fine and keeps the first time.
    assert_eq!(
        store::subscribe(&e.db, NOW_MS + 9000, &e.teal, &id),
        Ok(true)
    );
    let list = store::list_for_user(&e.db, &e.teal);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].added_at, NOW_S + 5);
    assert_eq!(list[0].source.id, id);
    assert_eq!(
        store::subscribe(&e.db, NOW_MS, &e.teal, &id_of(("mallard", "unknown"))),
        Ok(false)
    );
    assert_eq!(store::list_for_user(&e.db, &e.teal).len(), 1);

    // store::unsubscribe leaves the source for the next clean-up.
    assert!(store::unsubscribe(&e.db, &e.teal, std::slice::from_ref(&id)).is_empty());
    assert_eq!(
        store::unsubscribe(&e.db, &e.teal, std::slice::from_ref(&id)),
        vec![id.clone()]
    );
    assert!(store::source(&e.db, &id).is_some());
}

#[tokio::test]
async fn updates_count_counts_older_downloads() {
    let e = Env::new().await;
    add_bamboo(&e.fake);
    let id = e
        .add(&e.mallard, "persano/bamboo-network-plugin")
        .await
        .unwrap()
        .source
        .id;
    e.add(&e.teal, "persano/bamboo-network-plugin")
        .await
        .unwrap();
    assert_eq!(
        store::updates_count(&e.db, &e.mallard),
        0,
        "never downloaded"
    );

    store::record_download(&e.db, NOW_MS + 7000, &e.mallard, &id, "0.2.79").unwrap();
    assert_eq!(store::updates_count(&e.db, &e.mallard), 1);
    assert_eq!(store::updates_count(&e.db, &e.teal), 0);
    let list = store::list_for_user(&e.db, &e.mallard);
    assert_eq!(list[0].downloaded_version.as_deref(), Some("0.2.79"));
    let at: i64 = db::lock(&e.db)
        .query_row(
            "SELECT downloaded_at FROM plugin_subscriptions WHERE user_id = ?1",
            [&e.mallard],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(at, NOW_S + 7);

    store::record_download(&e.db, NOW_MS + 8000, &e.mallard, &id, "0.2.80").unwrap();
    assert_eq!(store::updates_count(&e.db, &e.mallard), 0);
}

#[tokio::test]
async fn limit_50() {
    let mut e = Env::new().await;
    // Without a token so many adds take several hours.
    e.p.settings.github_token = Some("t0k".into());
    for i in 0..=50 {
        e.fake.add_release_repo(
            "mallard",
            &format!("plugin-{i}"),
            vec![("v1.0.0", vec!["plugin.py"])],
        );
    }
    for i in 0..50 {
        e.add(&e.mallard, &format!("mallard/plugin-{i}"))
            .await
            .unwrap();
    }
    let hits = e.fake.hits().len();
    assert_eq!(
        e.add(&e.mallard, "mallard/plugin-50").await.unwrap_err(),
        AddError::TooMany
    );
    assert_eq!(e.fake.hits().len(), hits, "refused before asking GitHub");
    assert_eq!(
        e.add(&e.mallard, "mallard/plugin-7").await.unwrap_err(),
        AddError::Already
    );
    assert_eq!(store::list_for_user(&e.db, &e.mallard).len(), 50);
    // The limit is per account.
    e.add(&e.teal, "mallard/plugin-50").await.unwrap();
}

#[tokio::test]
async fn due_ids_respects_interval() {
    let e = Env::new().await;
    add_bamboo(&e.fake);
    let id = e
        .add(&e.mallard, "persano/bamboo-network-plugin")
        .await
        .unwrap()
        .source
        .id;

    assert!(store::due_ids(&e.db, NOW_S, DAY_S).is_empty());
    assert!(store::due_ids(&e.db, NOW_S + DAY_S - 1, DAY_S).is_empty());
    assert_eq!(
        store::due_ids(&e.db, NOW_S + DAY_S, DAY_S),
        vec![id.clone()]
    );
    assert_eq!(store::due_ids(&e.db, NOW_S + 3600, 3600), vec![id.clone()]);

    // A check GitHub did not answer does not count; one that found nothing
    // usable does.
    e.fake.rate_limit(true, NOW_S + DAY_S + 60);
    check::check_source(&e.p, &e.db, NOW_MS + DAY_MS, &id)
        .await
        .unwrap_err();
    assert_eq!(
        store::due_ids(&e.db, NOW_S + DAY_S, DAY_S),
        vec![id.clone()]
    );
    e.fake.rate_limit(false, 0);
    e.fake
        .set_releases(BAMBOO.0, BAMBOO.1, vec![("v0.3.0", vec!["plugin.zip"])]);
    let t = NOW_S + DAY_S + 60;
    check::check_source(&e.p, &e.db, t * 1000, &id)
        .await
        .unwrap_err();
    assert!(store::due_ids(&e.db, t, DAY_S).is_empty());

    // A source nobody has any more is not checked.
    store::unsubscribe(&e.db, &e.mallard, std::slice::from_ref(&id));
    assert!(store::due_ids(&e.db, NOW_S + 10 * DAY_S, DAY_S).is_empty());
}

#[tokio::test]
async fn release_repo_moving_to_source_and_back() {
    let e = Env::new().await;
    let feeder_py = |v: &str| format!("[project]\nname = \"feeder\"\nversion = \"{v}\"\n");
    e.fake.add_release_repo(
        "mallard",
        "feeder",
        vec![("v2.0.0", vec!["feeder-2.0.0-py3-none-any.whl"])],
    );
    let id = e.add(&e.mallard, "mallard/feeder").await.unwrap().source.id;
    assert_eq!(store::source(&e.db, &id).unwrap().kind, Some(Kind::Release));

    // The author stops attaching wheels and ships the source instead.
    e.fake.set_releases(
        "mallard",
        "feeder",
        vec![("v2.1.0", vec!["feeder-src.zip"])],
    );
    let sha = e.fake.bump_source(
        "mallard",
        "feeder",
        &feeder_py("2.1.0"),
        vec![("feeder/__init__.py", "")],
    );
    check::check_source(&e.p, &e.db, NOW_MS + 1000, &id)
        .await
        .unwrap();
    let s = store::source(&e.db, &id).unwrap();
    assert_eq!(s.kind, Some(Kind::Source));
    assert_eq!(s.latest_version.as_deref(), Some("2.1.0"));
    assert_eq!(s.latest_ref.as_deref(), Some(sha.as_str()));
    assert_eq!(s.import_name.as_deref(), Some("feeder"));
    assert!(s.assets.is_empty());
    assert!(s.changelog.is_empty());
    assert_eq!(s.built.len(), 1);
    assert_eq!(files_in(&e.cache(&id)), [wheel_file("2.1.0", &sha)]);

    // And back to releases with a wheel.
    e.fake.set_releases(
        "mallard",
        "feeder",
        vec![FakeRelease::new("v2.2.0", ["feeder-2.2.0-py3-none-any.whl"]).body("Wheels again")],
    );
    check::check_source(&e.p, &e.db, NOW_MS + 2000, &id)
        .await
        .unwrap();
    let s = store::source(&e.db, &id).unwrap();
    assert_eq!(s.kind, Some(Kind::Release));
    assert_eq!(s.latest_version.as_deref(), Some("2.2.0"));
    assert_eq!(s.latest_ref.as_deref(), Some("v2.2.0"));
    assert_eq!(s.assets.len(), 1);
    assert_eq!(s.changelog.len(), 1);
    assert_eq!(s.changelog[0].text, "Wheels again");
    assert_eq!(s.error, None);
}

#[tokio::test]
async fn check_due_stops_on_rate_limit() {
    let e = Env::new().await;
    add_bamboo(&e.fake);
    add_spoolman(&e.fake);
    let a = e
        .add(&e.mallard, "persano/bamboo-network-plugin")
        .await
        .unwrap()
        .source;
    let b = e
        .add(&e.mallard, "teal/orcaslicer-plugin-spoolman")
        .await
        .unwrap()
        .source;
    let t = Arc::new(AtomicI64::new(NOW_MS + DAY_MS));
    let clock = clock::fixed(t.clone());

    // Nothing is due yet a moment after adding.
    t.store(NOW_MS + 1000, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(check::check_due(&e.p, &e.db, &clock).await, 0);

    // A day later both are due, but GitHub's limit stops the round.
    t.store(NOW_MS + DAY_MS, std::sync::atomic::Ordering::SeqCst);
    e.fake.rate_limit(true, NOW_S + DAY_S + 600);
    let hits = e.fake.hits().len();
    assert_eq!(check::check_due(&e.p, &e.db, &clock).await, 1);
    assert_eq!(
        e.fake.hits().len(),
        hits + 1,
        "one request, then it stopped"
    );
    for id in [&a.id, &b.id] {
        assert_eq!(store::source(&e.db, id).unwrap().checked_at, Some(NOW_S));
    }

    // After the reset both are checked.
    e.fake.rate_limit(false, 0);
    t.store(
        (NOW_S + DAY_S + 600) * 1000,
        std::sync::atomic::Ordering::SeqCst,
    );
    assert_eq!(check::check_due(&e.p, &e.db, &clock).await, 2);
    for id in [&a.id, &b.id] {
        assert!(store::source(&e.db, id).unwrap().checked_at.unwrap() >= NOW_S + DAY_S);
    }
}

#[tokio::test]
async fn unwatched_source_is_dropped_by_the_round() {
    let e = Env::new().await;
    add_spoolman(&e.fake);
    let id = e
        .add(&e.teal, "teal/orcaslicer-plugin-spoolman")
        .await
        .unwrap()
        .source
        .id;
    assert!(e.cache(&id).exists());

    // The only account that had it is deleted.
    accounts::delete_user(&e.db, "teal").unwrap();
    assert!(store::source(&e.db, &id).is_some());
    let clock = clock::fixed(Arc::new(AtomicI64::new(NOW_MS + 1000)));
    check::check_due(&e.p, &e.db, &clock).await;
    assert_eq!(store::source(&e.db, &id), None);
    assert!(!e.cache(&id).exists());
    assert_eq!(e.cached_answers(SPOOLMAN), 0);
}

fn clock_at(s: i64) -> (Arc<AtomicI64>, clock::Clock) {
    let t = Arc::new(AtomicI64::new(s * 1000));
    (t.clone(), clock::fixed(t))
}

#[tokio::test]
async fn round_leaves_requests_for_users() {
    let mut e = Env::new().await;
    add_bamboo(&e.fake);
    add_spoolman(&e.fake);
    for repo in [BAMBOO, SPOOLMAN] {
        e.add(&e.mallard, &format!("{}/{}", repo.0, repo.1))
            .await
            .unwrap();
    }
    let (t, clock) = clock_at(NOW_S + DAY_S);
    let reset_s = NOW_S + DAY_S + 1800;

    // GitHub says 14 requests are left: the round stops after that answer.
    e.fake.quota(14, reset_s);
    assert_eq!(check::check_due(&e.p, &e.db, &clock).await, 1);
    let hits = e.fake.hits().len();
    assert_eq!(check::check_due(&e.p, &e.db, &clock).await, 0);
    assert_eq!(e.fake.hits().len(), hits, "no background request");

    // What a user asks for still goes out.
    let id = [BAMBOO, SPOOLMAN]
        .map(id_of)
        .into_iter()
        .find(|id| store::source(&e.db, id).unwrap().checked_at == Some(NOW_S + DAY_S))
        .unwrap();
    let now_ms = (NOW_S + DAY_S) * 1000;
    check::check_source(&e.p, &e.db, now_ms, &id).await.unwrap();
    assert!(e.fake.hits().len() > hits);

    // From the reset time on the round goes on.
    t.store(reset_s * 1000, std::sync::atomic::Ordering::SeqCst);
    e.fake.quota(59, reset_s + 3600);
    assert_eq!(check::check_due(&e.p, &e.db, &clock).await, 1);

    // Fifteen left is enough.
    e.p.settings.check_interval_s = 900;
    t.store((reset_s + 900) * 1000, std::sync::atomic::Ordering::SeqCst);
    e.fake.quota(15, reset_s + 3600);
    assert_eq!(check::check_due(&e.p, &e.db, &clock).await, 2);
}

#[tokio::test]
async fn unanswered_check_is_tried_again_soon() {
    use std::sync::atomic::Ordering::SeqCst;
    for (interval_s, delay_s) in [(DAY_S, 3600), (900, 900)] {
        let mut e = Env::new().await;
        e.p.settings.check_interval_s = interval_s;
        add_bamboo(&e.fake);
        let id = e
            .add(&e.mallard, "persano/bamboo-network-plugin")
            .await
            .unwrap()
            .source
            .id;
        let start = NOW_S + interval_s;
        let (t, clock) = clock_at(start);

        e.fake.down(true);
        assert_eq!(check::check_due(&e.p, &e.db, &clock).await, 1);
        let s = store::source(&e.db, &id).unwrap();
        assert_eq!(s.checked_at, Some(NOW_S), "not a check");
        assert_eq!(
            s.error.as_deref(),
            Some("GitHub could not be reached: it answered with status 503")
        );

        // Not at once, but after the delay rather than the whole interval.
        t.store((start + delay_s - 1) * 1000, SeqCst);
        assert_eq!(check::check_due(&e.p, &e.db, &clock).await, 0);
        t.store((start + delay_s) * 1000, SeqCst);
        assert_eq!(check::check_due(&e.p, &e.db, &clock).await, 1);

        // Once GitHub answers again the error goes.
        e.fake.down(false);
        t.store((start + 2 * delay_s) * 1000, SeqCst);
        assert_eq!(check::check_due(&e.p, &e.db, &clock).await, 1);
        let s = store::source(&e.db, &id).unwrap();
        assert_eq!(s.error, None);
        assert_eq!(s.checked_at, Some(start + 2 * delay_s));
        assert_eq!(check::check_due(&e.p, &e.db, &clock).await, 0);
    }
}

#[tokio::test]
async fn builds_run_one_at_a_time() {
    let e = Env::new().await;
    for repo in ["one", "two"] {
        e.fake.add_source_repo(
            "mallard",
            repo,
            &format!("[project]\nname = \"{repo}\"\nversion = \"1.0.0\"\n"),
            vec![(format!("{repo}/__init__.py").as_str(), "")],
        );
    }
    e.fake.slow_tarballs(std::time::Duration::from_millis(200));
    let (a, b) = tokio::join!(
        e.add(&e.mallard, "mallard/one"),
        e.add(&e.teal, "mallard/two")
    );
    a.unwrap();
    b.unwrap();
    assert_eq!(e.fake.most_parallel_tarballs(), 1);
}

#[tokio::test]
async fn old_commit_answers_are_dropped() {
    let e = Env::new().await;
    add_spoolman(&e.fake);
    let id = e
        .add(&e.teal, "teal/orcaslicer-plugin-spoolman")
        .await
        .unwrap()
        .source
        .id;
    // Another repository's rows are its own.
    e.fake.add_source_repo(
        "teal",
        "orcaslicer-plugin-spoolman2",
        &SPOOLMAN_PYPROJECT.replace("name = \"orcaslicer-plugin-spoolman", "name = \"spoolman2"),
        vec![("spoolman2/__init__.py", "")],
    );
    e.add(&e.teal, "teal/orcaslicer-plugin-spoolman2")
        .await
        .unwrap();
    let refs = || -> Vec<String> {
        let conn = db::lock(&e.db);
        let mut stmt = conn
            .prepare(
                "SELECT url FROM plugin_http_cache
                 WHERE instr(url, '/teal/orcaslicer-plugin-spoolman/contents/') > 0",
            )
            .unwrap();
        let rows = stmt.query_map([], |r| r.get(0)).unwrap();
        rows.map(|r| r.unwrap()).collect()
    };
    let all = e.count("SELECT count(*) FROM plugin_http_cache");
    assert_eq!(refs().len(), 1);
    for (i, version) in ["1.0.0", "1.0.0", "1.0.1"].iter().enumerate() {
        let sha = bump_spoolman(&e.fake, version, &format!("commit {i}"));
        check::check_source(&e.p, &e.db, NOW_MS + 1000, &id)
            .await
            .unwrap();
        let left = refs();
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(left[0].ends_with(&format!("?ref={sha}")), "{left:?}");
    }
    assert_eq!(e.count("SELECT count(*) FROM plugin_http_cache"), all);
}

#[tokio::test]
async fn huge_pyproject_refused() {
    let e = Env::new().await;
    let padding = "#".repeat(1024 * 1024);
    e.fake.add_source_repo(
        "mallard",
        "huge",
        &format!("[project]\nname = \"huge\"\nversion = \"1.0.0\"\n{padding}\n"),
        vec![("huge/__init__.py", "")],
    );
    let err = e.add(&e.mallard, "mallard/huge").await.unwrap_err();
    assert_eq!(err.to_string(), "pyproject.toml is too large");
    assert_eq!(e.count("SELECT count(*) FROM plugin_sources"), 0);
}

/// A plugin removed while it is being checked leaves nothing behind,
/// whether the check went well or not.
#[tokio::test]
async fn removed_during_a_check_leaves_nothing() {
    for usable in [true, false] {
        let e = Env::new().await;
        add_spoolman(&e.fake);
        let id = e
            .add(&e.teal, "teal/orcaslicer-plugin-spoolman")
            .await
            .unwrap()
            .source
            .id;
        if usable {
            bump_spoolman(&e.fake, "1.0.1", "two");
        } else {
            e.fake.bump_source(
                SPOOLMAN.0,
                SPOOLMAN.1,
                "[project]\nname = \"x\"\n",
                spoolman_files("two"),
            );
        }
        e.fake
            .hold("/repos/teal/orcaslicer-plugin-spoolman/commits/");
        let (checked, ()) = tokio::join!(
            check::check_source(&e.p, &e.db, NOW_MS + 1000, &id),
            async {
                e.fake.wait_held().await;
                assert!(check::remove(&e.p, &e.db, &e.teal, std::slice::from_ref(&id)).is_empty());
                assert_eq!(e.cached_answers(SPOOLMAN), 0);
                e.fake.release();
            }
        );
        assert!(checked.is_err());
        assert_eq!(store::source(&e.db, &id), None);
        assert_eq!(e.cached_answers(SPOOLMAN), 0, "usable: {usable}");
        assert!(!e.cache(&id).exists());
    }
}

#[tokio::test]
async fn private_repositories_refused() {
    const PRIVATE: &str = "only public repositories can be added";
    let e = Env::new().await;
    add_bamboo(&e.fake);
    add_spoolman(&e.fake);
    e.fake.set_private(SPOOLMAN.0, SPOOLMAN.1);
    assert_eq!(
        e.add(&e.mallard, "teal/orcaslicer-plugin-spoolman")
            .await
            .unwrap_err(),
        AddError::Unusable(PRIVATE.into())
    );
    assert_eq!(e.count("SELECT count(*) FROM plugin_sources"), 0);

    // One that becomes private later keeps what it had, with the reason.
    let id = e
        .add(&e.mallard, "persano/bamboo-network-plugin")
        .await
        .unwrap()
        .source
        .id;
    e.fake.set_private(BAMBOO.0, BAMBOO.1);
    assert_eq!(
        check::check_source(&e.p, &e.db, NOW_MS + 1000, &id).await,
        Err(CheckError::Unusable(PRIVATE.into()))
    );
    let s = store::source(&e.db, &id).unwrap();
    assert_eq!(s.error.as_deref(), Some(PRIVATE));
    assert_eq!(s.latest_version.as_deref(), Some("0.2.80"));
}

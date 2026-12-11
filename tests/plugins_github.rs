mod common;

use common::NOW_MS;
use common::fake_github::{FakeGithub, FakeRelease};
use localorcacloud::config::PluginSettings;
use localorcacloud::db::{self, Db};
use localorcacloud::plugins::Plugins;
use localorcacloud::plugins::assets::Asset;
use localorcacloud::plugins::github::{self, GhError};
use localorcacloud::plugins::repo::RepoRef;
use localorcacloud::plugins::wheel;

const NOW_S: i64 = NOW_MS / 1000;

/// Plugins pointed at the fake, an in-memory database and the temp dir that
/// holds the cache (kept alive by the caller).
fn setup(fake: &FakeGithub, token: Option<&str>) -> (Plugins, Db, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let settings = PluginSettings {
        check_interval_s: 86_400,
        github_token: token.map(str::to_string),
        github_api: fake.url.clone(),
    };
    let p = Plugins::new(settings, dir.path().join("plugin-cache")).unwrap();
    (p, db::open_in_memory(), dir)
}

fn repo(owner: &str, name: &str) -> RepoRef {
    RepoRef {
        owner: owner.into(),
        repo: name.into(),
    }
}

const FEEDER_LINUX: &str = "feeder_linux_x86_64.whl";
const FEEDER_WIN: &str = "feeder_win_x86_64.whl";

fn add_feeder(fake: &FakeGithub) {
    fake.add_release_repo(
        "mallard",
        "feeder",
        vec![
            FakeRelease::new("v0.3.0", [FEEDER_LINUX]).draft(),
            FakeRelease::new("v0.2.81-rc1", [FEEDER_LINUX]).prerelease(),
            FakeRelease::new("v0.2.80", [FEEDER_LINUX, FEEDER_WIN])
                .body("Faster seeds")
                .published(1_699_000_000),
            FakeRelease::new("v0.2.79", [FEEDER_LINUX]).published(1_698_000_000),
        ],
    );
}

const PYPROJECT: &str = r#"[project]
name = "pond-tools"
version = "1.0.0"
dependencies = ["requests"]

[tool.setuptools]
packages = ["pond_tools"]
"#;

#[tokio::test]
async fn reads_repo_and_releases() {
    let fake = FakeGithub::start().await;
    add_feeder(&fake);
    let (p, db, _dir) = setup(&fake, None);
    let r = repo("mallard", "feeder");

    let info = github::repo_info(&p, &db, NOW_MS, &r).await.unwrap();
    assert_eq!(info.name, "feeder");
    assert_eq!(
        info.description.as_deref(),
        Some("feeder, a plugin for tests")
    );
    assert_eq!(info.owner_login, "mallard");
    assert_eq!(info.default_branch, "main");

    // GitHub answers in its own case whatever case was asked for.
    let info = github::repo_info(&p, &db, NOW_MS, &repo("MALLARD", "Feeder"))
        .await
        .unwrap();
    assert_eq!(
        (info.owner_login.as_str(), info.name.as_str()),
        ("mallard", "feeder")
    );

    let rels = github::releases(&p, &db, NOW_MS, &r).await.unwrap();
    let tags: Vec<&str> = rels.iter().map(|r| r.tag.as_str()).collect();
    assert_eq!(
        tags,
        ["v0.2.81-rc1", "v0.2.80", "v0.2.79"],
        "drafts dropped, pre-releases kept"
    );
    let pre: Vec<bool> = rels.iter().map(|r| r.prerelease).collect();
    assert_eq!(pre, [true, false, false]);
    let rels = &rels[1..];
    assert_eq!(rels[0].body, "Faster seeds");
    assert_eq!(rels[0].published_s, 1_699_000_000);
    assert_eq!(rels[1].published_s, 1_698_000_000);
    assert_eq!(
        rels[0].assets,
        vec![
            Asset {
                name: FEEDER_LINUX.into(),
                url: fake.asset_url("mallard", "feeder", "v0.2.80", FEEDER_LINUX),
            },
            Asset {
                name: FEEDER_WIN.into(),
                url: fake.asset_url("mallard", "feeder", "v0.2.80", FEEDER_WIN),
            },
        ]
    );
    assert_eq!(rels[1].assets.len(), 1);
    assert!(
        fake.hits()
            .contains(&"GET /repos/mallard/feeder/releases?per_page=30".to_string()),
        "{:?}",
        fake.hits()
    );

    // An older release by its tag, a pre-release among them; drafts and
    // unknown tags are none.
    let old = github::release_by_tag(&p, &db, NOW_MS, &r, "v0.2.79")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(old, rels[1]);
    let rc = github::release_by_tag(&p, &db, NOW_MS, &r, "v0.2.81-rc1")
        .await
        .unwrap()
        .unwrap();
    assert!(rc.prerelease);
    for tag in ["v0.3.0", "v9.9.9"] {
        assert_eq!(
            github::release_by_tag(&p, &db, NOW_MS, &r, tag)
                .await
                .unwrap(),
            None,
            "{tag}"
        );
    }
}

#[tokio::test]
async fn conditional_get_uses_cache() {
    let fake = FakeGithub::start().await;
    add_feeder(&fake);
    let (p, db, _dir) = setup(&fake, None);
    let r = repo("mallard", "feeder");

    let first = github::releases(&p, &db, NOW_MS, &r).await.unwrap();
    let second = github::releases(&p, &db, NOW_MS, &r).await.unwrap();
    assert_eq!(first, second);

    let reqs = fake.requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].status, 200);
    assert_eq!(reqs[0].header("if-none-match"), None);
    assert_eq!(reqs[1].status, 304);
    assert!(reqs[1].header("if-none-match").is_some());

    // A changed answer replaces the cached one.
    fake.set_releases("mallard", "feeder", vec![("v0.2.81", vec![FEEDER_LINUX])]);
    let third = github::releases(&p, &db, NOW_MS, &r).await.unwrap();
    assert_eq!(third.len(), 1);
    assert_eq!(third[0].tag, "v0.2.81");
    assert_eq!(fake.requests()[2].status, 200);
    let fourth = github::releases(&p, &db, NOW_MS, &r).await.unwrap();
    assert_eq!(fourth, third);
    assert_eq!(fake.requests()[3].status, 304);
}

#[tokio::test]
async fn not_found() {
    let fake = FakeGithub::start().await;
    let (p, db, _dir) = setup(&fake, None);
    let r = repo("mallard", "nothing-here");

    let e = github::repo_info(&p, &db, NOW_MS, &r).await.unwrap_err();
    assert_eq!(e, GhError::NotFound);
    assert_eq!(e.to_string(), "repository not found on GitHub");
    assert_eq!(
        github::releases(&p, &db, NOW_MS, &r).await.unwrap_err(),
        GhError::NotFound
    );
    assert_eq!(
        github::head_sha(&p, &db, NOW_MS, &r, "main")
            .await
            .unwrap_err(),
        GhError::NotFound
    );
}

#[tokio::test]
async fn rate_limit_stops_requests() {
    let fake = FakeGithub::start().await;
    add_feeder(&fake);
    let (p, db, _dir) = setup(&fake, None);
    let r = repo("mallard", "feeder");
    let reset_s = NOW_S + 600; // 22:23:20 UTC

    fake.rate_limit(true, reset_s);
    let e = github::repo_info(&p, &db, NOW_MS, &r).await.unwrap_err();
    assert_eq!(e, GhError::RateLimited { reset_s });
    assert_eq!(
        e.to_string(),
        "GitHub's request limit was reached; try again after 22:24 UTC"
    );
    let sent = fake.hits().len();
    assert_eq!(sent, 1);

    // Until the reset no request goes out, whatever the call.
    fake.rate_limit(false, 0);
    assert_eq!(
        github::releases(&p, &db, NOW_MS + 1_000, &r)
            .await
            .unwrap_err(),
        GhError::RateLimited { reset_s }
    );
    assert_eq!(
        github::tarball(&p, &db, reset_s * 1000 - 1, &r, "0123456789")
            .await
            .unwrap_err(),
        GhError::RateLimited { reset_s }
    );
    assert_eq!(fake.hits().len(), sent, "no request while limited");

    // From the reset time on, requests go out again.
    let info = github::repo_info(&p, &db, reset_s * 1000, &r)
        .await
        .unwrap();
    assert_eq!(info.name, "feeder");
    assert_eq!(fake.hits().len(), sent + 1);
}

#[tokio::test]
async fn source_repo_files() {
    let fake = FakeGithub::start().await;
    fake.add_source_repo(
        "teal",
        "pond-tools",
        PYPROJECT,
        vec![
            ("pond_tools/__init__.py", "VERSION = '1.0.0'\n"),
            ("pond_tools/feed.py", "def feed():\n    pass\n"),
            ("README.md", "# pond tools\n"),
        ],
    );
    let (p, db, _dir) = setup(&fake, None);
    let r = repo("teal", "pond-tools");

    let sha = github::head_sha(&p, &db, NOW_MS, &r, "main").await.unwrap();
    assert_eq!(sha, fake.head_sha("teal", "pond-tools"));
    assert_eq!(sha.len(), 40);

    let text = github::file_at(&p, &db, NOW_MS, &r, "pyproject.toml", &sha)
        .await
        .unwrap();
    assert_eq!(text.as_deref(), Some(PYPROJECT));
    let nested = github::file_at(&p, &db, NOW_MS, &r, "pond_tools/feed.py", &sha)
        .await
        .unwrap();
    assert_eq!(nested.as_deref(), Some("def feed():\n    pass\n"));
    assert_eq!(
        github::file_at(&p, &db, NOW_MS, &r, "setup.cfg", &sha)
            .await
            .unwrap(),
        None
    );

    let tgz = github::tarball(&p, &db, NOW_MS, &r, &sha).await.unwrap();
    let project = wheel::parse_pyproject(text.as_deref().unwrap()).unwrap();
    let built = wheel::build_wheel(&project, &tgz).unwrap();
    assert_eq!(built.import_name, "pond_tools");
    assert_eq!(built.file_name, "pond_tools-1.0.0-py3-none-any.whl");
    // The API redirected to the download host and the client followed.
    assert_eq!(fake.hit_count("/repos/teal/pond-tools/tarball/"), 1);
    assert_eq!(fake.hit_count("/codeload/teal/pond-tools/"), 1);

    // After a push, the old commit is still readable by its SHA.
    let bumped = PYPROJECT.replace("1.0.0", "1.0.1");
    let new_sha = fake.bump_source(
        "teal",
        "pond-tools",
        &bumped,
        [("pond_tools/__init__.py", b"")],
    );
    assert_ne!(new_sha, sha);
    assert_eq!(
        github::head_sha(&p, &db, NOW_MS, &r, "main").await.unwrap(),
        new_sha
    );
    let old = github::file_at(&p, &db, NOW_MS, &r, "pyproject.toml", &sha)
        .await
        .unwrap();
    assert_eq!(old.as_deref(), Some(PYPROJECT));
    let new = github::file_at(&p, &db, NOW_MS, &r, "pyproject.toml", &new_sha)
        .await
        .unwrap();
    assert_eq!(new.as_deref(), Some(bumped.as_str()));
}

#[tokio::test]
async fn sends_token_when_set() {
    let fake = FakeGithub::start().await;
    add_feeder(&fake);
    let r = repo("mallard", "feeder");

    let (p, db, _dir) = setup(&fake, Some("t0k"));
    github::repo_info(&p, &db, NOW_MS, &r).await.unwrap();
    let (p, db, _dir2) = setup(&fake, None);
    github::repo_info(&p, &db, NOW_MS, &r).await.unwrap();

    let reqs = fake.requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!(
        reqs[0].header("authorization").as_deref(),
        Some("Bearer t0k")
    );
    assert_eq!(reqs[1].header("authorization"), None);
    for h in &reqs {
        assert_eq!(
            h.header("accept").as_deref(),
            Some("application/vnd.github+json")
        );
        assert_eq!(
            h.header("x-github-api-version").as_deref(),
            Some("2022-11-28")
        );
        assert_eq!(
            h.header("user-agent"),
            Some(format!("LocalOrcaCloud/{}", env!("CARGO_PKG_VERSION")))
        );
    }
}

#[tokio::test]
async fn unreachable_when_down() {
    let fake = FakeGithub::start().await;
    let (mut p, db, _dir) = setup(&fake, None);
    // A port nothing listens on any more.
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    p.settings.github_api = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    let e = github::repo_info(&p, &db, NOW_MS, &repo("mallard", "feeder"))
        .await
        .unwrap_err();
    assert_eq!(
        e,
        GhError::Unreachable("no connection could be made".into())
    );
    assert_eq!(
        e.to_string(),
        "GitHub could not be reached: no connection could be made"
    );
}

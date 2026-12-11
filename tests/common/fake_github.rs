//! A fake GitHub API for tests, served by axum on `127.0.0.1:0` inside the
//! test's runtime. It answers the endpoints the plugin client calls, with the
//! JSON shapes GitHub uses, ETags and `304 Not Modified`, `404` for unknown
//! repositories, and a switchable rate limit. Every request is recorded.
//!
//! ```ignore
//! let fake = FakeGithub::start().await;
//! fake.add_release_repo("mallard", "feeder", vec![("v1.0.0", vec!["feeder.whl"])]);
//! // point `PluginSettings::github_api` at `fake.url`
//! ```
//!
//! Repository names match without regard to case, like on GitHub; answers use
//! the case given when the repository was added.

use axum::{
    Json, Router,
    body::Body,
    extract::{Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::watch;

/// The default branch of every fake repository.
pub const DEFAULT_BRANCH: &str = "main";

/// One release as the fake publishes it. Build with [`FakeRelease::new`] or
/// from a `(tag, asset names)` tuple.
#[derive(Clone, Debug)]
pub struct FakeRelease {
    pub tag: String,
    /// File names; each is served at `<url>/dl/<owner>/<repo>/<tag>/<name>`.
    pub assets: Vec<String>,
    /// Release notes; `None` gives `"Notes for <tag>"`.
    pub body: Option<String>,
    pub draft: bool,
    pub prerelease: bool,
    /// Unix seconds; `None` gives a time that decreases down the list, so
    /// the first release is the newest.
    pub published_s: Option<i64>,
}

impl FakeRelease {
    /// A published, non-draft release with these asset file names.
    pub fn new(tag: &str, assets: impl IntoIterator<Item = impl Into<String>>) -> FakeRelease {
        FakeRelease {
            tag: tag.to_string(),
            assets: assets.into_iter().map(Into::into).collect(),
            body: None,
            draft: false,
            prerelease: false,
            published_s: None,
        }
    }

    /// Marks the release as a draft (GitHub then reports no publish time).
    pub fn draft(mut self) -> FakeRelease {
        self.draft = true;
        self
    }

    /// Marks the release as a pre-release.
    pub fn prerelease(mut self) -> FakeRelease {
        self.prerelease = true;
        self
    }

    /// Sets the release notes.
    pub fn body(mut self, text: &str) -> FakeRelease {
        self.body = Some(text.to_string());
        self
    }

    /// Sets the publish time (Unix seconds).
    pub fn published(mut self, s: i64) -> FakeRelease {
        self.published_s = Some(s);
        self
    }
}

impl<T, A, S> From<(T, A)> for FakeRelease
where
    T: Into<String>,
    A: IntoIterator<Item = S>,
    S: Into<String>,
{
    fn from((tag, assets): (T, A)) -> FakeRelease {
        FakeRelease::new(&tag.into(), assets)
    }
}

/// One request the fake received.
#[derive(Clone, Debug)]
pub struct Hit {
    pub method: String,
    /// Path and query, e.g. `/repos/mallard/feeder/releases?per_page=10`.
    pub path: String,
    /// The status the fake answered with (304s and rate-limit 403s included).
    pub status: u16,
    pub headers: HeaderMap,
}

impl Hit {
    /// The request header `name` as text, if sent.
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    }
}

/// Files of one commit, by path.
type Snapshot = BTreeMap<String, Vec<u8>>;

struct FakeRepo {
    owner: String,
    name: String,
    description: Option<String>,
    private: bool,
    releases: Vec<FakeRelease>,
    /// Current commit of the default branch.
    head: String,
    /// Every commit ever pushed, by SHA, so old SHAs keep working.
    commits: HashMap<String, Snapshot>,
}

struct Inner {
    /// Base URL of the fake, for links that point back at it.
    url: String,
    repos: HashMap<(String, String), FakeRepo>,
    rate_limit_reset: Option<i64>,
    /// `(remaining, reset_s)` sent with every `/repos/` answer.
    quota: Option<(i64, i64)>,
    down: bool,
    hits: Vec<Hit>,
    /// Requests that reached a [`FakeGithub::hold`].
    held: usize,
    tarball_delay: Duration,
    tarballs_now: usize,
    tarballs_most: usize,
}

type Shared = Arc<Mutex<Inner>>;
/// Path prefix of the requests that have to wait.
type Hold = Arc<watch::Sender<Option<String>>>;

/// The running fake. Dropping it stops the server.
pub struct FakeGithub {
    /// Base URL to use as `github_api`, e.g. `http://127.0.0.1:41234`.
    pub url: String,
    inner: Shared,
    hold: Hold,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for FakeGithub {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn key(owner: &str, repo: &str) -> (String, String) {
    (owner.to_lowercase(), repo.to_lowercase())
}

/// SHA-1 over the paths and bytes of a commit's files: equal contents give
/// equal SHAs.
fn commit_sha(files: &Snapshot) -> String {
    let mut h = Sha1::new();
    for (path, data) in files {
        h.update(path.as_bytes());
        h.update([0]);
        h.update((data.len() as u64).to_be_bytes());
        h.update(data);
    }
    hex::encode(h.finalize())
}

fn source_files<'a, B: AsRef<[u8]>>(
    pyproject: &str,
    files: impl IntoIterator<Item = (&'a str, B)>,
) -> Snapshot {
    let mut s: Snapshot = files
        .into_iter()
        .map(|(p, d)| (p.to_string(), d.as_ref().to_vec()))
        .collect();
    s.insert("pyproject.toml".into(), pyproject.as_bytes().to_vec());
    s
}

impl FakeGithub {
    /// Starts the fake on a free local port.
    pub async fn start() -> FakeGithub {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let inner: Shared = Arc::new(Mutex::new(Inner {
            url: url.clone(),
            repos: HashMap::new(),
            rate_limit_reset: None,
            quota: None,
            down: false,
            hits: Vec::new(),
            held: 0,
            tarball_delay: Duration::ZERO,
            tarballs_now: 0,
            tarballs_most: 0,
        }));
        let hold = Arc::new(watch::Sender::new(None));
        let app = Router::new()
            .route("/repos/{owner}/{repo}", get(repo_json))
            .route("/repos/{owner}/{repo}/releases", get(releases_json))
            .route(
                "/repos/{owner}/{repo}/releases/tags/{tag}",
                get(release_by_tag),
            )
            .route("/repos/{owner}/{repo}/commits/{*reference}", get(commit))
            .route("/repos/{owner}/{repo}/contents/{*path}", get(contents))
            .route(
                "/repos/{owner}/{repo}/tarball/{reference}",
                get(tarball_redirect),
            )
            .route("/codeload/{owner}/{repo}/legacy.tar.gz/{sha}", get(tarball))
            .route("/dl/{owner}/{repo}/{tag}/{name}", get(download))
            .fallback(|| async { not_found() })
            .layer(middleware::from_fn_with_state(
                (inner.clone(), hold.clone()),
                record,
            ))
            .with_state(inner.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        FakeGithub {
            url,
            inner,
            hold,
            server,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap()
    }

    fn with_repo<T>(&self, owner: &str, repo: &str, f: impl FnOnce(&mut FakeRepo) -> T) -> T {
        let mut g = self.lock();
        let r = g
            .repos
            .get_mut(&key(owner, repo))
            .unwrap_or_else(|| panic!("fake has no repository {owner}/{repo}"));
        f(r)
    }

    fn insert(&self, owner: &str, repo: &str, releases: Vec<FakeRelease>, files: Snapshot) {
        let head = commit_sha(&files);
        let r = FakeRepo {
            owner: owner.to_string(),
            name: repo.to_string(),
            description: Some(format!("{repo}, a plugin for tests")),
            private: false,
            releases,
            head: head.clone(),
            commits: HashMap::from([(head, files)]),
        };
        self.lock().repos.insert(key(owner, repo), r);
    }

    /// Adds (or replaces) a repository that publishes releases, newest first.
    /// Its default branch has no files (so no `pyproject.toml`).
    ///
    /// `releases` takes `(tag, asset names)` tuples or [`FakeRelease`]s.
    pub fn add_release_repo<R: Into<FakeRelease>>(
        &self,
        owner: &str,
        repo: &str,
        releases: impl IntoIterator<Item = R>,
    ) {
        let releases = releases.into_iter().map(Into::into).collect();
        self.insert(owner, repo, releases, Snapshot::new());
    }

    /// Adds (or replaces) a repository without releases whose default branch
    /// holds `pyproject.toml` plus `files`, given as `(path, contents)` with
    /// contents as `&str` or bytes (`vec![("pkg/__init__.py", "")]`). Its head
    /// SHA is the SHA-1 of those contents.
    pub fn add_source_repo<'a, B: AsRef<[u8]>>(
        &self,
        owner: &str,
        repo: &str,
        pyproject: &str,
        files: impl IntoIterator<Item = (&'a str, B)>,
    ) {
        self.insert(owner, repo, Vec::new(), source_files(pyproject, files));
    }

    /// Replaces the releases of an existing repository, newest first.
    pub fn set_releases<R: Into<FakeRelease>>(
        &self,
        owner: &str,
        repo: &str,
        releases: impl IntoIterator<Item = R>,
    ) {
        let releases: Vec<FakeRelease> = releases.into_iter().map(Into::into).collect();
        self.with_repo(owner, repo, |r| r.releases = releases);
    }

    /// Pushes a new commit to the default branch of an existing repository:
    /// `pyproject.toml` plus `files` (as in [`FakeGithub::add_source_repo`])
    /// replace the previous contents. Earlier commits stay reachable by SHA.
    /// Returns the new head SHA (unchanged if the contents are identical).
    pub fn bump_source<'a, B: AsRef<[u8]>>(
        &self,
        owner: &str,
        repo: &str,
        pyproject: &str,
        files: impl IntoIterator<Item = (&'a str, B)>,
    ) -> String {
        let files = source_files(pyproject, files);
        let sha = commit_sha(&files);
        self.with_repo(owner, repo, |r| {
            r.head = sha.clone();
            r.commits.insert(sha.clone(), files);
        });
        sha
    }

    /// Sets the repository description (`None` makes GitHub send `null`).
    pub fn set_description(&self, owner: &str, repo: &str, description: Option<&str>) {
        self.with_repo(owner, repo, |r| {
            r.description = description.map(str::to_string)
        });
    }

    /// While `on`, every `/repos/...` request answers `403` with
    /// `x-ratelimit-remaining: 0` and `x-ratelimit-reset: <reset_s>`, like
    /// GitHub once the hourly limit is used up. Downloads keep working.
    pub fn rate_limit(&self, on: bool, reset_s: i64) {
        self.lock().rate_limit_reset = on.then_some(reset_s);
    }

    /// Makes the repository private, as its owner could. (GitHub shows one
    /// only to a token that may see it.)
    pub fn set_private(&self, owner: &str, repo: &str) {
        self.with_repo(owner, repo, |r| r.private = true);
    }

    /// Sends `x-ratelimit-remaining` and `x-ratelimit-reset` with every
    /// `/repos/...` answer from now on.
    pub fn quota(&self, remaining: i64, reset_s: i64) {
        self.lock().quota = Some((remaining, reset_s));
    }

    /// While `on`, every `/repos/...` request answers `503`.
    pub fn down(&self, on: bool) {
        self.lock().down = on;
    }

    /// Requests whose path starts with `path_prefix` wait, before they are
    /// answered, until [`FakeGithub::release`].
    pub fn hold(&self, path_prefix: &str) {
        self.hold.send_replace(Some(path_prefix.to_string()));
    }

    /// Returns once a request is waiting.
    pub async fn wait_held(&self) {
        while self.lock().held == 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    /// Lets the waiting requests go on.
    pub fn release(&self) {
        self.hold.send_replace(None);
    }

    /// Makes every source download take this long.
    pub fn slow_tarballs(&self, delay: Duration) {
        self.lock().tarball_delay = delay;
    }

    /// The most source downloads that ever ran at the same time.
    pub fn most_parallel_tarballs(&self) -> usize {
        self.lock().tarballs_most
    }

    /// The current head SHA of the default branch.
    pub fn head_sha(&self, owner: &str, repo: &str) -> String {
        self.with_repo(owner, repo, |r| r.head.clone())
    }

    /// The `browser_download_url` the fake gives this release asset.
    pub fn asset_url(&self, owner: &str, repo: &str, tag: &str, name: &str) -> String {
        format!("{}/dl/{owner}/{repo}/{tag}/{name}", self.url)
    }

    /// The bytes served for a release asset.
    pub fn asset_bytes(owner: &str, repo: &str, tag: &str, name: &str) -> Vec<u8> {
        format!("fake asset {owner}/{repo} {tag} {name}\n").into_bytes()
    }

    /// Every request so far, oldest first.
    pub fn requests(&self) -> Vec<Hit> {
        self.lock().hits.clone()
    }

    /// Every request so far as `"<METHOD> <path?query>"`, oldest first.
    pub fn hits(&self) -> Vec<String> {
        self.lock()
            .hits
            .iter()
            .map(|h| format!("{} {}", h.method, h.path))
            .collect()
    }

    /// How many requests had a path (with query) starting with `path_prefix`.
    pub fn hit_count(&self, path_prefix: &str) -> usize {
        self.lock()
            .hits
            .iter()
            .filter(|h| h.path.starts_with(path_prefix))
            .count()
    }
}

// ---- server side ----

fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "message": "Not Found",
            "documentation_url": "https://docs.github.com/rest",
            "status": "404"
        })),
    )
        .into_response()
}

/// Records each request, applies the hold, the outage and the rate limit, and
/// adds ETags (answering `304` to a matching `If-None-Match`) to successful
/// `/repos/` answers.
async fn record(State((inner, hold)): State<(Shared, Hold)>, req: Request, next: Next) -> Response {
    let method = req.method().to_string();
    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_default();
    let headers = req.headers().clone();
    let api = path.starts_with("/repos/");
    let holds = |h: &Option<String>| h.as_ref().is_some_and(|p| path.starts_with(p));
    let mut held = hold.subscribe();
    if holds(&held.borrow()) {
        inner.lock().unwrap().held += 1;
    }
    let _ = held.wait_for(|h| !holds(h)).await;
    let (limited, down, quota) = {
        let g = inner.lock().unwrap();
        (g.rate_limit_reset, g.down, g.quota)
    };
    let mut resp = match limited {
        _ if api && down => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        Some(reset) if api => rate_limited(reset),
        _ => {
            let resp = next.run(req).await;
            if api && resp.status() == StatusCode::OK {
                with_etag(resp, &headers).await
            } else {
                resp
            }
        }
    };
    if let (true, Some((remaining, reset))) = (api, quota) {
        let h = resp.headers_mut();
        h.insert("x-ratelimit-remaining", HeaderValue::from(remaining));
        h.insert("x-ratelimit-reset", HeaderValue::from(reset));
    }
    inner.lock().unwrap().hits.push(Hit {
        method,
        path,
        status: resp.status().as_u16(),
        headers,
    });
    resp
}

fn rate_limited(reset: i64) -> Response {
    let mut resp = (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "message": "API rate limit exceeded for 192.0.2.1.",
            "documentation_url": "https://docs.github.com/rest/overview/resources-in-the-rest-api#rate-limiting"
        })),
    )
        .into_response();
    let h = resp.headers_mut();
    h.insert("x-ratelimit-limit", HeaderValue::from_static("60"));
    h.insert("x-ratelimit-remaining", HeaderValue::from_static("0"));
    h.insert("x-ratelimit-used", HeaderValue::from_static("60"));
    h.insert("x-ratelimit-reset", HeaderValue::from(reset));
    resp
}

async fn with_etag(resp: Response, req_headers: &HeaderMap) -> Response {
    let (mut parts, body) = resp.into_parts();
    let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    let etag = format!("W/\"{}\"", &hex::encode(Sha256::digest(&bytes))[..32]);
    let matches = req_headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|t| t.trim() == etag));
    parts
        .headers
        .insert(header::ETAG, HeaderValue::from_str(&etag).unwrap());
    if matches {
        parts.status = StatusCode::NOT_MODIFIED;
        parts.headers.remove(header::CONTENT_TYPE);
        parts.headers.remove(header::CONTENT_LENGTH);
        return Response::from_parts(parts, Body::empty());
    }
    Response::from_parts(parts, Body::from(bytes))
}

/// Runs `f` on the repository with the fake's base URL, or answers 404 when
/// there is no such repository.
fn on_repo(
    inner: &Shared,
    owner: &str,
    repo: &str,
    f: impl FnOnce(&FakeRepo, &str) -> Response,
) -> Response {
    let g = inner.lock().unwrap();
    match g.repos.get(&key(owner, repo)) {
        Some(r) => f(r, &g.url),
        None => not_found(),
    }
}

fn rfc3339(s: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(s)
        .unwrap()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

fn release_json(base: &str, r: &FakeRepo, i: usize, rel: &FakeRelease) -> serde_json::Value {
    let published = rel.published_s.unwrap_or(1_690_000_000 - i as i64 * 86_400);
    let assets: Vec<serde_json::Value> = rel
        .assets
        .iter()
        .enumerate()
        .map(|(n, name)| {
            serde_json::json!({
                "id": n + 1,
                "name": name,
                "size": FakeGithub::asset_bytes(&r.owner, &r.name, &rel.tag, name).len(),
                "content_type": "application/octet-stream",
                "browser_download_url": format!("{base}/dl/{}/{}/{}/{name}", r.owner, r.name, rel.tag),
            })
        })
        .collect();
    serde_json::json!({
        "id": i + 1,
        "tag_name": rel.tag,
        "name": rel.tag,
        "body": rel.body.clone().unwrap_or_else(|| format!("Notes for {}", rel.tag)),
        "draft": rel.draft,
        "prerelease": rel.prerelease,
        "published_at": if rel.draft { serde_json::Value::Null } else { rfc3339(published).into() },
        "assets": assets,
    })
}

async fn repo_json(
    State(inner): State<Shared>,
    Path((owner, repo)): Path<(String, String)>,
) -> Response {
    on_repo(&inner, &owner, &repo, |r, _| {
        Json(serde_json::json!({
            "name": r.name,
            "full_name": format!("{}/{}", r.owner, r.name),
            "description": r.description,
            "private": r.private,
            "owner": {"login": r.owner},
            "default_branch": DEFAULT_BRANCH,
            "html_url": format!("https://github.com/{}/{}", r.owner, r.name),
        }))
        .into_response()
    })
}

async fn releases_json(
    State(inner): State<Shared>,
    Path((owner, repo)): Path<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let per_page = q
        .get("per_page")
        .and_then(|v| v.parse().ok())
        .unwrap_or(30usize);
    on_repo(&inner, &owner, &repo, |r, base| {
        let list: Vec<serde_json::Value> = r
            .releases
            .iter()
            .enumerate()
            .take(per_page)
            .map(|(i, rel)| release_json(base, r, i, rel))
            .collect();
        Json(list).into_response()
    })
}

async fn release_by_tag(
    State(inner): State<Shared>,
    Path((owner, repo, tag)): Path<(String, String, String)>,
) -> Response {
    on_repo(&inner, &owner, &repo, |r, base| {
        // Drafts are not reachable by tag.
        match r
            .releases
            .iter()
            .enumerate()
            .find(|(_, rel)| rel.tag == tag && !rel.draft)
        {
            Some((i, rel)) => Json(release_json(base, r, i, rel)).into_response(),
            None => not_found(),
        }
    })
}

/// Resolves a branch name or full SHA to a known commit.
fn resolve<'a>(r: &'a FakeRepo, reference: &str) -> Option<(&'a str, &'a Snapshot)> {
    let sha = if reference == DEFAULT_BRANCH {
        r.head.as_str()
    } else {
        reference
    };
    r.commits.get_key_value(sha).map(|(k, v)| (k.as_str(), v))
}

async fn commit(
    State(inner): State<Shared>,
    Path((owner, repo, reference)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    let wants_sha = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok())
        == Some("application/vnd.github.sha");
    on_repo(&inner, &owner, &repo, |r, _| match resolve(r, &reference) {
        Some((sha, _)) if wants_sha => (
            [(
                header::CONTENT_TYPE,
                "application/vnd.github.sha; charset=utf-8",
            )],
            sha.to_string(),
        )
            .into_response(),
        Some((sha, _)) => Json(serde_json::json!({"sha": sha})).into_response(),
        None => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({"message": format!("No commit found for SHA: {reference}")})),
        )
            .into_response(),
    })
}

async fn contents(
    State(inner): State<Shared>,
    Path((owner, repo, path)): Path<(String, String, String)>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let raw = headers.get(header::ACCEPT).and_then(|v| v.to_str().ok())
        == Some("application/vnd.github.raw");
    let reference = q.get("ref").map(String::as_str).unwrap_or(DEFAULT_BRANCH);
    on_repo(&inner, &owner, &repo, |r, _| {
        let Some(data) = resolve(r, reference).and_then(|(_, files)| files.get(&path)) else {
            return not_found();
        };
        if raw {
            (
                [(header::CONTENT_TYPE, "application/vnd.github.raw+json")],
                data.clone(),
            )
                .into_response()
        } else {
            use base64::Engine;
            Json(serde_json::json!({
                "type": "file",
                "path": path,
                "encoding": "base64",
                "content": base64::engine::general_purpose::STANDARD.encode(data),
            }))
            .into_response()
        }
    })
}

/// Like GitHub: the API answers with a redirect to the download host.
async fn tarball_redirect(
    State(inner): State<Shared>,
    Path((owner, repo, reference)): Path<(String, String, String)>,
) -> Response {
    on_repo(&inner, &owner, &repo, |r, base| {
        match resolve(r, &reference) {
            Some((sha, _)) => (
                StatusCode::FOUND,
                [(
                    header::LOCATION,
                    format!("{base}/codeload/{}/{}/legacy.tar.gz/{sha}", r.owner, r.name),
                )],
            )
                .into_response(),
            None => not_found(),
        }
    })
}

/// A gzipped tarball of the commit under `<owner>-<repo>-<sha7>/`.
async fn tarball(
    State(inner): State<Shared>,
    Path((owner, repo, sha)): Path<(String, String, String)>,
) -> Response {
    let delay = {
        let mut g = inner.lock().unwrap();
        g.tarballs_now += 1;
        g.tarballs_most = g.tarballs_most.max(g.tarballs_now);
        g.tarball_delay
    };
    tokio::time::sleep(delay).await;
    inner.lock().unwrap().tarballs_now -= 1;
    on_repo(&inner, &owner, &repo, |r, _| {
        let Some(files) = r.commits.get(&sha) else {
            return not_found();
        };
        let top = format!("{}-{}-{}", r.owner, r.name, &sha[..7]);
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut b = tar::Builder::new(gz);
        let mut dirs = vec![top.clone()];
        for path in files.keys() {
            let mut acc = top.clone();
            let parts: Vec<&str> = path.split('/').collect();
            for d in &parts[..parts.len() - 1] {
                acc = format!("{acc}/{d}");
                if !dirs.contains(&acc) {
                    dirs.push(acc.clone());
                }
            }
        }
        for d in &dirs {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Directory);
            h.set_mode(0o755);
            h.set_size(0);
            h.set_mtime(1_700_000_000);
            b.append_data(&mut h, format!("{d}/"), std::io::empty())
                .unwrap();
        }
        for (path, data) in files {
            let mut h = tar::Header::new_gnu();
            h.set_mode(0o644);
            h.set_size(data.len() as u64);
            h.set_mtime(1_700_000_000);
            b.append_data(&mut h, format!("{top}/{path}"), data.as_slice())
                .unwrap();
        }
        let bytes = b.into_inner().unwrap().finish().unwrap();
        ([(header::CONTENT_TYPE, "application/x-gzip")], bytes).into_response()
    })
}

async fn download(
    State(inner): State<Shared>,
    Path((owner, repo, tag, name)): Path<(String, String, String, String)>,
) -> Response {
    on_repo(&inner, &owner, &repo, |r, _| {
        let exists = r
            .releases
            .iter()
            .any(|rel| rel.tag == tag && rel.assets.contains(&name));
        if !exists {
            return not_found();
        }
        (
            [(header::CONTENT_TYPE, "application/octet-stream")],
            FakeGithub::asset_bytes(&r.owner, &r.name, &tag, &name),
        )
            .into_response()
    })
}

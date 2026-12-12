//! Calls to the GitHub REST API.
//!
//! Answers other than source downloads are kept with their ETag in
//! `plugin_http_cache`; asking again sends `If-None-Match`, and GitHub's `304`
//! returns the stored answer. A `304` is free only for requests that carry a
//! token (`LOC_GITHUB_TOKEN`); without one it counts against the request limit
//! like any other answer, and only saves the transfer. Once GitHub says its
//! request limit is used up, no request goes out until the reset time it
//! named. How many requests are left is noted from every answer.
//!
//! Every function takes `(p, db, now_ms, …)`, also where one of them is not
//! needed, so callers never have to think about which.

use super::Plugins;
use super::assets::Asset;
use super::repo::RepoRef;
use crate::db::{self, Db};
use reqwest::header::{ACCEPT, ETAG, HeaderMap, IF_NONE_MATCH};
use reqwest::{StatusCode, Url};
use rusqlite::{Connection, OptionalExtension};
use serde::Deserialize;
use std::fmt;
use std::sync::atomic::Ordering;

const ACCEPT_JSON: &str = "application/vnd.github+json";
const ACCEPT_SHA: &str = "application/vnd.github.sha";
const ACCEPT_RAW: &str = "application/vnd.github.raw";
const API_VERSION: &str = "2022-11-28";

/// Largest source tarball accepted.
const MAX_TARBALL: usize = 50 * 1024 * 1024;
const TARBALL_TOO_LARGE: &str = "the source download is larger than 50 MB";
/// Largest other answer accepted (JSON, a file's text).
const ANSWER: (usize, &str) = (10 * 1024 * 1024, "GitHub's answer is larger than 10 MB");
/// Largest file read from a repository.
const MAX_FILE: usize = 1024 * 1024;

/// Why a GitHub call failed. The text is shown in the pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GhError {
    NotFound,
    /// GitHub's request limit is used up until `reset_s` (Unix seconds).
    RateLimited {
        reset_s: i64,
    },
    Unreachable(String),
    Bad(String),
}

impl fmt::Display for GhError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GhError::NotFound => f.write_str("repository not found on GitHub"),
            GhError::RateLimited { reset_s } => write!(
                f,
                "GitHub's request limit was reached; try again after {}",
                hhmm_utc(*reset_s)
            ),
            GhError::Unreachable(why) => write!(f, "GitHub could not be reached: {why}"),
            GhError::Bad(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for GhError {}

/// `HH:MM UTC` of the first whole minute at or after `s`.
fn hhmm_utc(s: i64) -> String {
    let minute = (s + 59).div_euclid(60).rem_euclid(24 * 60);
    format!("{:02}:{:02} UTC", minute / 60, minute % 60)
}

/// What the plugin list shows about a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoInfo {
    pub name: String,
    pub description: Option<String>,
    pub owner_login: String,
    pub default_branch: String,
    /// Only seen with a token that may see it.
    pub private: bool,
}

/// A published release or pre-release (never a draft).
#[derive(Debug, Clone, PartialEq)]
pub struct Release {
    pub tag: String,
    /// Marked as a pre-release on GitHub.
    pub prerelease: bool,
    /// Release notes, empty when there are none.
    pub body: String,
    /// Unix seconds; 0 if GitHub sent no readable time.
    pub published_s: i64,
    pub assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct RepoJson {
    name: String,
    description: Option<String>,
    owner: OwnerJson,
    default_branch: String,
    #[serde(default)]
    private: bool,
}

#[derive(Deserialize)]
struct OwnerJson {
    login: String,
}

#[derive(Deserialize)]
struct ReleaseJson {
    tag_name: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<AssetJson>,
}

#[derive(Deserialize)]
struct AssetJson {
    name: String,
    browser_download_url: String,
}

impl ReleaseJson {
    fn is_published(&self) -> bool {
        !self.draft
    }

    fn into_release(self) -> Release {
        let published_s = self
            .published_at
            .as_deref()
            .and_then(|t| {
                time::OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339).ok()
            })
            .map_or(0, |t| t.unix_timestamp());
        Release {
            tag: self.tag_name,
            prerelease: self.prerelease,
            body: self.body.unwrap_or_default(),
            published_s,
            assets: self
                .assets
                .into_iter()
                .map(|a| Asset {
                    name: a.name,
                    url: a.browser_download_url,
                })
                .collect(),
        }
    }
}

/// `GET /repos/{o}/{r}`. GitHub answers in its own letter case, whatever
/// case `r` has.
pub async fn repo_info(
    p: &Plugins,
    db: &Db,
    now_ms: i64,
    r: &RepoRef,
) -> Result<RepoInfo, GhError> {
    let url = api_url(p, &["repos", &r.owner, &r.repo], None)?;
    let body = get_cached(p, db, now_ms, url, ACCEPT_JSON, ANSWER)
        .await?
        .ok_or(GhError::NotFound)?;
    let j: RepoJson = parse_json(&body)?;
    Ok(RepoInfo {
        name: j.name,
        description: j.description,
        owner_login: j.owner.login,
        default_branch: j.default_branch,
        private: j.private,
    })
}

/// The releases and pre-releases among the 30 most recent ones (drafts
/// dropped), newest first as GitHub lists them.
pub async fn releases(
    p: &Plugins,
    db: &Db,
    now_ms: i64,
    r: &RepoRef,
) -> Result<Vec<Release>, GhError> {
    let url = api_url(
        p,
        &["repos", &r.owner, &r.repo, "releases"],
        Some(("per_page", "30")),
    )?;
    let body = get_cached(p, db, now_ms, url, ACCEPT_JSON, ANSWER)
        .await?
        .ok_or(GhError::NotFound)?;
    let list: Vec<ReleaseJson> = parse_json(&body)?;
    Ok(list
        .into_iter()
        .filter(ReleaseJson::is_published)
        .map(ReleaseJson::into_release)
        .collect())
}

/// The release or pre-release tagged exactly `tag`; `None` when there is
/// none or it is a draft.
pub async fn release_by_tag(
    p: &Plugins,
    db: &Db,
    now_ms: i64,
    r: &RepoRef,
    tag: &str,
) -> Result<Option<Release>, GhError> {
    // `.` and `..` would be dropped from the path; no tag is named so.
    if matches!(tag, "" | "." | "..") {
        return Ok(None);
    }
    let url = api_url(
        p,
        &["repos", &r.owner, &r.repo, "releases", "tags", tag],
        None,
    )?;
    let Some(body) = get_cached(p, db, now_ms, url, ACCEPT_JSON, ANSWER).await? else {
        return Ok(None);
    };
    let rel: ReleaseJson = parse_json(&body)?;
    Ok(rel.is_published().then(|| rel.into_release()))
}

/// The commit SHA at the tip of `branch`.
pub async fn head_sha(
    p: &Plugins,
    db: &Db,
    now_ms: i64,
    r: &RepoRef,
    branch: &str,
) -> Result<String, GhError> {
    let mut segments = vec!["repos", &r.owner, &r.repo, "commits"];
    segments.extend(branch.split('/'));
    let url = api_url(p, &segments, None)?;
    let body = get_cached(p, db, now_ms, url, ACCEPT_SHA, ANSWER)
        .await?
        .ok_or(GhError::NotFound)?;
    let sha = std::str::from_utf8(&body).unwrap_or("").trim();
    if !matches!(sha.len(), 40 | 64) || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(GhError::Bad("GitHub sent an unreadable commit id".into()));
    }
    Ok(sha.to_ascii_lowercase())
}

/// The text of the file at `path` in commit `sha`; `None` when it does not
/// exist there. Refused past 1 MB.
pub async fn file_at(
    p: &Plugins,
    db: &Db,
    now_ms: i64,
    r: &RepoRef,
    path: &str,
    sha: &str,
) -> Result<Option<String>, GhError> {
    let mut segments = vec!["repos", &r.owner, &r.repo, "contents"];
    segments.extend(path.split('/').filter(|s| !s.is_empty()));
    let url = api_url(p, &segments, Some(("ref", sha)))?;
    let too_large = format!("{path} is too large");
    let max = (MAX_FILE, too_large.as_str());
    let Some(body) = get_cached(p, db, now_ms, url, ACCEPT_RAW, max).await? else {
        return Ok(None);
    };
    String::from_utf8(body)
        .map(Some)
        .map_err(|_| GhError::Bad(format!("{path} on GitHub is not UTF-8 text")))
}

/// The gzipped source tarball of commit `sha`, following GitHub's redirect
/// to its download host. Refused past 50 MB. Not cached.
pub async fn tarball(
    p: &Plugins,
    _db: &Db,
    now_ms: i64,
    r: &RepoRef,
    sha: &str,
) -> Result<Vec<u8>, GhError> {
    let url = api_url(p, &["repos", &r.owner, &r.repo, "tarball", sha], None)?;
    let resp = send(p, now_ms, url, ACCEPT_JSON, None).await?;
    match resp.status() {
        StatusCode::OK => read_capped(resp, MAX_TARBALL, TARBALL_TOO_LARGE).await,
        s => Err(status_error(p, now_ms, s, resp.headers())),
    }
}

/// `<LOC_GITHUB_API>/<segments…>[?key=value]`, each segment percent-encoded
/// (a `/` inside one cannot add a path level).
fn api_url(p: &Plugins, segments: &[&str], query: Option<(&str, &str)>) -> Result<Url, GhError> {
    let bad = || GhError::Bad("LOC_GITHUB_API is not a usable address".into());
    let mut url = Url::parse(&p.settings.github_api).map_err(|_| bad())?;
    url.path_segments_mut()
        .map_err(|_| bad())?
        .pop_if_empty()
        .extend(segments);
    if let Some((k, v)) = query {
        url.query_pairs_mut().append_pair(k, v);
    }
    Ok(url)
}

fn parse_json<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, GhError> {
    serde_json::from_slice(body)
        .map_err(|_| GhError::Bad("GitHub sent an answer that could not be read".into()))
}

/// A GET through the ETag cache, refusing an answer past `max` bytes with
/// `too_large`. `Ok(None)` on 404.
async fn get_cached(
    p: &Plugins,
    db: &Db,
    now_ms: i64,
    url: Url,
    accept: &str,
    (max, too_large): (usize, &str),
) -> Result<Option<Vec<u8>>, GhError> {
    check_limit(p, now_ms)?;
    let now_s = now_ms.div_euclid(1000);
    let key = url.to_string();
    let k = key.clone();
    let cached = with_db(db, move |c| {
        c.query_row(
            "SELECT etag, body FROM plugin_http_cache WHERE url = ?1",
            [&k],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()
    })
    .await
    .flatten();
    let etag = cached.as_ref().map(|(e, _)| e.as_str());
    let resp = send(p, now_ms, url, accept, etag).await?;
    match resp.status() {
        StatusCode::NOT_MODIFIED => {
            let Some((_, body)) = cached else {
                return Err(GhError::Bad(
                    "GitHub gave an unexpected answer (status 304)".into(),
                ));
            };
            with_db(db, move |c| {
                c.execute(
                    "UPDATE plugin_http_cache SET fetched_at = ?2 WHERE url = ?1",
                    rusqlite::params![key, now_s],
                )
            })
            .await;
            Ok(Some(body))
        }
        StatusCode::OK => {
            let etag = resp
                .headers()
                .get(ETAG)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let body = read_capped(resp, max, too_large).await?;
            if let Some(etag) = etag {
                let stored = body.clone();
                with_db(db, move |c| {
                    c.execute(
                        "INSERT INTO plugin_http_cache(url, etag, body, fetched_at)
                         VALUES(?1, ?2, ?3, ?4)
                         ON CONFLICT(url) DO UPDATE SET
                           etag = excluded.etag, body = excluded.body,
                           fetched_at = excluded.fetched_at",
                        rusqlite::params![key, etag, stored, now_s],
                    )
                })
                .await;
            }
            Ok(Some(body))
        }
        StatusCode::NOT_FOUND => {
            if cached.is_some() {
                with_db(db, move |c| {
                    c.execute("DELETE FROM plugin_http_cache WHERE url = ?1", [key])
                })
                .await;
            }
            Ok(None)
        }
        s => Err(status_error(p, now_ms, s, resp.headers())),
    }
}

/// Runs a short cache query off the async threads. The cache only saves
/// requests, so a failure is logged and treated as a miss.
async fn with_db<T: Send + 'static>(
    db: &Db,
    f: impl FnOnce(&Connection) -> rusqlite::Result<T> + Send + 'static,
) -> Option<T> {
    let db = db.clone();
    match tokio::task::spawn_blocking(move || f(&db::lock(&db))).await {
        Ok(Ok(v)) => Some(v),
        Ok(Err(e)) => {
            tracing::warn!("GitHub answer cache: {e}");
            None
        }
        Err(e) => {
            tracing::warn!("GitHub answer cache: {e}");
            None
        }
    }
}

/// Refuses, without a request, while GitHub's request limit is used up.
pub fn check_limit(p: &Plugins, now_ms: i64) -> Result<(), GhError> {
    let until = p.rate_limited_until_s.load(Ordering::SeqCst);
    if now_ms.div_euclid(1000) < until {
        return Err(GhError::RateLimited { reset_s: until });
    }
    Ok(())
}

async fn send(
    p: &Plugins,
    now_ms: i64,
    url: Url,
    accept: &str,
    etag: Option<&str>,
) -> Result<reqwest::Response, GhError> {
    check_limit(p, now_ms)?;
    let mut req = p
        .http
        .get(url)
        .header(ACCEPT, accept)
        .header("x-github-api-version", API_VERSION);
    if let Some(token) = p.settings.github_token.as_deref().filter(|t| !t.is_empty()) {
        req = req.bearer_auth(token);
    }
    if let Some(etag) = etag {
        req = req.header(IF_NONE_MATCH, etag);
    }
    let resp = req.send().await.map_err(unreachable)?;
    note_quota(p, now_ms.div_euclid(1000), resp.headers());
    Ok(resp)
}

fn header_number(h: &HeaderMap, name: &str) -> Option<i64> {
    h.get(name)?.to_str().ok()?.trim().parse().ok()
}

/// Notes how many requests GitHub says are left. The download host sends no
/// such headers, which changes nothing.
fn note_quota(p: &Plugins, now_s: i64, h: &HeaderMap) {
    if let Some(remaining) = header_number(h, "x-ratelimit-remaining") {
        let reset_s = header_number(h, "x-ratelimit-reset").unwrap_or(now_s + 60);
        p.note_quota(remaining, reset_s);
    }
}

/// What went wrong, for the log, without the address: the one a source
/// download is redirected to can carry a token.
fn describe(e: reqwest::Error) -> String {
    let e = e.without_url();
    let mut detail = e.to_string();
    let mut source = std::error::Error::source(&e);
    while let Some(s) = source {
        detail.push_str(": ");
        detail.push_str(&s.to_string());
        source = s.source();
    }
    detail
}

fn unreachable(e: reqwest::Error) -> GhError {
    let why = if e.is_timeout() {
        "the request timed out"
    } else if e.is_connect() {
        "no connection could be made"
    } else {
        "the request failed"
    };
    tracing::warn!("GitHub request failed: {}", describe(e));
    GhError::Unreachable(why.into())
}

/// Reads the body, refusing it once it passes `max` bytes.
async fn read_capped(
    mut resp: reqwest::Response,
    max: usize,
    too_large: &str,
) -> Result<Vec<u8>, GhError> {
    if resp.content_length().is_some_and(|n| n > max as u64) {
        return Err(GhError::Bad(too_large.into()));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(unreachable)? {
        if out.len() + chunk.len() > max {
            return Err(GhError::Bad(too_large.into()));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// The error for an answer that is not a success, a 304 or (where callers
/// handle it) a 404. Notes a used-up request limit on `p`.
fn status_error(p: &Plugins, now_ms: i64, status: StatusCode, headers: &HeaderMap) -> GhError {
    let now_s = now_ms.div_euclid(1000);
    if let Some(reset_s) = rate_limit_reset(status, headers, now_s) {
        let (reset_s, _) = note_rate_limit(p, now_s, reset_s);
        return GhError::RateLimited { reset_s };
    }
    match status.as_u16() {
        404 => GhError::NotFound,
        401 => GhError::Bad("GitHub refused the configured token (LOC_GITHUB_TOKEN)".into()),
        409 => GhError::Bad("the repository on GitHub is empty".into()),
        s if s >= 500 => GhError::Unreachable(format!("it answered with status {s}")),
        s => GhError::Bad(format!("GitHub gave an unexpected answer (status {s})")),
    }
}

/// When the answer says GitHub's request limit is used up: the Unix second
/// it resets. A 403/429 with `x-ratelimit-remaining: 0` names it in
/// `x-ratelimit-reset`; secondary limits send `retry-after` seconds instead,
/// and a bare 429 means waiting a minute.
fn rate_limit_reset(status: StatusCode, h: &HeaderMap, now_s: i64) -> Option<i64> {
    if status != StatusCode::FORBIDDEN && status != StatusCode::TOO_MANY_REQUESTS {
        return None;
    }
    let num = |name: &str| header_number(h, name);
    if num("x-ratelimit-remaining") == Some(0) {
        return Some(
            num("x-ratelimit-reset")
                .filter(|r| *r > now_s)
                .unwrap_or(now_s + 60),
        );
    }
    if let Some(wait) = num("retry-after") {
        return Some(now_s + wait.max(1));
    }
    (status == StatusCode::TOO_MANY_REQUESTS).then_some(now_s + 60)
}

/// Stops requests until `reset_s` and logs a warning when this starts a new
/// limit window. Returns the time requests resume and whether it warned.
fn note_rate_limit(p: &Plugins, now_s: i64, reset_s: i64) -> (i64, bool) {
    let before = p.rate_limited_until_s.fetch_max(reset_s, Ordering::SeqCst);
    let until = before.max(reset_s);
    let new_window = before <= now_s;
    if new_window {
        let hint = if p.settings.github_token.is_some() {
            ""
        } else {
            "; setting LOC_GITHUB_TOKEN raises the limit"
        };
        tracing::warn!(
            "GitHub's request limit was reached; no requests to GitHub until {}{hint}",
            hhmm_utc(until)
        );
    }
    (until, new_window)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PluginSettings;

    fn plugins(dir: &tempfile::TempDir, api: &str) -> Plugins {
        let settings = PluginSettings {
            check_interval_s: 86_400,
            github_token: None,
            github_api: api.into(),
        };
        Plugins::new(settings, dir.path().join("cache")).unwrap()
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, v.parse().unwrap());
        }
        h
    }

    #[test]
    fn error_texts() {
        assert_eq!(
            GhError::NotFound.to_string(),
            "repository not found on GitHub"
        );
        // 2023-11-14 22:23:20 UTC rounds up to the next whole minute.
        assert_eq!(
            GhError::RateLimited {
                reset_s: 1_700_000_600
            }
            .to_string(),
            "GitHub's request limit was reached; try again after 22:24 UTC"
        );
        assert_eq!(hhmm_utc(1_700_000_640), "22:24 UTC");
        assert_eq!(hhmm_utc(86_399), "00:00 UTC");
        assert_eq!(
            GhError::Unreachable("the request timed out".into()).to_string(),
            "GitHub could not be reached: the request timed out"
        );
        assert_eq!(
            GhError::Bad(TARBALL_TOO_LARGE.into()).to_string(),
            "the source download is larger than 50 MB"
        );
    }

    #[test]
    fn detects_rate_limits() {
        let now = 1_000;
        let limited = headers(&[
            ("x-ratelimit-remaining", "0"),
            ("x-ratelimit-reset", "1500"),
        ]);
        assert_eq!(
            rate_limit_reset(StatusCode::FORBIDDEN, &limited, now),
            Some(1500)
        );
        assert_eq!(
            rate_limit_reset(StatusCode::TOO_MANY_REQUESTS, &limited, now),
            Some(1500)
        );
        // Not a limit: other status, or requests left.
        assert_eq!(rate_limit_reset(StatusCode::NOT_FOUND, &limited, now), None);
        let left = headers(&[("x-ratelimit-remaining", "12")]);
        assert_eq!(rate_limit_reset(StatusCode::FORBIDDEN, &left, now), None);
        assert_eq!(
            rate_limit_reset(StatusCode::FORBIDDEN, &HeaderMap::new(), now),
            None
        );
        // A reset in the past or missing: wait a minute.
        let stale = headers(&[("x-ratelimit-remaining", "0"), ("x-ratelimit-reset", "900")]);
        assert_eq!(
            rate_limit_reset(StatusCode::FORBIDDEN, &stale, now),
            Some(1060)
        );
        // Secondary limits.
        let retry = headers(&[("retry-after", "30")]);
        assert_eq!(
            rate_limit_reset(StatusCode::FORBIDDEN, &retry, now),
            Some(1030)
        );
        assert_eq!(
            rate_limit_reset(StatusCode::TOO_MANY_REQUESTS, &HeaderMap::new(), now),
            Some(1060)
        );
    }

    #[test]
    fn warns_once_per_window() {
        let dir = tempfile::tempdir().unwrap();
        let p = plugins(&dir, "http://192.0.2.1");
        assert_eq!(note_rate_limit(&p, 100, 200), (200, true));
        // Same window, also when it gets longer.
        assert_eq!(note_rate_limit(&p, 150, 200), (200, false));
        assert_eq!(note_rate_limit(&p, 160, 250), (250, false));
        assert_eq!(note_rate_limit(&p, 170, 220), (250, false));
        assert_eq!(
            check_limit(&p, 249_999),
            Err(GhError::RateLimited { reset_s: 250 })
        );
        assert_eq!(check_limit(&p, 250_000), Ok(()));
        // The window ended; the next limit is a new one.
        assert_eq!(note_rate_limit(&p, 250, 400), (400, true));
    }

    #[test]
    fn path_segments_are_encoded() {
        let dir = tempfile::tempdir().unwrap();
        let p = plugins(&dir, "https://ghe.example.lan/api/v3/");
        let url = api_url(
            &p,
            &["repos", "mallard", "feeder", "releases", "tags", "../x?y#z"],
            None,
        )
        .unwrap();
        assert_eq!(
            url.as_str(),
            "https://ghe.example.lan/api/v3/repos/mallard/feeder/releases/tags/..%2Fx%3Fy%23z"
        );
        let p = plugins(&dir, "https://api.github.com");
        let url = api_url(&p, &["repos", "a", "b"], Some(("ref", "abc"))).unwrap();
        assert_eq!(url.as_str(), "https://api.github.com/repos/a/b?ref=abc");
        let p = plugins(&dir, "not a url");
        assert!(matches!(
            api_url(&p, &["repos"], None),
            Err(GhError::Bad(_))
        ));
    }

    #[tokio::test]
    async fn read_capped_refuses_oversize() {
        let resp = |n: usize| reqwest::Response::from(axum::http::Response::new(vec![7u8; n]));
        assert_eq!(
            read_capped(resp(100), 100, "big").await.unwrap(),
            vec![7u8; 100]
        );
        assert_eq!(
            read_capped(resp(101), 100, "big").await,
            Err(GhError::Bad("big".into()))
        );
    }

    #[tokio::test]
    async fn logged_errors_have_no_address() {
        // A port nothing listens on any more.
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = closed.local_addr().unwrap();
        drop(closed);
        let dir = tempfile::tempdir().unwrap();
        let p = plugins(&dir, "http://192.0.2.1");
        let e = p
            .http
            .get(format!(
                "http://{addr}/teal/pond/legacy.tar.gz?token=s3cret"
            ))
            .send()
            .await
            .unwrap_err();
        assert!(e.to_string().contains("s3cret"), "{e}");
        let logged = describe(e);
        assert!(
            !logged.contains("s3cret") && !logged.contains("legacy.tar.gz"),
            "{logged}"
        );
        assert!(logged.contains("error sending request: "), "{logged}");
    }
}

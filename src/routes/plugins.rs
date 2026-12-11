//! The Orca Cloud plugin endpoints OrcaSlicer calls, the links its download
//! follows to a wheel this server built, and `/p/<id>` (OrcaSlicer's "View
//! on OrcaCloud"), which leads to the GitHub repository.
//!
//! With plugins off (`LOC_PLUGINS=off`) every `/api/v1/plugins/*` endpoint
//! gives the same answer as before plugins existed: an account with none.

use super::stubs::{self, unhandled};
use crate::app::{self, AppState, AuthUser};
use crate::plugins::assets::pick_asset;
use crate::plugins::check::{self, AddError, CheckError, MAX_PER_ACCOUNT};
use crate::plugins::github::GhError;
use crate::plugins::repo::{self, RepoRef};
use crate::plugins::store::{self, Kind, Source, Subscription};
use crate::plugins::version::{is_newer, strip_v};
use crate::plugins::{CHECK_COST, OLD_VERSION_COST, OverBudget, Plugins, files, github};
use crate::routes::web::WebUser;
use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// How long a link to a built wheel works.
const LINK_VALID_S: i64 = 15 * 60;
/// Most different plugin versions in one download request; OrcaSlicer asks
/// for one.
const MAX_DOWNLOAD_ITEMS: usize = 50;
/// Most old release versions looked up on GitHub for one download request,
/// so a single request cannot use up the request limit all accounts share.
const MAX_OLD_LOOKUPS: usize = 5;

const OS_NOT_FOUND: &str = "requested os not found";
const VERSION_NOT_FOUND: &str = "requested version not found";
const PLUGIN_NOT_FOUND: &str = "requested plugin not found";

pub fn router() -> Router<AppState> {
    // Wrong methods fall to `unhandled` (logged 404), like the other
    // /api/v1 routes.
    Router::new()
        .route(
            "/api/v1/plugins/subscriptions",
            get(list)
                .post(subscribe)
                .delete(unsubscribe_many)
                .fallback(unhandled),
        )
        .route(
            "/api/v1/plugins/subscriptions/{id}",
            delete(unsubscribe_one).fallback(unhandled),
        )
        .route(
            "/api/v1/plugins/mine",
            get(stubs::plugins_mine).fallback(unhandled),
        )
        .route(
            "/api/v1/plugins/{uuid}/changelog",
            get(changelog).fallback(unhandled),
        )
        .route(
            "/api/v1/plugins/download",
            get(stubs::failed).post(download).fallback(unhandled),
        )
        .route(
            "/api/v1/plugins/download/{*rest}",
            get(stubs::failed).post(download).fallback(unhandled),
        )
        .route("/plugin-files/{token}", get(file))
        .route("/p/{id}", get(repo_page))
        .route("/web/api/plugins", get(pane_list).post(pane_add))
        .route("/web/api/plugins/{id}", delete(pane_remove))
        .route("/web/api/plugins/{id}/check", post(pane_check))
}

fn failed(status: StatusCode) -> Response {
    (status, Json(json!({"status": "failed"}))).into_response()
}

/// `scheme://host` the slicer reached this server at, for links back to it.
/// The scheme is `https` when the listener terminates TLS; otherwise the
/// proxy's `X-Forwarded-Proto` when one is configured in front, else `http`.
pub fn base_url(st: &AppState, headers: &HeaderMap) -> String {
    let forwarded = || {
        headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| v == "http" || v == "https")
    };
    let scheme = if st.https {
        "https".to_string()
    } else if st.behind_proxy {
        forwarded().unwrap_or_else(|| "http".into())
    } else {
        "http".into()
    };
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|h| {
            !h.is_empty()
                && h.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-:[]".contains(&b))
        })
        .unwrap_or("localhost");
    format!("{scheme}://{host}")
}

fn changelog_json(s: &Source) -> Vec<Value> {
    s.changelog
        .iter()
        .map(|c| {
            json!({
                "id": format!("{}-{}", s.id, c.version),
                "plugin_id": s.id,
                "version": c.version,
                "changelog": c.text,
                "created_time": c.created_s,
            })
        })
        .collect()
}

fn plugin_json(s: &Source) -> Value {
    let name = s
        .name
        .as_deref()
        .filter(|n| !n.is_empty())
        .unwrap_or(&s.repo);
    let mut v = json!({
        "uuid": s.id,
        "id": s.id,
        "name": name,
        "version": s.latest_version.as_deref().unwrap_or(""),
        "creator_display_name": s.author.as_deref().unwrap_or(&s.owner),
        "type_label": "GitHub",
        "sharing_token": s.id,
    });
    // A release wheel names its own package; a built one does not, and
    // `import_name` stays on a row that moved from source to release.
    if s.kind == Some(Kind::Source)
        && let Some(pkg) = &s.import_name
    {
        v["entry_package"] = json!(pkg);
    }
    v["changelog"] = json!(changelog_json(s));
    v
}

async fn my_plugins(st: &AppState, user_id: &str) -> Result<Vec<Subscription>, Response> {
    let (db, uid) = (st.db.clone(), user_id.to_string());
    app::blocking(move || store::list_for_user(&db, &uid)).await
}

async fn list(State(st): State<AppState>, user: AuthUser) -> Response {
    if st.plugins.is_none() {
        return stubs::empty_data(user).await.into_response();
    }
    let subs = match my_plugins(&st, &user.user_id).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let data: Vec<Value> = subs
        .iter()
        .filter(|s| s.source.kind.is_some())
        .map(|s| plugin_json(&s.source))
        .collect();
    Json(json!({"data": data, "not_found": [], "unauthorised": []})).into_response()
}

#[derive(Deserialize)]
struct SubscribeBody {
    plugin_id: String,
}

/// OrcaSlicer subscribes when a project needs a plugin the account lacks.
async fn subscribe(State(st): State<AppState>, user: AuthUser, body: Bytes) -> Response {
    if st.plugins.is_none() {
        return stubs::empty_data(user).await.into_response();
    }
    let Ok(SubscribeBody { plugin_id }) = serde_json::from_slice(&body) else {
        return failed(StatusCode::BAD_REQUEST);
    };
    let (db, now_ms) = (st.db.clone(), (st.clock)());
    let result = app::blocking(move || {
        let mine = store::list_for_user(&db, &user.user_id);
        if mine.iter().any(|s| s.source.id == plugin_id) {
            return Ok(true);
        }
        if mine.len() >= MAX_PER_ACCOUNT {
            return Err(None);
        }
        store::subscribe(&db, now_ms, &user.user_id, &plugin_id).map_err(Some)
    })
    .await;
    match result {
        Ok(Ok(true)) => Json(json!({})).into_response(),
        Ok(Ok(false)) => failed(StatusCode::NOT_FOUND),
        Ok(Err(None)) => (
            StatusCode::FORBIDDEN,
            Json(json!({"status": "failed", "message": AddError::TooMany.to_string()})),
        )
            .into_response(),
        Ok(Err(Some(e))) => {
            tracing::error!("subscribing to a plugin failed: {e}");
            app::internal_error()
        }
        Err(r) => r,
    }
}

async fn remove(p: Arc<Plugins>, st: &AppState, user_id: String, ids: Vec<String>) -> Response {
    let db = st.db.clone();
    match app::blocking(move || check::remove(&p, &db, &user_id, &ids)).await {
        Ok(not_found) => Json(json!({"not_found": not_found})).into_response(),
        Err(r) => r,
    }
}

async fn unsubscribe_many(State(st): State<AppState>, user: AuthUser, uri: Uri) -> Response {
    let Some(p) = st.plugins.clone() else {
        return stubs::no_content(user).await.into_response();
    };
    let query = Query::<HashMap<String, String>>::try_from_uri(&uri)
        .map(|q| q.0)
        .unwrap_or_default();
    let ids: Vec<String> = query
        .get("ids")
        .map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|id| !id.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    remove(p, &st, user.user_id, ids).await
}

async fn unsubscribe_one(
    State(st): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Response {
    let Some(p) = st.plugins.clone() else {
        return stubs::no_content(user).await.into_response();
    };
    remove(p, &st, user.user_id, vec![id]).await
}

async fn changelog(State(st): State<AppState>, user: AuthUser, Path(id): Path<String>) -> Response {
    if st.plugins.is_none() {
        return stubs::failed(user).await;
    }
    let subs = match my_plugins(&st, &user.user_id).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    match subs
        .iter()
        .find(|s| s.source.id == id && s.source.kind.is_some())
    {
        Some(s) => Json(json!({"data": changelog_json(&s.source)})).into_response(),
        None => failed(StatusCode::NOT_FOUND),
    }
}

#[derive(Deserialize)]
struct DownloadBody {
    data: Vec<DownloadItem>,
}

#[derive(Deserialize)]
struct DownloadItem {
    plugin_id: String,
    #[serde(default)]
    version: Option<String>,
}

/// The different `(plugin id, version)` pairs asked for, in order; version
/// `None` is the latest.
fn distinct_items(items: Vec<DownloadItem>) -> Vec<(String, Option<String>)> {
    let mut seen = HashSet::new();
    items
        .into_iter()
        .map(|i| {
            let version = i
                .version
                .as_deref()
                .map(strip_v)
                .filter(|v| !v.is_empty())
                .map(str::to_string);
            (i.plugin_id, version)
        })
        .filter(|item| seen.insert(item.clone()))
        .collect()
}

/// What one requested plugin came to.
enum Outcome {
    /// The link and the version it serves.
    Link(String, String),
    NotFound(&'static str),
    Unauthorised,
}

/// `os` and `arch` from the query; empty counts as absent.
fn platform(uri: &Uri) -> (Option<String>, Option<String>) {
    let q = Query::<HashMap<String, String>>::try_from_uri(uri)
        .map(|q| q.0)
        .unwrap_or_default();
    let get = |k: &str| q.get(k).filter(|v| !v.is_empty()).cloned();
    (get("os"), get("arch"))
}

async fn download(
    State(st): State<AppState>,
    user: AuthUser,
    uri: Uri,
    mut headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(p) = st.plugins.clone() else {
        return stubs::failed(user).await;
    };
    let Ok(req) = serde_json::from_slice::<DownloadBody>(&body) else {
        return failed(StatusCode::BAD_REQUEST);
    };
    let items = distinct_items(req.data);
    if items.len() > MAX_DOWNLOAD_ITEMS {
        return failed(StatusCode::BAD_REQUEST);
    }
    let (os, arch) = platform(&uri);
    // HTTP/2 names the host in the URI instead of a `Host` header.
    if let Some(host) = uri
        .authority()
        .and_then(|a| HeaderValue::from_str(a.as_str()).ok())
    {
        headers.insert(header::HOST, host);
    }
    let base = base_url(&st, &headers);
    let subs = match my_plugins(&st, &user.user_id).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let (mut data, mut not_found, mut unauthorised) = (Vec::new(), Vec::new(), Vec::new());
    let mut ask = Ask {
        p: &p,
        st: &st,
        user_id: &user.user_id,
        os: os.as_deref(),
        arch: arch.as_deref(),
        base: &base,
        lookups_left: MAX_OLD_LOOKUPS,
    };
    for (id, wanted) in items {
        let outcome = match subs.iter().find(|s| s.source.id == id) {
            Some(sub) => ask.link_for(&sub.source, wanted.as_deref()).await,
            None => {
                let (db, id) = (st.db.clone(), id.clone());
                match app::blocking(move || store::source(&db, &id).is_some()).await {
                    Ok(true) => Outcome::Unauthorised,
                    Ok(false) => Outcome::NotFound(PLUGIN_NOT_FOUND),
                    Err(r) => return r,
                }
            }
        };
        match outcome {
            Outcome::Link(link, version) => {
                let (db, now_ms, uid, pid) = (
                    st.db.clone(),
                    (st.clock)(),
                    user.user_id.clone(),
                    id.clone(),
                );
                let recorded = app::blocking(move || {
                    store::record_download(&db, now_ms, &uid, &pid, &version)
                })
                .await;
                match recorded {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => tracing::warn!("could not record the download of {id}: {e}"),
                    Err(r) => return r,
                }
                data.push(json!({"plugin_id": id, "download_link": link}));
            }
            Outcome::NotFound(reason) => not_found.push(json!({"id": id, "reason": reason})),
            Outcome::Unauthorised => unauthorised.push(json!(id)),
        }
    }
    Json(json!({"data": data, "not_found": not_found, "unauthorised": unauthorised}))
        .into_response()
}

/// One download call's context.
struct Ask<'a> {
    p: &'a Plugins,
    st: &'a AppState,
    user_id: &'a str,
    os: Option<&'a str>,
    arch: Option<&'a str>,
    base: &'a str,
    /// Old release versions that may still be looked up on GitHub.
    lookups_left: usize,
}

impl Ask<'_> {
    /// The link for version `wanted` (latest when `None`) of `s`.
    async fn link_for(&mut self, s: &Source, wanted: Option<&str>) -> Outcome {
        let latest = s.latest_version.as_deref();
        match s.kind {
            None => Outcome::NotFound(PLUGIN_NOT_FOUND),
            Some(Kind::Source) => {
                let Some(version) = wanted.or(latest) else {
                    return Outcome::NotFound(VERSION_NOT_FOUND);
                };
                let Some(b) = s.built.iter().find(|b| b.version == version) else {
                    return Outcome::NotFound(VERSION_NOT_FOUND);
                };
                let now_s = (self.st.clock)().div_euclid(1000);
                let token =
                    files::link_token(&self.st.secret, &s.id, &b.version, now_s + LINK_VALID_S);
                Outcome::Link(
                    format!("{}/plugin-files/{token}", self.base),
                    b.version.clone(),
                )
            }
            Some(Kind::Release) => {
                // The latest one is stored; only an older one asks GitHub.
                let (assets, version) = match wanted.filter(|v| Some(*v) != latest) {
                    Some(older) => match self.older_release(s, older).await {
                        Some(assets) => (assets, older.to_string()),
                        None => return Outcome::NotFound(VERSION_NOT_FOUND),
                    },
                    None => match latest {
                        Some(latest) => (s.assets.clone(), latest.to_string()),
                        None => return Outcome::NotFound(VERSION_NOT_FOUND),
                    },
                };
                match pick_asset(&assets, self.os, self.arch) {
                    Some(a) => Outcome::Link(a.url.clone(), version),
                    None => Outcome::NotFound(OS_NOT_FOUND),
                }
            }
        }
    }

    /// The files of the release of `version`, tagged `v<version>` or
    /// `<version>`. `None` when there is none, GitHub cannot say, or this
    /// request or the account's hour has used up its lookups.
    async fn older_release(
        &mut self,
        s: &Source,
        version: &str,
    ) -> Option<Vec<crate::plugins::assets::Asset>> {
        self.lookups_left = self.lookups_left.checked_sub(1)?;
        let now_ms = (self.st.clock)();
        github::check_limit(self.p, now_ms).ok()?;
        self.p.spend(self.user_id, OLD_VERSION_COST, now_ms).ok()?;
        let r = RepoRef {
            owner: s.owner.clone(),
            repo: s.repo.clone(),
        };
        for tag in [format!("v{version}"), version.to_string()] {
            let found =
                github::release_by_tag(self.p, &self.st.db, (self.st.clock)(), &r, &tag).await;
            match found {
                Ok(Some(rel)) => return Some(rel.assets),
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(
                        "looking up release {tag} of {}/{} failed: {e}",
                        s.owner,
                        s.repo
                    );
                    return None;
                }
            }
        }
        None
    }
}

/// A wheel's own file name, if it is safe in a header.
fn safe_file_name(name: &str) -> Option<&str> {
    (!name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b)))
    .then_some(name)
}

/// The built wheel a download link names. No auth: the link is signed and
/// expires.
async fn file(State(st): State<AppState>, Path(token): Path<String>) -> Response {
    let not_found = || StatusCode::NOT_FOUND.into_response();
    let Some(p) = st.plugins.clone() else {
        return not_found();
    };
    let now_ms = (st.clock)();
    let Some((id, version)) = files::verify_token(&st.secret, &token, now_ms.div_euclid(1000))
    else {
        return not_found();
    };
    let db = st.db.clone();
    let source = match app::blocking(move || store::source(&db, &id)).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // `built` stays on a row that moved to release: only a source row's counts.
    let Some(s) = source.filter(|s| s.kind == Some(Kind::Source)) else {
        return not_found();
    };
    let Some(b) = s.built.iter().find(|b| b.version == version) else {
        return not_found();
    };
    let Some(bytes) = files::wheel_bytes(&p, &st.db, now_ms, &s, b).await else {
        return not_found();
    };
    let name = safe_file_name(&b.file).unwrap_or("plugin.whl");
    let mut resp = bytes.into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// OrcaSlicer's "View on OrcaCloud": the plugin's GitHub repository.
async fn repo_page(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    if st.plugins.is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let db = st.db.clone();
    match app::blocking(move || store::source(&db, &id)).await {
        Ok(Some(s)) => {
            let url = repo::html_url(&RepoRef {
                owner: s.owner,
                repo: s.repo,
            });
            match HeaderValue::from_str(&url) {
                Ok(v) => (StatusCode::FOUND, [(header::LOCATION, v)]).into_response(),
                Err(_) => StatusCode::NOT_FOUND.into_response(),
            }
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(r) => r,
    }
}

// ---- The pane's plugin list ------------------------------------------------

fn pane_err(status: StatusCode, code: &str, message: &str) -> Response {
    (status, Json(json!({"error": code, "message": message}))).into_response()
}

fn pane_disabled() -> Response {
    pane_err(
        StatusCode::NOT_FOUND,
        "disabled",
        "plugins are turned off on this server",
    )
}

fn github_err(e: &GhError) -> Response {
    match e {
        GhError::NotFound => pane_err(StatusCode::NOT_FOUND, "not_found", &e.to_string()),
        _ => pane_err(StatusCode::BAD_GATEWAY, "github", &e.to_string()),
    }
}

fn too_many_requests(e: &OverBudget) -> Response {
    pane_err(
        StatusCode::TOO_MANY_REQUESTS,
        "too_many_requests",
        &e.to_string(),
    )
}

fn pane_row(sub: &Subscription) -> Value {
    let s = &sub.source;
    let update = match (&s.latest_version, &sub.downloaded_version) {
        (Some(latest), Some(have)) => is_newer(latest, have),
        _ => false,
    };
    json!({
        "id": s.id,
        "owner": s.owner,
        "repo": s.repo,
        "url": repo::html_url(&RepoRef { owner: s.owner.clone(), repo: s.repo.clone() }),
        "name": s.name,
        "description": s.description,
        "kind": s.kind.map(Kind::as_str),
        "latest_version": s.latest_version,
        "installed_version": sub.downloaded_version,
        "update_available": update,
        "checked_at": s.checked_at,
        "error": s.error,
    })
}

async fn pane_list(State(st): State<AppState>, WebUser(u): WebUser) -> Response {
    if st.plugins.is_none() {
        return Json(json!({"enabled": false, "data": [], "updates": 0})).into_response();
    }
    let (db, uid) = (st.db.clone(), u.id);
    let listed = app::blocking(move || {
        (
            store::list_for_user(&db, &uid),
            store::updates_count(&db, &uid),
        )
    })
    .await;
    match listed {
        Ok((subs, updates)) => {
            let data: Vec<Value> = subs.iter().map(pane_row).collect();
            Json(json!({"enabled": true, "data": data, "updates": updates})).into_response()
        }
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct AddBody {
    repo: String,
}

async fn pane_add(State(st): State<AppState>, WebUser(u): WebUser, body: Bytes) -> Response {
    let Some(p) = st.plugins.clone() else {
        return pane_disabled();
    };
    let Ok(b) = serde_json::from_slice::<AddBody>(&body) else {
        return pane_err(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "send the repository as {\"repo\": \"owner/repo\"}",
        );
    };
    match check::add_repo(&p, &st.db, (st.clock)(), &u.id, &b.repo).await {
        Ok(sub) => Json(pane_row(&sub)).into_response(),
        Err(AddError::BadRepo) => pane_err(
            StatusCode::BAD_REQUEST,
            "bad_repo",
            &AddError::BadRepo.to_string(),
        ),
        Err(AddError::TooMany) => pane_err(
            StatusCode::BAD_REQUEST,
            "too_many",
            &AddError::TooMany.to_string(),
        ),
        Err(AddError::Already) => pane_err(
            StatusCode::CONFLICT,
            "already",
            "you already added this plugin",
        ),
        Err(AddError::Unusable(why)) => {
            pane_err(StatusCode::UNPROCESSABLE_ENTITY, "unusable", &why)
        }
        Err(AddError::OverBudget(e)) => too_many_requests(&e),
        Err(AddError::Github(e)) => github_err(&e),
        Err(AddError::Internal(e)) => {
            tracing::error!("adding a plugin failed: {e}");
            app::internal_error()
        }
    }
}

fn not_subscribed() -> Response {
    pane_err(
        StatusCode::NOT_FOUND,
        "not_found",
        "no such plugin in your list",
    )
}

async fn pane_check(
    State(st): State<AppState>,
    WebUser(u): WebUser,
    Path(id): Path<String>,
) -> Response {
    let Some(p) = st.plugins.clone() else {
        return pane_disabled();
    };
    let found = match my_plugins(&st, &u.id).await {
        Ok(subs) => subs.iter().any(|s| s.source.id == id),
        Err(r) => return r,
    };
    if !found {
        return not_subscribed();
    }
    let now_ms = (st.clock)();
    if !p.manual_check_allowed(&id, now_ms) {
        return pane_err(
            StatusCode::TOO_MANY_REQUESTS,
            "too_soon",
            "this plugin was checked less than a minute ago",
        );
    }
    // While GitHub's limit is used up the check below makes no request.
    if github::check_limit(&p, now_ms).is_ok()
        && let Err(e) = p.spend(&u.id, CHECK_COST, now_ms)
    {
        p.forget_manual_check(&id);
        return too_many_requests(&e);
    }
    match check::check_source(&p, &st.db, now_ms, &id).await {
        Ok(()) => {}
        Err(CheckError::Github(e)) => return github_err(&e),
        Err(CheckError::Unusable(why)) => {
            return pane_err(StatusCode::UNPROCESSABLE_ENTITY, "unusable", &why);
        }
        Err(CheckError::UnknownSource) => return not_subscribed(),
        Err(CheckError::Internal(e)) => {
            tracing::error!("checking plugin {id} failed: {e}");
            return app::internal_error();
        }
    }
    let (db, uid) = (st.db.clone(), u.id);
    match app::blocking(move || store::list_for_user(&db, &uid)).await {
        Ok(subs) => match subs.iter().find(|s| s.source.id == id) {
            Some(s) => Json(pane_row(s)).into_response(),
            None => not_subscribed(),
        },
        Err(r) => r,
    }
}

async fn pane_remove(
    State(st): State<AppState>,
    WebUser(u): WebUser,
    Path(id): Path<String>,
) -> Response {
    let Some(p) = st.plugins.clone() else {
        return pane_disabled();
    };
    let db = st.db.clone();
    match app::blocking(move || check::remove(&p, &db, &u.id, &[id])).await {
        Ok(missing) if missing.is_empty() => StatusCode::NO_CONTENT.into_response(),
        Ok(_) => not_subscribed(),
        Err(r) => r,
    }
}

//! Checking watched repositories on GitHub, adding them to an account's
//! list and taking them off it, and the background round that re-checks
//! them.
//!
//! A check looks at the repository afresh each time: when the latest
//! release has a `.whl` or `.py` file it is a release plugin, else when the
//! default branch has a `pyproject.toml` with a version it is built from
//! source. A source plugin is only rebuilt when that version changes. A
//! failed check keeps everything the last good one found and records why it
//! failed.

use super::github::{self, GhError};
use super::repo::{self, RepoError, RepoRef};
use super::store::{self, Built, ChangelogEntry, Kind, Source, StoredRelease, Subscription};
use super::version::strip_v;
use super::wheel::{self, Project, WheelError};
use super::{ADD_COST, OverBudget, Plugins};
use crate::clock::Clock;
use crate::db::{self, Db};
use crate::debug as debug_mode;
use rusqlite::Connection;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::OwnedSemaphorePermit;
use tracing::{debug, warn};

/// Why a repository is refused when it has neither kind of plugin.
pub const UNUSABLE: &str =
    "no release with a .whl or .py file, and no pyproject.toml with a version";
/// Why a repository is refused that not everyone can see: its wheels would be
/// handed to every account that adds it.
const PRIVATE: &str = "only public repositories can be added";
/// Most plugins one account can have.
pub const MAX_PER_ACCOUNT: usize = 50;
/// Built wheels kept per plugin, so a PC one version behind can still
/// install.
const KEEP_BUILT: usize = 2;
/// How often the background round looks for repositories that are due.
const WAKE: Duration = Duration::from_secs(10 * 60);
/// Longest wait before the round asks again about a plugin when GitHub could
/// not be reached; the check interval when that is shorter.
const RETRY_S: i64 = 3600;

/// Why a check failed. The text is stored as the plugin's error and shown
/// in the pane.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CheckError {
    #[error("{0}")]
    Github(#[from] GhError),
    /// Neither kind of plugin, or its wheel could not be built.
    #[error("{0}")]
    Unusable(String),
    /// No watched repository has this id.
    #[error("no such plugin")]
    UnknownSource,
    #[error("the server could not store the plugin: {0}")]
    Internal(String),
}

impl From<rusqlite::Error> for CheckError {
    fn from(e: rusqlite::Error) -> CheckError {
        CheckError::Internal(e.to_string())
    }
}

/// Why a repository could not be added. The text is shown in the pane.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AddError {
    #[error("{}", RepoError::Invalid)]
    BadRepo,
    #[error("{0}")]
    Unusable(String),
    #[error("{0}")]
    Github(GhError),
    #[error("an account can have at most {} plugins", MAX_PER_ACCOUNT)]
    TooMany,
    #[error("this plugin is already in your list")]
    Already,
    #[error("{0}")]
    OverBudget(#[from] OverBudget),
    #[error("the server could not store the plugin: {0}")]
    Internal(String),
}

impl From<CheckError> for AddError {
    fn from(e: CheckError) -> AddError {
        match e {
            CheckError::Github(g) => AddError::Github(g),
            CheckError::Unusable(why) => AddError::Unusable(why),
            CheckError::UnknownSource => AddError::Internal(e.to_string()),
            CheckError::Internal(why) => AddError::Internal(why),
        }
    }
}

impl From<rusqlite::Error> for AddError {
    fn from(e: rusqlite::Error) -> AddError {
        AddError::Internal(e.to_string())
    }
}

/// Where the wheel `b` of plugin `id` is kept.
pub fn wheel_path(p: &Plugins, id: &str, b: &Built) -> PathBuf {
    p.cache_dir.join(id).join(b.cache_name())
}

/// What a good look at GitHub found.
struct Found {
    source: Source,
    /// The default branch's commit, when its files were looked at.
    head: Option<String>,
    /// A wheel written for this check.
    new_file: Option<PathBuf>,
    /// Wheels no longer kept, to delete once the new state is stored.
    dropped: Vec<PathBuf>,
}

fn installable(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.ends_with(".whl") || n.ends_with(".py")
}

fn unusable() -> CheckError {
    CheckError::Unusable(UNUSABLE.into())
}

/// Asks GitHub what `prev`'s repository offers now, building a wheel when a
/// source plugin has a new version. Stores nothing in the database.
async fn look(p: &Plugins, db: &Db, now_ms: i64, prev: &Source) -> Result<Found, CheckError> {
    let r = RepoRef {
        owner: prev.owner.clone(),
        repo: prev.repo.clone(),
    };
    let info = github::repo_info(p, db, now_ms, &r).await?;
    if info.private {
        return Err(CheckError::Unusable(PRIVATE.into()));
    }
    let releases = github::releases(p, db, now_ms, &r).await?;
    let mut next = Source {
        name: Some(info.name),
        description: info.description,
        author: Some(info.owner_login),
        ..prev.clone()
    };
    let unchanged = |source, head| Found {
        source,
        head,
        new_file: None,
        dropped: Vec::new(),
    };

    // The installable releases and pre-releases, for accounts that pick a
    // version or take pre-releases.
    let stored: Vec<StoredRelease> = releases
        .iter()
        .filter(|rel| rel.assets.iter().any(|a| installable(&a.name)))
        .map(|rel| StoredRelease {
            version: strip_v(&rel.tag).to_string(),
            tag: rel.tag.clone(),
            prerelease: rel.prerelease,
            published_s: rel.published_s,
            notes: rel.body.clone(),
            assets: rel.assets.clone(),
        })
        .collect();
    let as_release = |mut next: Source, latest: Option<&StoredRelease>| {
        next.kind = Some(Kind::Release);
        next.latest_version = latest.map(|l| l.version.clone());
        next.latest_ref = latest.map(|l| l.tag.clone());
        next.assets = latest.map(|l| l.assets.clone()).unwrap_or_default();
        next.changelog = releases
            .iter()
            .filter(|rel| !rel.prerelease)
            .map(|rel| ChangelogEntry {
                version: strip_v(&rel.tag).to_string(),
                text: rel.body.clone(),
                created_s: rel.published_s,
            })
            .collect();
        next.releases = stored.clone();
        unchanged(next, None)
    };

    // The newest release decides, as before pre-releases were read.
    let newest_stable = releases.iter().find(|rel| !rel.prerelease);
    if let Some(latest) = newest_stable
        .filter(|rel| rel.assets.iter().any(|a| installable(&a.name)))
        .and_then(|rel| stored.iter().find(|s| s.tag == rel.tag))
    {
        return Ok(as_release(next, Some(latest)));
    }

    // Without a pyproject.toml, installable pre-releases (or older releases)
    // still make it a release plugin.
    let fallback = |e: CheckError| -> Result<Found, CheckError> {
        if stored.is_empty() {
            return Err(e);
        }
        let latest = stored.iter().find(|s| !s.prerelease);
        Ok(as_release(next.clone(), latest))
    };
    let sha = github::head_sha(p, db, now_ms, &r, &info.default_branch).await?;
    let Some(text) = github::file_at(p, db, now_ms, &r, "pyproject.toml", &sha).await? else {
        return fallback(unusable());
    };
    let project = match wheel::parse_pyproject(&text) {
        Ok(project) => project,
        Err(WheelError::NoProject) => return fallback(unusable()),
        Err(e) => return Err(CheckError::Unusable(e.to_string())),
    };
    next.kind = Some(Kind::Source);
    next.releases = Vec::new();
    next.latest_version = Some(project.version.clone());
    next.assets = Vec::new();
    next.changelog = Vec::new();

    // No version bump, no update: keep serving the wheel built for it.
    if let Some(i) = next.built.iter().position(|b| b.version == project.version) {
        let b = next.built.remove(i);
        next.latest_ref = Some(b.sha.clone());
        next.built.insert(0, b);
        return Ok(unchanged(next, Some(sha)));
    }

    let turn = p.build_permit().await;
    let (b, import_name, path) = build(p, db, now_ms, turn, &prev.id, &r, &sha, project).await?;
    next.latest_ref = Some(sha.clone());
    next.import_name = Some(import_name);
    next.built.insert(0, b);
    let gone = next.built.split_off(KEEP_BUILT.min(next.built.len()));
    let kept: Vec<PathBuf> = next
        .built
        .iter()
        .map(|b| wheel_path(p, &prev.id, b))
        .collect();
    let dropped = gone
        .iter()
        .map(|b| wheel_path(p, &prev.id, b))
        .filter(|path| !kept.contains(path))
        .collect();
    Ok(Found {
        source: next,
        head: Some(sha),
        new_file: Some(path),
        dropped,
    })
}

/// Downloads commit `sha` of `r`, builds its wheel and writes it to the
/// cache of plugin `id`. Returns the entry for `built`, the import name and
/// the file written. `turn` is given back once the wheel is written.
#[allow(clippy::too_many_arguments)]
pub(super) async fn build(
    p: &Plugins,
    db: &Db,
    now_ms: i64,
    turn: OwnedSemaphorePermit,
    id: &str,
    r: &RepoRef,
    sha: &str,
    project: Project,
) -> Result<(Built, String, PathBuf), CheckError> {
    let tarball = github::tarball(p, db, now_ms, r, sha).await?;
    let dir = p.cache_dir.join(id);
    let sha = sha.to_string();
    tokio::task::spawn_blocking(move || {
        let _turn = turn;
        let w = wheel::build_wheel(&project, &tarball)
            .map_err(|e| CheckError::Unusable(e.to_string()))?;
        let b = Built {
            version: project.version,
            sha,
            file: w.file_name,
        };
        let path = dir.join(b.cache_name());
        write_private(&dir, &path, &w.bytes)
            .map_err(|e| CheckError::Internal(format!("writing the wheel: {e}")))?;
        Ok((b, w.import_name, path))
    })
    .await
    .map_err(|e| CheckError::Internal(e.to_string()))?
}

/// Writes `bytes` to `path` (0600) inside `dir` (0700) through a temporary
/// file, so a reader never sees half a wheel.
fn write_private(dir: &Path, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let tmp = dir.join(format!(".{}.tmp", uuid::Uuid::new_v4().simple()));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| {
            f.write_all(bytes)?;
            f.sync_all()
        })
        .and_then(|()| std::fs::rename(&tmp, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

fn remove_quietly(path: &Path) {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            warn!("could not delete {}: {e}", path.display())
        }
        _ => {}
    }
}

/// Deletes `<cache>/<id>/` and everything in it.
fn remove_cache_dir(p: &Plugins, id: &str) {
    // Ids come from the database; never let one name a path elsewhere.
    if uuid::Uuid::try_parse(id).is_err() {
        return;
    }
    let dir = p.cache_dir.join(id);
    match std::fs::remove_dir_all(&dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            warn!("could not delete {}: {e}", dir.display())
        }
        _ => {}
    }
}

/// Checks the watched repository `id` now and stores the result. On failure
/// everything the last good check found is kept and the error recorded. The
/// time is recorded too, unless GitHub did not answer: such a check is made up
/// for soon rather than after the whole interval.
pub async fn check_source(p: &Plugins, db: &Db, now_ms: i64, id: &str) -> Result<(), CheckError> {
    let prev = store::source_in(&db::lock(db), id)?.ok_or(CheckError::UnknownSource)?;
    let now_s = now_ms.div_euclid(1000);
    let result = match look(p, db, now_ms, &prev).await {
        Ok(found) => store_found(p, db, now_s, found),
        Err(e) => Err(e),
    };
    match &result {
        Ok(()) => debug_mode::step(|| format!("checked {}/{} on GitHub", prev.owner, prev.repo)),
        Err(e) => debug_mode::problem(
            || {
                format!(
                    "checking {}/{} on GitHub failed: {e}",
                    prev.owner, prev.repo
                )
            },
            "",
        ),
    }
    if let Err(CheckError::Github(GhError::Unreachable(_))) = &result {
        let delay = RETRY_S.min(p.settings.check_interval_s);
        p.retry_at(id, now_s + delay, now_s);
    } else {
        p.clear_retry(id);
    }
    if let Err(e) = &result {
        let checked_s = match e {
            CheckError::Github(GhError::RateLimited { .. } | GhError::Unreachable(_)) => None,
            _ => Some(now_s),
        };
        let saved = store::save_error_in(&db::lock(db), id, checked_s, &e.to_string());
        match saved {
            Ok(true) => {}
            // Taken off every list while it was being checked.
            Ok(false) => tidy(p, db, id, &prev.owner, &prev.repo, None),
            Err(db_err) => {
                warn!("could not record the failed check of plugin {id}: {db_err}")
            }
        }
    }
    result
}

fn store_found(p: &Plugins, db: &Db, now_s: i64, mut found: Found) -> Result<(), CheckError> {
    found.source.checked_at = Some(now_s);
    found.source.error = None;
    let s = &found.source;
    let saved = {
        let conn = db::lock(db);
        let saved = store::save_checked_in(&conn, s);
        if let (Ok(true), Some(sha)) = (&saved, &found.head)
            && let Err(e) = store::forget_old_files_in(&conn, &s.owner, &s.repo, sha)
        {
            warn!(
                "could not delete old GitHub answers for {}/{}: {e}",
                s.owner, s.repo
            );
        }
        saved
    };
    match saved {
        Ok(true) => {
            for path in &found.dropped {
                remove_quietly(path);
            }
            Ok(())
        }
        // Taken off every list while it was being checked.
        Ok(false) => {
            tidy(p, db, &s.id, &s.owner, &s.repo, found.new_file.as_deref());
            Err(CheckError::UnknownSource)
        }
        Err(e) => {
            if let Some(path) = &found.new_file {
                remove_quietly(path);
            }
            Err(e.into())
        }
    }
}

/// Refuses an add the account cannot make, before anything else happens.
fn may_add(conn: &Connection, user_id: &str, id: &str) -> Result<(), AddError> {
    if store::subscription_in(conn, user_id, id)?.is_some() {
        return Err(AddError::Already);
    }
    if store::count_for_user(conn, user_id)? >= MAX_PER_ACCOUNT {
        return Err(AddError::TooMany);
    }
    Ok(())
}

fn subscribe_now(
    conn: &Connection,
    now_s: i64,
    user_id: &str,
    id: &str,
) -> Result<Subscription, AddError> {
    store::subscribe_in(conn, now_s, user_id, id)?;
    store::subscription_in(conn, user_id, id)?
        .ok_or_else(|| AddError::Internal("the plugin was removed meanwhile".into()))
}

/// Adds the repository named by `input` (`owner/repo` or a github.com
/// address) to the account's list. A repository another account already
/// has is added without asking GitHub; a new one is checked first and
/// refused, leaving nothing behind, when that check fails. Only the latter
/// counts against the account's hourly share of GitHub requests.
pub async fn add_repo(
    p: &Plugins,
    db: &Db,
    now_ms: i64,
    user_id: &str,
    input: &str,
) -> Result<Subscription, AddError> {
    let r = repo::parse_repo(input).map_err(|_| AddError::BadRepo)?;
    let id = repo::plugin_id(&r);
    let now_s = now_ms.div_euclid(1000);
    let stored = {
        let conn = db::lock(db);
        may_add(&conn, user_id, &id)?;
        match store::source_in(&conn, &id)? {
            Some(s) if s.kind.is_some() => return subscribe_now(&conn, now_s, user_id, &id),
            other => other.is_some(),
        }
    };
    // Nothing is asked of GitHub, or counted, while its limit is used up.
    github::check_limit(p, now_ms).map_err(AddError::Github)?;
    p.spend(user_id, ADD_COST, now_ms)?;
    if stored {
        return add_unreadable(p, db, now_ms, user_id, &id).await;
    }

    let found = match look(p, db, now_ms, &Source::unchecked(&id, &r.owner, &r.repo)).await {
        Ok(found) => found,
        Err(e) => {
            tidy(p, db, &id, &r.owner, &r.repo, None);
            return Err(e.into());
        }
    };
    let mut source = found.source;
    source.checked_at = Some(now_s);
    let added = {
        let conn = db::lock(db);
        (|| -> Result<Subscription, AddError> {
            let tx = conn.unchecked_transaction()?;
            may_add(&tx, user_id, &id)?;
            // Another account may have added it meanwhile; theirs is kept.
            store::insert_in(&tx, &source, now_s)?;
            let sub = subscribe_now(&tx, now_s, user_id, &id)?;
            tx.commit()?;
            Ok(sub)
        })()
    };
    tidy(p, db, &id, &r.owner, &r.repo, found.new_file.as_deref());
    added
}

/// A stored repository whose kind this version cannot read: check it again
/// before adding it, and drop it if that fails and nobody has it.
async fn add_unreadable(
    p: &Plugins,
    db: &Db,
    now_ms: i64,
    user_id: &str,
    id: &str,
) -> Result<Subscription, AddError> {
    let checked = check_source(p, db, now_ms, id).await;
    let conn = db::lock(db);
    let readable = store::source_in(&conn, id)?.is_some_and(|s| s.kind.is_some());
    if checked.is_ok() && readable {
        let tx = conn.unchecked_transaction()?;
        may_add(&tx, user_id, id)?;
        let sub = subscribe_now(&tx, now_ms.div_euclid(1000), user_id, id)?;
        tx.commit()?;
        return Ok(sub);
    }
    let dropped = store::drop_if_unwatched_in(&conn, id)?;
    drop(conn);
    if dropped {
        remove_cache_dir(p, id);
    }
    Err(match checked {
        Err(e) => e.into(),
        Ok(()) => AddError::Unusable(UNUSABLE.into()),
    })
}

/// After an add, or a check during which the plugin was removed: deletes the
/// wheel it wrote unless the stored plugin uses it, and when no plugin is
/// stored for `id`, the stored GitHub answers about `owner/repo` and the empty
/// cache directory as well.
fn tidy(p: &Plugins, db: &Db, id: &str, owner: &str, repo: &str, new_file: Option<&Path>) {
    let conn = db::lock(db);
    let row = store::source_in(&conn, id).ok().flatten();
    if let Some(path) = new_file {
        let used = row
            .as_ref()
            .is_some_and(|s| s.built.iter().any(|b| wheel_path(p, id, b) == path));
        if !used {
            remove_quietly(path);
        }
    }
    if row.is_none() {
        if let Err(e) = store::forget_answers_in(&conn, owner, repo) {
            warn!("could not delete stored GitHub answers for {owner}/{repo}: {e}");
        }
        let _ = std::fs::remove_dir(p.cache_dir.join(id));
    }
}

/// Drops `id` with its files if no account has it. `true` when dropped.
fn drop_if_unwatched(p: &Plugins, db: &Db, id: &str) -> bool {
    let dropped = store::drop_if_unwatched_in(&db::lock(db), id);
    match dropped {
        Ok(true) => {
            remove_cache_dir(p, id);
            true
        }
        Ok(false) => false,
        Err(e) => {
            warn!("could not drop plugin {id}: {e}");
            false
        }
    }
}

/// Takes `ids` off the account's list and returns those that were not on
/// it. A repository nobody has any more is dropped with its cache files and
/// stored GitHub answers.
pub fn remove(p: &Plugins, db: &Db, user_id: &str, ids: &[String]) -> Vec<String> {
    let not_subscribed = store::unsubscribe(db, user_id, ids);
    for id in ids.iter().filter(|id| !not_subscribed.contains(id)) {
        drop_if_unwatched(p, db, id);
    }
    not_subscribed
}

/// Drops every repository no account has (for example after an account
/// was deleted). Returns how many.
fn prune(p: &Plugins, db: &Db) -> usize {
    let ids = store::unwatched_ids_in(&db::lock(db)).unwrap_or_else(|e| {
        warn!("could not list unused plugins: {e}");
        Vec::new()
    });
    ids.iter().filter(|id| drop_if_unwatched(p, db, id)).count()
}

/// One round: drops repositories nobody has, then checks the due ones one
/// after another, stopping once GitHub's request limit is reached or nearly
/// so. Returns how many checks were made.
pub async fn check_due(p: &Plugins, db: &Db, clock: &Clock) -> usize {
    prune(p, db);
    let ids = store::due_ids(db, clock().div_euclid(1000), p.settings.check_interval_s);
    let mut checked = 0;
    for id in ids {
        let now_ms = clock();
        let now_s = now_ms.div_euclid(1000);
        if github::check_limit(p, now_ms).is_err() {
            break;
        }
        if let Some(until_s) = p.round_paused_until(now_s) {
            debug!("plugin checks pause until {until_s}: few GitHub requests are left");
            break;
        }
        if p.waits_for_retry(&id, now_s) {
            continue;
        }
        match check_source(p, db, now_ms, &id).await {
            Ok(()) => checked += 1,
            Err(CheckError::UnknownSource) => {}
            Err(CheckError::Github(GhError::RateLimited { .. })) => {
                checked += 1;
                break;
            }
            Err(e) => {
                checked += 1;
                warn!("checking plugin {id} failed: {e}");
            }
        }
    }
    checked
}

/// The background task: every 10 minutes, one `check_due` round.
pub async fn run_loop(p: Arc<Plugins>, db: Db, clock: Clock) {
    run_rounds(WAKE, move || {
        let (p, db, clock) = (p.clone(), db.clone(), clock.clone());
        async move {
            check_due(&p, &db, &clock).await;
        }
    })
    .await
}

/// Runs `round()` every `every`, the first one at once. Each round is its
/// own task, so one that panics is logged and the next still runs.
async fn run_rounds<F, Fut>(every: Duration, mut round: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let context = debug_mode::current();
    let mut ticks = tokio::time::interval(every);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        if let Err(e) = tokio::spawn(debug_mode::within(context.clone(), round())).await {
            tracing::error!("a round of plugin checks failed: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PluginSettings;

    fn is_send<T: Send>(_: T) {}

    /// Handlers and the background task need futures that can move between
    /// threads, which also means no database lock is held across an await.
    #[test]
    fn futures_are_send() {
        let dir = tempfile::tempdir().unwrap();
        let settings = PluginSettings {
            check_interval_s: 86_400,
            github_token: None,
            github_api: "http://192.0.2.1:9".into(),
        };
        let p = Arc::new(Plugins::new(settings, dir.path().join("plugin-cache")).unwrap());
        let db = db::open_in_memory();
        let clock = crate::clock::system();
        // Built, never polled.
        is_send(add_repo(&p, &db, 0, "u", "mallard/pond"));
        is_send(check_source(&p, &db, 0, "id"));
        is_send(check_due(&p, &db, &clock));
        is_send(run_loop(p.clone(), db.clone(), clock.clone()));
    }

    /// A round that panics is logged and the next round still runs.
    #[tokio::test]
    async fn panicking_round_does_not_end_the_loop() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let rounds = Arc::new(AtomicUsize::new(0));
        let counted = rounds.clone();
        let task = tokio::spawn(run_rounds(Duration::from_millis(10), move || {
            let n = counted.fetch_add(1, Ordering::SeqCst);
            async move {
                if n == 0 {
                    panic!("first round fails");
                }
            }
        }));
        let waited = tokio::time::timeout(Duration::from_secs(5), async {
            while rounds.load(Ordering::SeqCst) < 3 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(!task.is_finished(), "the loop ended");
        task.abort();
        assert!(
            waited.is_ok(),
            "only {} rounds ran",
            rounds.load(Ordering::SeqCst)
        );
    }
}

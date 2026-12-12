//! Watched repositories (`plugin_sources`) and which accounts have them
//! (`plugin_subscriptions`). Times are Unix seconds.
//!
//! Each function takes the database and holds its lock only for its own
//! statements; none of them talks to GitHub. Checking a repository and
//! adding one for an account live in `check`.

use super::assets::Asset;
use super::version::is_newer;
use crate::db::{self, Db};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

/// How a plugin reaches the slicer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The latest GitHub release has a `.whl` or `.py` file.
    Release,
    /// No such release; the server builds a wheel from `pyproject.toml`.
    Source,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Release => "release",
            Kind::Source => "source",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "release" => Some(Kind::Release),
            "source" => Some(Kind::Source),
            _ => None,
        }
    }
}

/// One GitHub release or pre-release with a file OrcaSlicer can install.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredRelease {
    /// The tag without a leading `v`.
    pub version: String,
    pub tag: String,
    pub prerelease: bool,
    /// When it was published (Unix seconds, 0 when unknown).
    pub published_s: i64,
    pub notes: String,
    pub assets: Vec<Asset>,
}

/// One release's notes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangelogEntry {
    /// The tag without a leading `v`.
    pub version: String,
    pub text: String,
    /// When it was published.
    pub created_s: i64,
}

/// A wheel the server built from a source repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Built {
    pub version: String,
    /// The commit it was built from.
    pub sha: String,
    /// The wheel's own file name (`<name>-<version>-py3-none-any.whl`), for
    /// the download. On disk it is `check::wheel_path`.
    pub file: String,
}

impl Built {
    /// The file name in the plugin's cache directory:
    /// `<version>-<first 12 characters of the sha>.whl`.
    pub fn cache_name(&self) -> String {
        let sha = self.sha.get(..12).unwrap_or(&self.sha);
        format!("{}-{sha}.whl", self.version)
    }
}

/// A watched GitHub repository, shared by every account that has it.
#[derive(Debug, Clone, PartialEq)]
pub struct Source {
    /// UUID v5 of the repository (`repo::plugin_id`).
    pub id: String,
    /// As first typed; the letter case may differ from GitHub's.
    pub owner: String,
    pub repo: String,
    /// `None` only for a row this version cannot read.
    pub kind: Option<Kind>,
    /// GitHub's name of the repository.
    pub name: Option<String>,
    pub description: Option<String>,
    /// The repository owner's login.
    pub author: Option<String>,
    pub latest_version: Option<String>,
    /// Release tag, or the commit the newest built wheel came from.
    pub latest_ref: Option<String>,
    /// Files of the latest release (release kind only).
    pub assets: Vec<Asset>,
    /// Release notes, newest first (release kind only).
    pub changelog: Vec<ChangelogEntry>,
    /// The Python import name of the built wheel (source kind).
    pub import_name: Option<String>,
    /// Built wheels, newest first, at most two.
    pub built: Vec<Built>,
    /// Installable releases and pre-releases among GitHub's 30 newest,
    /// newest first (release kind only; empty until the next check for a
    /// row stored by an older version).
    pub releases: Vec<StoredRelease>,
    /// Last check GitHub answered, good or failed.
    pub checked_at: Option<i64>,
    /// Why the last check failed, also one GitHub did not answer; `None`
    /// after a good one.
    pub error: Option<String>,
}

impl Source {
    /// A repository not checked yet.
    pub(super) fn unchecked(id: &str, owner: &str, repo: &str) -> Source {
        Source {
            id: id.to_string(),
            owner: owner.to_string(),
            repo: repo.to_string(),
            kind: None,
            name: None,
            description: None,
            author: None,
            latest_version: None,
            latest_ref: None,
            assets: Vec::new(),
            changelog: Vec::new(),
            import_name: None,
            built: Vec::new(),
            releases: Vec::new(),
            checked_at: None,
            error: None,
        }
    }
}

/// A plugin in one account's list.
#[derive(Debug, Clone, PartialEq)]
pub struct Subscription {
    pub source: Source,
    /// When the account added it.
    pub added_at: i64,
    /// The version last handed to one of the account's PCs.
    pub downloaded_version: Option<String>,
    /// The account also takes pre-releases of this plugin.
    pub prereleases: bool,
    /// The version the account picked; `None` follows the newest one.
    pub chosen_version: Option<String>,
    /// The newest version (in the account's channel) when it picked: a
    /// newer one than this ends the pick.
    pub chosen_baseline: Option<String>,
}

impl Subscription {
    /// The releases the account takes: all, or without pre-releases.
    pub fn channel(&self) -> impl Iterator<Item = &StoredRelease> {
        let pre = self.prereleases;
        self.source
            .releases
            .iter()
            .filter(move |r| pre || !r.prerelease)
    }

    /// The newest version the account takes, whatever it picked.
    pub fn newest_version(&self) -> Option<String> {
        if self.source.kind == Some(Kind::Release) && !self.source.releases.is_empty() {
            return self.channel().next().map(|r| r.version.clone());
        }
        self.source.latest_version.clone()
    }

    /// The version the account's PCs are offered: the picked one, until a
    /// version newer than the newest one at the time of picking appears.
    pub fn offered_version(&self) -> Option<String> {
        let newest = self.newest_version();
        match (&self.chosen_version, &self.chosen_baseline, &newest) {
            (Some(chosen), Some(base), Some(newest)) if !is_newer(newest, base) => {
                Some(chosen.clone())
            }
            (Some(chosen), None, _) => Some(chosen.clone()),
            _ => newest,
        }
    }

    /// The stored release of `version`, when the account takes it.
    pub fn release(&self, version: &str) -> Option<&StoredRelease> {
        let found = self.source.releases.iter().find(|r| r.version == version)?;
        let picked = self.chosen_version.as_deref() == Some(version);
        (self.prereleases || !found.prerelease || picked).then_some(found)
    }
}

const COLUMNS: &str = "s.id, s.owner, s.repo, s.kind, s.name, s.description, s.author, \
     s.latest_version, s.latest_ref, s.assets, s.changelog, s.import_name, s.built, \
     s.checked_at, s.error, s.releases";
const SUB_COLUMNS: &str = "sub.added_at, sub.downloaded_version, sub.prereleases, \
     sub.chosen_version, sub.chosen_baseline";

/// JSON column to list; an empty or unreadable value is an empty list.
fn json_list<T: serde::de::DeserializeOwned>(text: Option<String>) -> Vec<T> {
    text.and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn to_json<T: Serialize>(v: &[T]) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "[]".into())
}

/// Reads the `COLUMNS` at the start of `r`.
fn source_from_row(r: &Row) -> rusqlite::Result<Source> {
    Ok(Source {
        id: r.get(0)?,
        owner: r.get(1)?,
        repo: r.get(2)?,
        kind: r
            .get::<_, Option<String>>(3)?
            .as_deref()
            .and_then(Kind::parse),
        name: r.get(4)?,
        description: r.get(5)?,
        author: r.get(6)?,
        latest_version: r.get(7)?,
        latest_ref: r.get(8)?,
        assets: json_list(r.get(9)?),
        changelog: json_list(r.get(10)?),
        import_name: r.get(11)?,
        built: json_list(r.get(12)?),
        checked_at: r.get(13)?,
        error: r.get(14)?,
        releases: json_list(r.get(15)?),
    })
}

fn subscription_from_row(r: &Row) -> rusqlite::Result<Subscription> {
    Ok(Subscription {
        source: source_from_row(r)?,
        added_at: r.get(16)?,
        downloaded_version: r.get(17)?,
        prereleases: r.get::<_, i64>(18)? != 0,
        chosen_version: r.get(19)?,
        chosen_baseline: r.get(20)?,
    })
}

pub(super) fn source_in(conn: &Connection, id: &str) -> rusqlite::Result<Option<Source>> {
    conn.query_row(
        &format!("SELECT {COLUMNS} FROM plugin_sources s WHERE s.id = ?1"),
        [id],
        source_from_row,
    )
    .optional()
}

/// The watched repository `id`.
pub fn source(db: &Db, id: &str) -> Option<Source> {
    source_in(&db::lock(db), id).ok().flatten()
}

pub(super) fn subscription_in(
    conn: &Connection,
    user_id: &str,
    id: &str,
) -> rusqlite::Result<Option<Subscription>> {
    conn.query_row(
        &format!(
            "SELECT {COLUMNS}, {SUB_COLUMNS} \
             FROM plugin_subscriptions sub JOIN plugin_sources s ON s.id = sub.source_id \
             WHERE sub.user_id = ?1 AND sub.source_id = ?2"
        ),
        params![user_id, id],
        subscription_from_row,
    )
    .optional()
}

/// The account's plugins, in the order they were added.
pub fn list_for_user(db: &Db, user_id: &str) -> Vec<Subscription> {
    let conn = db::lock(db);
    let Ok(mut stmt) = conn.prepare(&format!(
        "SELECT {COLUMNS}, {SUB_COLUMNS} \
         FROM plugin_subscriptions sub JOIN plugin_sources s ON s.id = sub.source_id \
         WHERE sub.user_id = ?1 ORDER BY sub.added_at, s.id"
    )) else {
        return Vec::new();
    };
    stmt.query_map([user_id], subscription_from_row)
        .map(|rows| rows.filter_map(Result::ok).collect())
        .unwrap_or_default()
}

pub(super) fn count_for_user(conn: &Connection, user_id: &str) -> rusqlite::Result<usize> {
    conn.query_row(
        "SELECT count(*) FROM plugin_subscriptions WHERE user_id = ?1",
        [user_id],
        |r| r.get(0),
    )
}

pub(super) fn subscribe_in(
    conn: &Connection,
    now_s: i64,
    user_id: &str,
    id: &str,
) -> rusqlite::Result<bool> {
    let known: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM plugin_sources WHERE id = ?1)",
        [id],
        |r| r.get(0),
    )?;
    if known {
        conn.execute(
            "INSERT OR IGNORE INTO plugin_subscriptions(user_id, source_id, added_at) \
             VALUES(?1, ?2, ?3)",
            params![user_id, id, now_s],
        )?;
    }
    Ok(known)
}

/// Adds the watched repository `id` to the account's list (already there is
/// fine). `false` when no repository has that id. No limit and no GitHub
/// call: this is for a plugin some account already added.
pub fn subscribe(db: &Db, now_ms: i64, user_id: &str, id: &str) -> rusqlite::Result<bool> {
    subscribe_in(&db::lock(db), now_ms.div_euclid(1000), user_id, id)
}

/// Takes `ids` off the account's list and returns those that were not on
/// it. A repository nobody has any more stays until `check::remove` or the
/// background round drops it with its files; use `check::remove` in
/// handlers.
pub fn unsubscribe(db: &Db, user_id: &str, ids: &[String]) -> Vec<String> {
    let conn = db::lock(db);
    let mut seen = std::collections::HashSet::new();
    let mut not_subscribed = Vec::new();
    for id in ids.iter().filter(|id| seen.insert(id.as_str())) {
        let removed = conn
            .execute(
                "DELETE FROM plugin_subscriptions WHERE user_id = ?1 AND source_id = ?2",
                params![user_id, id],
            )
            .unwrap_or(0);
        if removed == 0 {
            not_subscribed.push(id.clone());
        }
    }
    not_subscribed
}

/// The account's choice for plugin `id`: pre-releases or not, and a picked
/// version with the newest one at that moment (`None` for both follows the
/// newest). `false` when the account does not have the plugin.
pub fn set_choice_in(
    conn: &Connection,
    user_id: &str,
    id: &str,
    prereleases: bool,
    chosen: Option<(&str, &str)>,
) -> rusqlite::Result<bool> {
    let n = conn.execute(
        "UPDATE plugin_subscriptions SET prereleases = ?3, chosen_version = ?4, \
           chosen_baseline = ?5 WHERE user_id = ?1 AND source_id = ?2",
        params![
            user_id,
            id,
            prereleases,
            chosen.map(|c| c.0),
            chosen.map(|c| c.1)
        ],
    )?;
    Ok(n > 0)
}

/// Records that the account's PC was handed `version`.
pub fn record_download(
    db: &Db,
    now_ms: i64,
    user_id: &str,
    id: &str,
    version: &str,
) -> rusqlite::Result<()> {
    db::lock(db).execute(
        "UPDATE plugin_subscriptions SET downloaded_version = ?1, downloaded_at = ?2 \
         WHERE user_id = ?3 AND source_id = ?4",
        params![version, now_ms.div_euclid(1000), user_id, id],
    )?;
    Ok(())
}

/// How many of the account's plugins have a newer version than the one its
/// PCs last downloaded. Never-downloaded plugins do not count.
pub fn updates_count(db: &Db, user_id: &str) -> usize {
    list_for_user(db, user_id)
        .iter()
        .filter(|s| s.update_available())
        .count()
}

impl Subscription {
    /// The account's PCs were handed a version older than the one offered.
    pub fn update_available(&self) -> bool {
        match (self.offered_version(), &self.downloaded_version) {
            (Some(offered), Some(have)) => is_newer(&offered, have),
            _ => false,
        }
    }
}

/// Repositories at least one account has whose last check is `interval_s`
/// or more ago (or that were never checked), the longest-waiting first.
pub fn due_ids(db: &Db, now_s: i64, interval_s: i64) -> Vec<String> {
    let conn = db::lock(db);
    let Ok(mut stmt) = conn.prepare(
        "SELECT s.id FROM plugin_sources s \
         WHERE EXISTS(SELECT 1 FROM plugin_subscriptions sub WHERE sub.source_id = s.id) \
           AND (s.checked_at IS NULL OR s.checked_at <= ?1 - ?2) \
         ORDER BY s.checked_at IS NOT NULL, s.checked_at, s.id",
    ) else {
        return Vec::new();
    };
    stmt.query_map(params![now_s, interval_s], |r| r.get(0))
        .map(|rows| rows.filter_map(Result::ok).collect())
        .unwrap_or_default()
}

/// Stores a newly checked repository; does nothing if it is already there.
pub(super) fn insert_in(conn: &Connection, s: &Source, now_s: i64) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO plugin_sources(id, owner, repo, kind, name, description, \
           author, latest_version, latest_ref, assets, changelog, import_name, built, \
           checked_at, error, created_at, releases) \
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        params![
            s.id,
            s.owner,
            s.repo,
            s.kind.map(Kind::as_str),
            s.name.as_deref().unwrap_or(&s.repo),
            s.description,
            s.author,
            s.latest_version,
            s.latest_ref,
            to_json(&s.assets),
            to_json(&s.changelog),
            s.import_name,
            to_json(&s.built),
            s.checked_at,
            s.error,
            now_s,
            to_json(&s.releases),
        ],
    )?;
    Ok(())
}

/// Stores what a good check found. `false` when the row is gone.
pub(super) fn save_checked_in(conn: &Connection, s: &Source) -> rusqlite::Result<bool> {
    let n = conn.execute(
        "UPDATE plugin_sources SET kind = ?2, name = ?3, description = ?4, author = ?5, \
           latest_version = ?6, latest_ref = ?7, assets = ?8, changelog = ?9, \
           import_name = ?10, built = ?11, checked_at = ?12, error = ?13, releases = ?14 \
         WHERE id = ?1",
        params![
            s.id,
            s.kind.map(Kind::as_str),
            s.name.as_deref().unwrap_or(&s.repo),
            s.description,
            s.author,
            s.latest_version,
            s.latest_ref,
            to_json(&s.assets),
            to_json(&s.changelog),
            s.import_name,
            to_json(&s.built),
            s.checked_at,
            s.error,
            to_json(&s.releases),
        ],
    )?;
    Ok(n > 0)
}

/// Records why a check failed, keeping everything else, and when it was:
/// `None` when GitHub did not answer, which is not a check. `false` when the
/// row is gone.
pub(super) fn save_error_in(
    conn: &Connection,
    id: &str,
    checked_s: Option<i64>,
    error: &str,
) -> rusqlite::Result<bool> {
    let n = conn.execute(
        "UPDATE plugin_sources SET checked_at = coalesce(?2, checked_at), error = ?3 \
         WHERE id = ?1",
        params![id, checked_s, error],
    )?;
    Ok(n > 0)
}

/// Deletes the repository `id` if no account has it, with its stored
/// GitHub answers. `true` when it was deleted.
pub(super) fn drop_if_unwatched_in(conn: &Connection, id: &str) -> rusqlite::Result<bool> {
    let tx = conn.unchecked_transaction()?;
    let Some((owner, repo)) = tx
        .query_row(
            "SELECT owner, repo FROM plugin_sources s WHERE id = ?1 \
               AND NOT EXISTS(SELECT 1 FROM plugin_subscriptions WHERE source_id = s.id)",
            [id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()?
    else {
        return Ok(false);
    };
    tx.execute("DELETE FROM plugin_sources WHERE id = ?1", [id])?;
    forget_answers_in(&tx, &owner, &repo)?;
    tx.commit()?;
    Ok(true)
}

/// Repositories no account has.
pub(super) fn unwatched_ids_in(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT id FROM plugin_sources s \
         WHERE NOT EXISTS(SELECT 1 FROM plugin_subscriptions WHERE source_id = s.id)",
    )?;
    let rows = stmt.query_map([], |r| r.get(0))?;
    rows.collect()
}

/// Deletes the stored GitHub answers about `owner/repo`, whatever letter
/// case they were asked in: every URL under `/repos/<owner>/<repo>/` and
/// the repository URL itself. Compared as text, not with `LIKE`, where `_`
/// would be a wildcard.
pub(super) fn forget_answers_in(
    conn: &Connection,
    owner: &str,
    repo: &str,
) -> rusqlite::Result<usize> {
    let base = format!("/repos/{owner}/{repo}").to_ascii_lowercase();
    conn.execute(
        "DELETE FROM plugin_http_cache \
         WHERE instr(lower(url), ?1 || '/') > 0 \
            OR (length(url) >= length(?1) AND substr(lower(url), -length(?1)) = ?1)",
        [base],
    )
}

/// Deletes the stored files of `owner/repo` from commits other than `sha`:
/// each commit has its own URL, so those are not asked for again.
pub(super) fn forget_old_files_in(
    conn: &Connection,
    owner: &str,
    repo: &str,
    sha: &str,
) -> rusqlite::Result<usize> {
    let files = format!("/repos/{owner}/{repo}/contents/").to_ascii_lowercase();
    conn.execute(
        "DELETE FROM plugin_http_cache \
         WHERE instr(lower(url), ?1) > 0 AND instr(url, '?ref=') > 0 \
           AND substr(url, instr(url, '?ref=') + 5) <> ?2",
        params![files, sha],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_round_trip() {
        for k in [Kind::Release, Kind::Source] {
            assert_eq!(Kind::parse(k.as_str()), Some(k));
        }
        assert_eq!(Kind::parse("wheel"), None);
    }

    #[test]
    fn cache_name_uses_short_sha() {
        let b = Built {
            version: "1.0.0".into(),
            sha: "0123456789abcdef0123456789abcdef01234567".into(),
            file: "x-1.0.0-py3-none-any.whl".into(),
        };
        assert_eq!(b.cache_name(), "1.0.0-0123456789ab.whl");
    }

    #[test]
    fn forget_answers_matches_only_that_repo() {
        let db = db::open_in_memory();
        let conn = db::lock(&db);
        let api = "http://192.0.2.1:8080/api/v3";
        for url in [
            format!("{api}/repos/Mallard/Pond_Tools"),
            format!("{api}/repos/mallard/pond_tools/releases?per_page=10"),
            format!("{api}/repos/mallard/pond_tools/contents/pyproject.toml?ref=abc"),
            // `_` must not act as a wildcard, and a longer name is another repo.
            format!("{api}/repos/mallard/pondXtools"),
            format!("{api}/repos/mallard/pond_tools-extra/releases?per_page=10"),
            format!("{api}/repos/mallard/pond_tools-extra"),
            format!("{api}/repos/other/repos/mallard/pond_tools-x"),
            format!("{api}/repos/xmallard/pond_tools"),
            format!("{api}/repos/xmallard/pond_tools/releases?per_page=10"),
        ] {
            conn.execute(
                "INSERT INTO plugin_http_cache(url, etag, body, fetched_at) VALUES(?1, 'e', x'', 1)",
                [url],
            )
            .unwrap();
        }
        assert_eq!(
            forget_answers_in(&conn, "mallard", "POND_tools").unwrap(),
            3
        );
        let left: i64 = conn
            .query_row("SELECT count(*) FROM plugin_http_cache", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 6);
    }
}

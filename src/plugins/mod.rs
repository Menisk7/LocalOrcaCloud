//! GitHub-hosted OrcaSlicer plugins: accounts subscribe to a repository and
//! the slicer downloads what it published.

pub mod assets;
pub mod check;
pub mod files;
pub mod github;
pub mod repo;
pub mod store;
pub mod version;
pub mod wheel;

use crate::config::PluginSettings;
use anyhow::Context;
use std::collections::HashMap;
use std::fs::Permissions;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::AtomicI64;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Shortest time between two "Check now" of the same plugin.
const MANUAL_CHECK_GAP_MS: i64 = 60_000;

/// Background checks stop while GitHub allows fewer requests than this, so
/// that what a user asks for still works.
const KEPT_FOR_USERS: i64 = 15;

const HOUR_MS: i64 = 3_600_000;
/// What an account's requests may add up to within an hour, without and with
/// `LOC_GITHUB_TOKEN`: GitHub's own limit is shared by every account.
const HOURLY_BUDGET: u32 = 40;
const HOURLY_BUDGET_WITH_TOKEN: u32 = 400;
/// What each action counts for, about as many requests as it makes: adding a
/// repository the server does not know yet, "Check now", and looking up the
/// files of an older release.
pub const ADD_COST: u32 = 5;
pub const CHECK_COST: u32 = 4;
pub const OLD_VERSION_COST: u32 = 2;

/// An account asked for too much GitHub work within an hour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("GitHub allows only so many requests; try again in {minutes} minutes")]
pub struct OverBudget {
    /// Minutes, rounded up, until there is room again.
    pub minutes: i64,
}

/// What GitHub last said about its request limit.
#[derive(Debug, Clone, Copy)]
struct Quota {
    remaining: i64,
    /// Unix second from which it no longer applies.
    reset_s: i64,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Everything the plugin feature needs at run time. Present in `AppState`
/// only when `LOC_PLUGINS` is on.
pub struct Plugins {
    pub settings: PluginSettings,
    /// `<LOC_DATA>/plugin-cache`: built wheels and downloaded archives.
    pub cache_dir: PathBuf,
    /// Client for every call to GitHub.
    pub http: reqwest::Client,
    /// Unix seconds before which no request goes to GitHub, because GitHub
    /// said its request limit is used up; 0 when it never did.
    pub rate_limited_until_s: AtomicI64,
    /// Plugin id -> time (ms) of its last allowed manual check.
    manual_checks: Mutex<HashMap<String, i64>>,
    /// `None` until GitHub said how many requests are left.
    quota: Mutex<Option<Quota>>,
    /// User id -> time (ms) and cost of what it asked for in the last hour,
    /// oldest first.
    spent: Mutex<HashMap<String, Vec<(i64, u32)>>>,
    /// Plugin id -> Unix second before which the background round leaves it
    /// alone, because GitHub could not be reached.
    retry_at_s: Mutex<HashMap<String, i64>>,
    /// One wheel is built at a time: source and wheel are held in memory.
    builds: Arc<Semaphore>,
}

impl Plugins {
    /// Creates the cache directory (0700) and the GitHub client.
    pub fn new(settings: PluginSettings, cache_dir: PathBuf) -> anyhow::Result<Plugins> {
        // reqwest is built without a TLS provider; this is idempotent.
        crate::tls::install_crypto_provider();
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&cache_dir)
            .with_context(|| format!("creating {}", cache_dir.display()))?;
        // One that already existed keeps its mode until here. Some network
        // shares have no modes to change; that is no reason not to start.
        if let Err(e) = std::fs::set_permissions(&cache_dir, Permissions::from_mode(0o700)) {
            tracing::warn!("could not make {} private: {e}", cache_dir.display());
        }
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(60))
            .user_agent(concat!("LocalOrcaCloud/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("building the GitHub client")?;
        Ok(Plugins {
            settings,
            cache_dir,
            http,
            rate_limited_until_s: AtomicI64::new(0),
            manual_checks: Mutex::new(HashMap::new()),
            quota: Mutex::new(None),
            spent: Mutex::new(HashMap::new()),
            retry_at_s: Mutex::new(HashMap::new()),
            builds: Arc::new(Semaphore::new(1)),
        })
    }

    /// Whether a manual check of plugin `id` may run now: at most one per
    /// minute per plugin, across all accounts. An allowed call counts as
    /// the check. Kept in memory only.
    pub fn manual_check_allowed(&self, id: &str, now_ms: i64) -> bool {
        let mut last = lock(&self.manual_checks);
        last.retain(|_, t| now_ms - *t < MANUAL_CHECK_GAP_MS);
        if last.contains_key(id) {
            return false;
        }
        last.insert(id.to_string(), now_ms);
        true
    }

    /// Takes back an allowed manual check that was refused after all.
    pub fn forget_manual_check(&self, id: &str) {
        lock(&self.manual_checks).remove(id);
    }

    /// Counts `cost` against what the account may ask of GitHub within an
    /// hour; refused, and not counted, when that would be too much. Kept in
    /// memory only.
    pub fn spend(&self, user_id: &str, cost: u32, now_ms: i64) -> Result<(), OverBudget> {
        let budget = match self.settings.github_token {
            Some(_) => HOURLY_BUDGET_WITH_TOKEN,
            None => HOURLY_BUDGET,
        };
        let mut spent = lock(&self.spent);
        spent.retain(|_, items| {
            items.retain(|(t, _)| now_ms - *t < HOUR_MS);
            !items.is_empty()
        });
        let items = spent.entry(user_id.to_string()).or_default();
        let mut used = cost + items.iter().map(|(_, c)| c).sum::<u32>();
        if used <= budget {
            items.push((now_ms, cost));
            return Ok(());
        }
        // Room again once enough of the oldest ones are an hour old.
        let mut wait_ms = 0;
        for (t, c) in items.iter() {
            wait_ms = t + HOUR_MS - now_ms;
            used -= c;
            if used <= budget {
                break;
            }
        }
        Err(OverBudget {
            minutes: (wait_ms + 59_999).div_euclid(60_000),
        })
    }

    /// Notes how many requests GitHub says are left until `reset_s`.
    fn note_quota(&self, remaining: i64, reset_s: i64) {
        *lock(&self.quota) = Some(Quota { remaining, reset_s });
    }

    /// The Unix second until which the background round has to pause, to
    /// leave the last requests for users. `None` while there are enough, or
    /// GitHub has not said.
    fn round_paused_until(&self, now_s: i64) -> Option<i64> {
        lock(&self.quota)
            .filter(|q| q.remaining < KEPT_FOR_USERS && now_s < q.reset_s)
            .map(|q| q.reset_s)
    }

    /// Keeps the background round away from plugin `id` until `at_s`.
    fn retry_at(&self, id: &str, at_s: i64, now_s: i64) {
        let mut retry = lock(&self.retry_at_s);
        retry.retain(|_, at| now_s < *at);
        retry.insert(id.to_string(), at_s);
    }

    /// GitHub answered about plugin `id`: no delay any more.
    fn clear_retry(&self, id: &str) {
        lock(&self.retry_at_s).remove(id);
    }

    fn waits_for_retry(&self, id: &str, now_s: i64) -> bool {
        lock(&self.retry_at_s).get(id).is_some_and(|at| now_s < *at)
    }

    /// Waits for the turn to download a repository's source and build its
    /// wheel. Hold the permit until the wheel is written, also in a blocking
    /// task, which goes on when the request that started it is dropped.
    async fn build_permit(&self) -> OwnedSemaphorePermit {
        self.builds
            .clone()
            .acquire_owned()
            .await
            .expect("the semaphore is never closed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_creates_private_cache_dir() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("plugin-cache");
        let settings = PluginSettings {
            check_interval_s: 86_400,
            github_token: None,
            github_api: "https://api.github.com".into(),
        };
        let p = Plugins::new(settings.clone(), cache.clone()).unwrap();
        assert_eq!(p.settings, settings);
        assert_eq!(
            std::fs::metadata(&cache).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // Over an existing directory, it is made private again.
        std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o755)).unwrap();
        Plugins::new(settings, cache.clone()).unwrap();
        assert_eq!(
            std::fs::metadata(&cache).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn manual_check_once_a_minute_per_plugin() {
        let dir = tempfile::tempdir().unwrap();
        let settings = PluginSettings {
            check_interval_s: 86_400,
            github_token: None,
            github_api: "https://api.github.com".into(),
        };
        let p = Plugins::new(settings, dir.path().join("plugin-cache")).unwrap();
        let t = 1_700_000_000_000;
        assert!(p.manual_check_allowed("a", t));
        assert!(!p.manual_check_allowed("a", t + 59_999));
        assert!(p.manual_check_allowed("b", t + 1), "per plugin");
        assert!(p.manual_check_allowed("a", t + 60_000));
        assert!(!p.manual_check_allowed("a", t + 60_001));
    }

    #[test]
    fn hourly_budget_slides_and_forgets() {
        let dir = tempfile::tempdir().unwrap();
        let mut p = Plugins::new(
            PluginSettings {
                check_interval_s: 86_400,
                github_token: None,
                github_api: "https://api.github.com".into(),
            },
            dir.path().join("plugin-cache"),
        )
        .unwrap();
        let t = 1_700_000_000_000;
        for i in 0..10 {
            assert_eq!(p.spend("a", CHECK_COST, t + i * 60_000), Ok(()));
        }
        // 40 are used: one check is back an hour after the first, an add
        // (5) an hour after the second.
        let now = t + 9 * 60_000 + 1;
        assert_eq!(p.spend("a", 4, now), Err(OverBudget { minutes: 51 }));
        assert_eq!(p.spend("a", 5, now), Err(OverBudget { minutes: 52 }));
        assert_eq!(p.spend("b", ADD_COST, now), Ok(()), "per account");
        assert_eq!(
            p.spend("a", 4, t + HOUR_MS - 1),
            Err(OverBudget { minutes: 1 })
        );
        assert_eq!(p.spend("a", 4, t + HOUR_MS), Ok(()));
        // Accounts that asked for nothing within the hour are dropped.
        assert_eq!(p.spend("c", 1, t + 3 * HOUR_MS), Ok(()));
        assert_eq!(lock(&p.spent).len(), 1);

        p.settings.github_token = Some("t0k".into());
        for _ in 0..80 {
            assert_eq!(p.spend("a", ADD_COST, t + 3 * HOUR_MS), Ok(()));
        }
        assert!(
            p.spend("a", 1, t + 3 * HOUR_MS).is_err(),
            "400 with a token"
        );
        assert_eq!(
            OverBudget { minutes: 7 }.to_string(),
            "GitHub allows only so many requests; try again in 7 minutes"
        );
    }
}

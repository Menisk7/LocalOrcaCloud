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
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

/// Shortest time between two "Check now" of the same plugin.
const MANUAL_CHECK_GAP_MS: i64 = 60_000;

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
        })
    }

    /// Whether a manual check of plugin `id` may run now: at most one per
    /// minute per plugin, across all accounts. An allowed call counts as
    /// the check. Kept in memory only.
    pub fn manual_check_allowed(&self, id: &str, now_ms: i64) -> bool {
        let mut last = self
            .manual_checks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        last.retain(|_, t| now_ms - *t < MANUAL_CHECK_GAP_MS);
        if last.contains_key(id) {
            return false;
        }
        last.insert(id.to_string(), now_ms);
        true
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
}

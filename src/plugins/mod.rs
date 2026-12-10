//! GitHub-hosted OrcaSlicer plugins: accounts subscribe to a repository and
//! the slicer downloads what it published.

pub mod assets;
pub mod github;
pub mod repo;
pub mod version;
pub mod wheel;

use crate::config::PluginSettings;
use anyhow::Context;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::atomic::AtomicI64;
use std::time::Duration;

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
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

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
        // Creating it again over an existing directory is fine.
        Plugins::new(settings, cache).unwrap();
    }
}

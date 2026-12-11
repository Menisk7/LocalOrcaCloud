//! Short-lived links to the wheels the server built, and reading those
//! wheels back from the cache (rebuilding one whose file went missing).
//!
//! A link carries `<id>|<version>|<expires_s>` and an HMAC-SHA256 over it,
//! so the slicer can fetch the file without its access token.

use super::Plugins;
use super::check::{self, CheckError};
use super::github;
use super::repo::RepoRef;
use super::store::{Built, Source};
use super::wheel::{self, WheelError};
use crate::db::Db;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::path::Path;
use tokio::sync::OwnedSemaphorePermit;

/// Keeps these MACs apart from anything else signed with the same secret.
const DOMAIN: &[u8] = b"localorcacloud plugin-file link\n";

fn mac(secret: &[u8]) -> Hmac<Sha256> {
    let mut m =
        <Hmac<Sha256> as KeyInit>::new_from_slice(secret).expect("HMAC accepts any key length");
    m.update(DOMAIN);
    m
}

/// A link token for version `version` of plugin `id`, valid until
/// `expires_s` (Unix seconds).
pub fn link_token(secret: &[u8], id: &str, version: &str, expires_s: i64) -> String {
    let payload = format!("{id}|{version}|{expires_s}");
    let mut m = mac(secret);
    m.update(payload.as_bytes());
    format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(payload),
        URL_SAFE_NO_PAD.encode(m.finalize().into_bytes())
    )
}

/// The `(id, version)` a token names, if its signature is good and it has
/// not expired at `now_s`.
pub fn verify_token(secret: &[u8], token: &str, now_s: i64) -> Option<(String, String)> {
    let (payload, sig) = token.split_once('.')?;
    let payload = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let sig = URL_SAFE_NO_PAD.decode(sig).ok()?;
    let mut m = mac(secret);
    m.update(&payload);
    // Constant-time comparison.
    m.verify_slice(&sig).ok()?;
    let payload = String::from_utf8(payload).ok()?;
    // The id is a UUID and the expiry a number; the version may hold `|`.
    let (id, rest) = payload.split_once('|')?;
    let (version, expires_s) = rest.rsplit_once('|')?;
    let expires_s: i64 = expires_s.parse().ok()?;
    (now_s < expires_s).then(|| (id.to_string(), version.to_string()))
}

/// The bytes of wheel `b` of source plugin `s`. When its cache file is
/// missing it is built again from the commit it was built from. `None`
/// when that fails too.
pub async fn wheel_bytes(
    p: &Plugins,
    db: &Db,
    now_ms: i64,
    s: &Source,
    b: &Built,
) -> Option<Vec<u8>> {
    let path = check::wheel_path(p, &s.id, b);
    if let Some(bytes) = read_if_there(&path).await? {
        return Some(bytes);
    }
    let turn = p.build_permit().await;
    // Another request may have built it while this one waited.
    if let Some(bytes) = read_if_there(&path).await? {
        return Some(bytes);
    }
    if let Err(e) = rebuild(p, db, now_ms, turn, s, b).await {
        tracing::warn!(
            "could not rebuild version {} of plugin {}: {e}",
            b.version,
            s.id
        );
        return None;
    }
    read_if_there(&path).await?
}

/// The file at `path`: `Some(None)` when there is none, `None` (logged) when
/// it cannot be read.
async fn read_if_there(path: &Path) -> Option<Option<Vec<u8>>> {
    let file = path.to_path_buf();
    match tokio::task::spawn_blocking(move || std::fs::read(file))
        .await
        .ok()?
    {
        Ok(bytes) => Some(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(None),
        Err(e) => {
            tracing::warn!("could not read {}: {e}", path.display());
            None
        }
    }
}

/// Builds wheel `b` again from commit `b.sha` into its cache file.
async fn rebuild(
    p: &Plugins,
    db: &Db,
    now_ms: i64,
    turn: OwnedSemaphorePermit,
    s: &Source,
    b: &Built,
) -> Result<(), CheckError> {
    let r = RepoRef {
        owner: s.owner.clone(),
        repo: s.repo.clone(),
    };
    let text = github::file_at(p, db, now_ms, &r, "pyproject.toml", &b.sha)
        .await?
        .ok_or_else(|| CheckError::Unusable("pyproject.toml is gone from that commit".into()))?;
    let project = wheel::parse_pyproject(&text)
        .map_err(|e: WheelError| CheckError::Unusable(e.to_string()))?;
    let (built, _, path) = check::build(p, db, now_ms, turn, &s.id, &r, &b.sha, project).await?;
    if built.cache_name() != b.cache_name() {
        // A different version at that commit: not the file asked for.
        let _ = std::fs::remove_file(path);
        return Err(CheckError::Unusable(
            "the commit no longer builds that version".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "9e4fef00-6128-5095-8225-d8b2d4fe40e6";

    #[test]
    fn token_round_trip_and_expiry() {
        let t = link_token(b"secret", ID, "1.0.0", 1_000);
        assert_eq!(
            verify_token(b"secret", &t, 999),
            Some((ID.to_string(), "1.0.0".to_string()))
        );
        assert_eq!(verify_token(b"secret", &t, 1_000), None, "expired");
        assert_eq!(verify_token(b"other", &t, 0), None, "other secret");
    }

    #[test]
    fn token_format() {
        let t = link_token(b"secret", ID, "1.0.0", 1_000);
        let (payload, sig) = t.split_once('.').unwrap();
        assert_eq!(
            URL_SAFE_NO_PAD.decode(payload).unwrap(),
            format!("{ID}|1.0.0|1000").as_bytes()
        );
        assert_eq!(URL_SAFE_NO_PAD.decode(sig).unwrap().len(), 32);
        assert!(!t.contains(['=', '+', '/']));
    }

    #[test]
    fn version_with_bar() {
        let t = link_token(b"k", ID, "1|2", 10);
        assert_eq!(
            verify_token(b"k", &t, 0),
            Some((ID.to_string(), "1|2".to_string()))
        );
    }

    #[test]
    fn forged_tokens_refused() {
        let t = link_token(b"k", ID, "1.0.0", 10);
        let (_, sig) = t.split_once('.').unwrap();
        // Same signature on a longer expiry.
        let longer = format!(
            "{}.{sig}",
            URL_SAFE_NO_PAD.encode(format!("{ID}|1.0.0|99999"))
        );
        for bad in [longer.as_str(), "", ".", "a.b", &t[..t.len() - 1]] {
            assert_eq!(verify_token(b"k", bad, 0), None, "{bad:?}");
        }
    }
}

//! Parsing GitHub repository names and deriving the stable plugin id.

use std::fmt;
use uuid::Uuid;

/// A GitHub repository, with the case the user typed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoRef {
    pub owner: String,
    pub repo: String,
}

/// Why a repository name was refused. The text is shown to users.
#[derive(Debug, PartialEq, Eq)]
pub enum RepoError {
    Invalid,
}

impl fmt::Display for RepoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("enter a GitHub repository as owner/repo or its github.com address")
    }
}

impl std::error::Error for RepoError {}

/// `s` without `prefix`, which may be in any letter case.
fn strip_prefix_any_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let (head, rest) = s.split_at_checked(prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then_some(rest)
}

/// Accepts `owner/repo` or a github.com address and returns the pair. A
/// `?query` or `#fragment`, as copied from a browser, is ignored.
pub fn parse_repo(input: &str) -> Result<RepoRef, RepoError> {
    let input = input.split(['?', '#']).next().unwrap_or("");
    let mut rest = input.trim();
    let mut from_url = false;
    for scheme in ["https://", "http://"] {
        if let Some(r) = strip_prefix_any_case(rest, scheme) {
            rest = r;
            from_url = true;
            break;
        }
    }
    let rest_www = strip_prefix_any_case(rest, "www.").unwrap_or(rest);
    if let Some(r) = strip_prefix_any_case(rest_www, "github.com/") {
        rest = r;
        from_url = true;
    } else if from_url {
        return Err(RepoError::Invalid);
    }
    let rest = rest.trim_end_matches('/');
    let mut parts = rest.split('/');
    let (Some(owner), Some(repo)) = (parts.next(), parts.next()) else {
        return Err(RepoError::Invalid);
    };
    if !from_url && parts.next().is_some() {
        return Err(RepoError::Invalid);
    }
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    let owner_ok = !owner.is_empty()
        && owner.len() <= 39
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let repo_ok = !repo.is_empty()
        && repo.len() <= 100
        && repo != "."
        && repo != ".."
        && repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !owner_ok || !repo_ok {
        return Err(RepoError::Invalid);
    }
    Ok(RepoRef {
        owner: owner.to_string(),
        repo: repo.to_string(),
    })
}

/// Fixed forever: changing it would change every plugin id.
const NAMESPACE: Uuid = Uuid::from_u128(0x6f1c2b7e_4d1a_5c3e_9b8f_1e2d3c4b5a69);

/// The plugin id for a repository: UUID v5, the same for any letter case.
pub fn plugin_id(r: &RepoRef) -> String {
    let name = format!("github.com/{}/{}", r.owner, r.repo).to_lowercase();
    Uuid::new_v5(&NAMESPACE, name.as_bytes())
        .hyphenated()
        .to_string()
}

/// The repository's web address.
pub fn html_url(r: &RepoRef) -> String {
    format!("https://github.com/{}/{}", r.owner, r.repo)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_forms() {
        for s in [
            "persano/bamboo-network-plugin",
            "https://github.com/persano/bamboo-network-plugin",
            "https://github.com/persano/bamboo-network-plugin.git",
            "github.com/persano/bamboo-network-plugin/",
            "https://github.com/persano/bamboo-network-plugin/tree/main/docs",
            " http://www.github.com/persano/bamboo-network-plugin ",
            "https://github.com/persano/bamboo-network-plugin#readme",
            "https://github.com/persano/bamboo-network-plugin?tab=readme-ov-file",
            "https://github.com/persano/bamboo-network-plugin?tab=readme-ov-file#install",
            "https://github.com/persano/bamboo-network-plugin.git/#a/b?c",
            "HTTPS://GitHub.com/persano/bamboo-network-plugin",
            "Http://WWW.GITHUB.COM/persano/bamboo-network-plugin",
            "GitHub.com/persano/bamboo-network-plugin",
        ] {
            let r = parse_repo(s).unwrap_or_else(|e| panic!("{s}: {e}"));
            assert_eq!(r.owner, "persano", "{s}");
            assert_eq!(r.repo, "bamboo-network-plugin", "{s}");
        }
    }

    #[test]
    fn rejects_bad_input() {
        let long_owner = format!("{}/x", "a".repeat(40));
        let long_repo = format!("a/{}", "b".repeat(101));
        for s in [
            "",
            "persano",
            "https://gitlab.com/a/b",
            "a/b c",
            "#a/b",
            "a?/b",
            "https://github.com/?a/b",
            "https://github.com.example.lan/a/b",
            "ééééééé/b",
            "../x",
            long_owner.as_str(),
            long_repo.as_str(),
        ] {
            assert_eq!(parse_repo(s), Err(RepoError::Invalid), "{s:?}");
        }
        assert!(parse_repo(&format!("{}/x", "a".repeat(39))).is_ok());
        assert!(parse_repo(&format!("a/{}", "b".repeat(100))).is_ok());
    }

    #[test]
    fn plugin_id_ignores_case_and_is_v5() {
        let a = parse_repo("Persano/Bamboo-Network-Plugin").unwrap();
        let b = parse_repo("persano/bamboo-network-plugin").unwrap();
        assert_eq!(plugin_id(&a), plugin_id(&b));
        let u = Uuid::parse_str(&plugin_id(&a)).unwrap();
        assert_eq!(u.get_version_num(), 5);
        let c = parse_repo("persano/other").unwrap();
        assert_ne!(plugin_id(&a), plugin_id(&c));
        assert_eq!(plugin_id(&a), "9e4fef00-6128-5095-8225-d8b2d4fe40e6");
    }

    #[test]
    fn html_url_uses_typed_case() {
        let r = parse_repo("Persano/Bamboo").unwrap();
        assert_eq!(html_url(&r), "https://github.com/Persano/Bamboo");
    }
}

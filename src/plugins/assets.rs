//! Choosing which release file to install for the slicer's platform.

use serde::{Deserialize, Serialize};

/// A downloadable file attached to a release.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Asset {
    pub name: String,
    pub url: String,
}

/// Picks the wheel or script that fits `os` (`win`, `macosx`, `linux`) and
/// `arch` (`x86_64`, `arm64`). Returns None when nothing fits unambiguously.
pub fn pick_asset<'a>(
    assets: &'a [Asset],
    os: Option<&str>,
    arch: Option<&str>,
) -> Option<&'a Asset> {
    let candidates: Vec<&Asset> = assets
        .iter()
        .filter(|a| {
            let n = a.name.to_lowercase();
            n.ends_with(".whl") || n.ends_with(".py")
        })
        .collect();
    if candidates.len() == 1 {
        return Some(candidates[0]);
    }
    let stems: Vec<String> = candidates.iter().map(|a| stem(&a.name)).collect();
    let find = |pred: &dyn Fn(&str) -> bool| {
        candidates
            .iter()
            .zip(&stems)
            .find(|(_, s)| pred(s))
            .map(|(a, _)| *a)
    };
    let os_tokens = os
        .and_then(|o| OS_TOKENS.iter().find(|(k, _)| *k == o))
        .map(|(_, t)| *t);
    let arch_tokens = arch
        .and_then(|a| ARCH_TOKENS.iter().find(|(k, _)| *k == a))
        .map(|(_, t)| *t);
    if let Some(os_t) = os_tokens {
        if let Some(arch_t) = arch_tokens
            && let Some(hit) = find(&|s| has_any(s, os_t) && has_any(s, arch_t))
        {
            return Some(hit);
        }
        // An OS-only file must not be built for some architecture at all
        // unless it is the requested one.
        if let Some(hit) = find(&|s| {
            has_any(s, os_t)
                && !ARCH_TOKENS
                    .iter()
                    .any(|(_, t)| has_any(s, t) && arch_tokens != Some(*t))
        }) {
            return Some(hit);
        }
    }
    find(&|s| s.ends_with("-none-any"))
}

const OS_TOKENS: &[(&str, &[&str])] = &[
    (
        "win",
        &["windows", "win32", "win_amd64", "win_arm64", "win"],
    ),
    ("macosx", &["macosx", "macos", "darwin", "osx", "mac"]),
    (
        "linux",
        &[
            "manylinux",
            "manylinux1",
            "manylinux2010",
            "manylinux2014",
            "musllinux",
            "linux",
        ],
    ),
];

const ARCH_TOKENS: &[(&str, &[&str])] = &[
    ("x86_64", &["x86_64", "amd64", "x64"]),
    ("arm64", &["arm64", "aarch64"]),
];

/// File name without its extension, lower-cased.
fn stem(name: &str) -> String {
    let lower = name.to_lowercase();
    match lower.rsplit_once('.') {
        Some((s, _)) => s.to_string(),
        None => lower,
    }
}

/// True when any token appears in `stem` delimited by its ends or `_-.`.
fn has_any(stem: &str, tokens: &[&str]) -> bool {
    let is_sep = |c: char| matches!(c, '_' | '-' | '.');
    tokens.iter().any(|t| {
        stem.match_indices(t).any(|(i, _)| {
            let before = stem[..i].chars().next_back();
            let after = stem[i + t.len()..].chars().next();
            before.is_none_or(is_sep) && after.is_none_or(is_sep)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(name: &str) -> Asset {
        Asset {
            name: name.into(),
            url: format!("https://example.lan/{name}"),
        }
    }

    fn bamboo() -> Vec<Asset> {
        [
            "bamboo_network_linux_arm64.whl",
            "bamboo_network_linux_x86_64.whl",
            "bamboo_network_macosx_arm64.whl",
            "bamboo_network_macosx_x86_64.whl",
            "bamboo_network_win_arm64.whl",
            "bamboo_network_win_x86_64.whl",
            "bamboo_network_plugin.zip",
        ]
        .into_iter()
        .map(a)
        .collect()
    }

    #[test]
    fn each_platform_gets_its_file() {
        let v = bamboo();
        for (os, arch, want) in [
            ("linux", "arm64", "bamboo_network_linux_arm64.whl"),
            ("linux", "x86_64", "bamboo_network_linux_x86_64.whl"),
            ("macosx", "arm64", "bamboo_network_macosx_arm64.whl"),
            ("macosx", "x86_64", "bamboo_network_macosx_x86_64.whl"),
            ("win", "arm64", "bamboo_network_win_arm64.whl"),
            ("win", "x86_64", "bamboo_network_win_x86_64.whl"),
        ] {
            assert_eq!(pick_asset(&v, Some(os), Some(arch)).unwrap().name, want);
        }
    }

    #[test]
    fn unsupported_or_unspecified_is_none() {
        let v = bamboo();
        assert!(pick_asset(&v, Some("win"), Some("i386")).is_none());
        assert!(pick_asset(&v, None, None).is_none());
    }

    #[test]
    fn single_script_fits_everything() {
        let v = vec![a("plugin.py"), a("notes.txt")];
        assert_eq!(
            pick_asset(&v, Some("win"), Some("arm64")).unwrap().name,
            "plugin.py"
        );
        assert_eq!(pick_asset(&v, None, None).unwrap().name, "plugin.py");
    }

    #[test]
    fn universal_wheel_is_the_fallback() {
        let v = vec![
            a("foo-1.0-py3-none-any.whl"),
            a("foo-1.0-cp311-cp311-win_amd64.whl"),
        ];
        assert_eq!(
            pick_asset(&v, Some("win"), Some("x86_64")).unwrap().name,
            "foo-1.0-cp311-cp311-win_amd64.whl"
        );
        assert_eq!(
            pick_asset(&v, Some("linux"), Some("x86_64")).unwrap().name,
            "foo-1.0-py3-none-any.whl"
        );
    }

    #[test]
    fn legacy_manylinux_tags_match_linux() {
        let v = vec![
            a("foo-1.0-cp311-cp311-manylinux2014_x86_64.whl"),
            a("foo-1.0-cp311-cp311-manylinux2014_aarch64.whl"),
            a("foo-1.0-cp311-cp311-win_amd64.whl"),
        ];
        assert_eq!(
            pick_asset(&v, Some("linux"), Some("x86_64")).unwrap().name,
            "foo-1.0-cp311-cp311-manylinux2014_x86_64.whl"
        );
        assert_eq!(
            pick_asset(&v, Some("linux"), Some("arm64")).unwrap().name,
            "foo-1.0-cp311-cp311-manylinux2014_aarch64.whl"
        );
    }

    #[test]
    fn archive_only_release_is_none() {
        let v = vec![a("plugin.zip"), a("plugin.tar.gz")];
        assert!(pick_asset(&v, Some("linux"), Some("x86_64")).is_none());
    }
}

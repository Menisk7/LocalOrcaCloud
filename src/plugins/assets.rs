//! Choosing which release file to install for the slicer's platform.

use serde::{Deserialize, Serialize};

/// A downloadable file attached to a release.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Asset {
    pub name: String,
    pub url: String,
}

/// Picks the wheel or script that fits `os` (`win`, `macosx`, `linux`) and
/// `arch` (`x86_64`, `arm64`, `i386`). Returns None when nothing fits
/// unambiguously. The only file of a release fits everyone unless its name
/// says it is for another system or architecture.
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
    let stems: Vec<String> = candidates.iter().map(|a| stem(&a.name)).collect();
    // A lone script is Python source: it runs on every system, whatever its
    // name says (some authors name it after the system they built it on).
    if let [only] = &candidates[..]
        && only.name.to_lowercase().ends_with(".py")
    {
        return Some(only);
    }
    if let ([only], [s]) = (&candidates[..], &stems[..])
        && !names_other(s, OS_TOKENS, os)
        && !names_other(s, ARCH_TOKENS, arch)
    {
        return Some(only);
    }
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
        // An OS-only file must not be built for some architecture at all.
        if let Some(hit) =
            find(&|s| has_any(s, os_t) && !ARCH_TOKENS.iter().any(|(_, t)| has_any(s, t)))
        {
            return Some(hit);
        }
    }
    find(&|s| s.ends_with("-none-any"))
}

/// Names of a system or architecture as OrcaSlicer sends it, each with what
/// file names call it.
type Tokens = &'static [(&'static str, &'static [&'static str])];

const OS_TOKENS: Tokens = &[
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

/// `universal2` is a macOS file for both. `win32` is also an OS token: it is
/// the tag of 32-bit Windows wheels.
const ARCH_TOKENS: Tokens = &[
    ("x86_64", &["amd64", "x64", "universal2"]),
    ("arm64", &["arm64", "aarch64", "universal2"]),
    ("i386", &["i386", "i686", "x86", "win32"]),
];

/// File name without its extension, lower-cased and with `x86_64` written
/// `amd64`, so that it does not contain the 32-bit token `x86`.
fn stem(name: &str) -> String {
    let lower = name.to_lowercase();
    let s = match lower.rsplit_once('.') {
        Some((s, _)) => s,
        None => &lower,
    };
    s.replace("x86_64", "amd64").replace("x86-64", "amd64")
}

/// Whether `stem` names entries of `all`, none of them the `wanted` one.
/// Not knowing what is wanted is never a mismatch.
fn names_other(stem: &str, all: Tokens, wanted: Option<&str>) -> bool {
    let Some(wanted) = wanted else {
        return false;
    };
    let mut named = all.iter().filter(|(_, t)| has_any(stem, t)).peekable();
    named.peek().is_some() && !named.any(|(k, _)| *k == wanted)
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

    /// The name picked for `os`/`arch` from files with these names.
    fn pick(names: &[&str], os: &str, arch: &str) -> Option<String> {
        let v: Vec<Asset> = names.iter().map(|n| a(n)).collect();
        pick_asset(&v, Some(os), Some(arch)).map(|a| a.name.clone())
    }

    #[test]
    fn thirty_two_bit_files_are_not_for_64_bit() {
        let win32 = "foo-1.0-cp311-cp311-win32.whl";
        let any = "foo-1.0-py3-none-any.whl";
        for names in [[win32, any], [any, win32]] {
            assert_eq!(pick(&names, "win", "x86_64").as_deref(), Some(any));
            assert_eq!(pick(&names, "win", "arm64").as_deref(), Some(any));
            assert_eq!(pick(&names, "win", "i386").as_deref(), Some(win32));
            assert_eq!(pick(&names, "linux", "x86_64").as_deref(), Some(any));
        }
        let i686 = "foo-1.0-cp311-cp311-manylinux2014_i686.whl";
        let amd64 = "foo-1.0-cp311-cp311-win_amd64.whl";
        assert_eq!(pick(&[i686, amd64], "linux", "x86_64"), None);
        assert_eq!(pick(&[i686, amd64], "linux", "i386").as_deref(), Some(i686));
        for (x86, x64) in [
            ("foo_windows_x86.whl", "foo_windows_x86_64.whl"),
            ("foo-win-i386.whl", "foo-win-x64.whl"),
            ("foo-linux-x86.whl", "foo-linux-x86-64.whl"),
        ] {
            let os = if x86.contains("linux") {
                "linux"
            } else {
                "win"
            };
            for names in [[x86, x64], [x64, x86]] {
                assert_eq!(pick(&names, os, "x86_64").as_deref(), Some(x64));
                assert_eq!(pick(&names, os, "i386").as_deref(), Some(x86));
            }
        }
    }

    #[test]
    fn single_file_for_another_platform_is_not_served() {
        let win = ["x-1.0-cp311-cp311-win_amd64.whl"];
        assert_eq!(pick(&win, "win", "x86_64").as_deref(), Some(win[0]));
        for (os, arch) in [
            ("linux", "x86_64"),
            ("macosx", "x86_64"),
            ("win", "arm64"),
            ("win", "i386"),
        ] {
            assert_eq!(pick(&win, os, arch), None, "{os}/{arch}");
        }
        // Only an architecture, or only a system, in the name.
        assert_eq!(pick(&["x_arm64.whl"], "linux", "x86_64"), None);
        assert!(pick(&["x_arm64.whl"], "linux", "arm64").is_some());
        assert_eq!(pick(&["x_linux.whl"], "win", "x86_64"), None);
        assert!(pick(&["x_linux.whl"], "linux", "arm64").is_some());
        // A name without either, and a wheel tagged for every platform, fit
        // everyone, also when the plugin's own name mentions a system.
        for name in ["plugin.py", "x-1.0.whl", "mac_tools-1.0-py3-none-any.whl"] {
            assert_eq!(pick(&[name], "win", "arm64").as_deref(), Some(name));
        }
        // Not knowing the platform keeps the only file.
        assert!(pick_asset(&[a(win[0])], None, None).is_some());
    }

    #[test]
    fn lone_script_named_for_one_system_fits_every_system() {
        let py = "spoolman_plugin_win_x86_64.py";
        for (os, arch) in [("macosx", "arm64"), ("linux", "x86_64"), ("win", "x86_64")] {
            assert_eq!(pick(&[py], os, arch).as_deref(), Some(py), "{os}/{arch}");
        }
        // Next to other scripts the names still decide.
        let mac = "tool_macos.py";
        assert_eq!(pick(&[py, mac], "macosx", "arm64").as_deref(), Some(mac));
        assert_eq!(pick(&[py, mac], "linux", "x86_64"), None);
    }

    #[test]
    fn universal2_is_both_mac_architectures() {
        let mac = "foo-1.0-cp311-cp311-macosx_10_9_universal2.whl";
        let win = "foo-1.0-cp311-cp311-win_amd64.whl";
        for names in [vec![mac, win], vec![mac]] {
            for arch in ["arm64", "x86_64"] {
                assert_eq!(pick(&names, "macosx", arch).as_deref(), Some(mac));
            }
            assert_eq!(pick(&names, "linux", "x86_64"), None);
        }
    }

    #[test]
    fn upper_case_names() {
        let v = [
            "FOO-1.0-CP311-CP311-WIN_AMD64.WHL",
            "Foo-1.0-cp311-cp311-Linux_x86_64.WHL",
        ];
        assert_eq!(pick(&v, "win", "x86_64").as_deref(), Some(v[0]));
        assert_eq!(pick(&v, "linux", "x86_64").as_deref(), Some(v[1]));
        assert_eq!(pick(&v[..1], "win", "x86_64").as_deref(), Some(v[0]));
    }
}

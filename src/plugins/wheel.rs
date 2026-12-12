//! Builds a pure-Python wheel (PEP 427) from a GitHub source tarball, for
//! plugin repositories that publish no release assets.

use super::version::strip_v;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::Component;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Upper bound on uncompressed bytes read from the archive.
const MAX_UNCOMPRESSED: u64 = 50 * 1024 * 1024;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WheelError {
    #[error("pyproject.toml has no [project] name")]
    NoProject,
    #[error("the version in pyproject.toml is not written out (dynamic)")]
    DynamicVersion,
    #[error("no Python package matching the project name was found")]
    NoPackage,
    #[error("this plugin contains code that needs compiling")]
    NeedsCompiling,
    #[error("the source download is larger than 50 MB")]
    TooLarge,
    #[error("the source download could not be read")]
    BadArchive,
    #[error("pyproject.toml has an unusable {0}")]
    BadMetadata(String),
    #[error(
        "pyproject.toml asks setuptools to find packages automatically, which is not supported; list them in [tool.setuptools] packages"
    )]
    UnsupportedLayout,
    #[error("the plugin has a file name that cannot be packaged")]
    BadFileName,
    #[error("the package {0:?} listed in pyproject.toml was not found in the repository")]
    MissingPackage(String),
}

/// The parts of `pyproject.toml` the wheel needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    pub name: String,
    pub version: String,
    pub summary: Option<String>,
    pub requires_python: Option<String>,
    pub dependencies: Vec<String>,
    /// `[tool.setuptools] packages`, when it is a plain list.
    pub packages: Option<Vec<String>>,
}

pub struct BuiltWheel {
    pub file_name: String,
    pub bytes: Vec<u8>,
    pub import_name: String,
}

/// PEP 503/427 style: runs of `-`, `_`, `.` become `_`, lower-cased.
pub fn normalize_dist_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut in_sep = false;
    for c in name.chars() {
        if matches!(c, '-' | '_' | '.') {
            if !in_sep {
                out.push('_');
            }
            in_sep = true;
        } else {
            in_sep = false;
            out.extend(c.to_lowercase());
        }
    }
    out
}

pub fn parse_pyproject(text: &str) -> Result<Project, WheelError> {
    let doc: toml::Table = text.parse().map_err(|_| WheelError::NoProject)?;
    let project = doc
        .get("project")
        .and_then(|v| v.as_table())
        .ok_or(WheelError::NoProject)?;
    let name = project
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or(WheelError::NoProject)?
        .trim()
        .to_string();
    let bad = |why: &str| WheelError::BadMetadata(why.to_string());
    if !name.starts_with(|c: char| c.is_ascii_alphanumeric())
        || !name.ends_with(|c: char| c.is_ascii_alphanumeric())
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(bad(
            "name: only letters, digits, '.', '_' and '-' are allowed",
        ));
    }
    let version = project
        .get("version")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or(WheelError::DynamicVersion)?;
    // Versions are compared and asked for without the `v`, as release tags are.
    let version = strip_v(version.trim()).to_string();
    if version.len() > 64
        || !version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '!'))
    {
        return Err(bad("version: not a plain version number"));
    }
    if doc
        .get("tool")
        .and_then(|t| t.get("setuptools"))
        .and_then(|s| s.get("packages"))
        .is_some_and(|p| p.is_table())
    {
        return Err(WheelError::UnsupportedLayout);
    }
    let str_list = |v: Option<&toml::Value>| -> Option<Vec<String>> {
        v.and_then(|v| v.as_array()).map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
    };
    let clean = |s: &str| s.len() <= 200 && !s.chars().any(char::is_control);
    let requires_python = project
        .get("requires-python")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    if requires_python.as_deref().is_some_and(|s| !clean(s)) {
        return Err(bad("requires-python: control characters or too long"));
    }
    let dependencies = str_list(project.get("dependencies")).unwrap_or_default();
    if dependencies.iter().any(|d| !clean(d)) {
        return Err(bad("dependencies: control characters or too long"));
    }
    Ok(Project {
        name,
        version,
        summary: project
            .get("description")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        requires_python,
        dependencies,
        packages: str_list(
            doc.get("tool")
                .and_then(|t| t.get("setuptools"))
                .and_then(|s| s.get("packages")),
        ),
    })
}

/// Reader that fails once more than `MAX_UNCOMPRESSED` bytes were produced.
struct Limited<R> {
    inner: R,
    seen: u64,
    tripped: Arc<AtomicBool>,
}

impl<R: Read> Read for Limited<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.seen += n as u64;
        if self.seen > MAX_UNCOMPRESSED {
            self.tripped.store(true, Ordering::Relaxed);
            return Err(std::io::Error::other("archive too large"));
        }
        Ok(n)
    }
}

/// Where a file of the archive sits relative to the candidate packages.
struct Wanted {
    /// Wheel path of the file.
    wheel_path: String,
    /// Found under `src/` rather than at the archive root.
    in_src: bool,
}

/// Matches a path (top directory already removed) against the package list.
fn match_path(rel: &str, names: &[String]) -> Option<Wanted> {
    let candidates = [
        Some((false, rel)),
        rel.strip_prefix("src/").map(|t| (true, t)),
    ];
    for (in_src, tail) in candidates.into_iter().flatten() {
        for n in names {
            let hit = tail == format!("{n}.py")
                || tail
                    .strip_prefix(n.as_str())
                    .is_some_and(|r| r.starts_with('/') && r.len() > 1);
            if hit {
                return Some(Wanted {
                    wheel_path: tail.to_string(),
                    in_src,
                });
            }
        }
    }
    None
}

fn is_compiled(path: &str) -> bool {
    let ext = path.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    matches!(
        ext,
        "c" | "cc" | "cpp" | "cxx" | "pyx" | "so" | "dylib" | "pyd"
    )
}

pub fn build_wheel(project: &Project, tarball_gz: &[u8]) -> Result<BuiltWheel, WheelError> {
    // Candidate top-level package or module names.
    let names: Vec<String> = match &project.packages {
        Some(p) if !p.is_empty() => {
            let mut v: Vec<String> = p
                .iter()
                .map(|s| s.split('.').next().unwrap_or("").to_string())
                .filter(|s| !s.is_empty())
                .collect();
            v.sort();
            v.dedup();
            v
        }
        _ => vec![normalize_dist_name(&project.name)],
    };

    let tripped = Arc::new(AtomicBool::new(false));
    let limited = Limited {
        inner: flate2::read::GzDecoder::new(tarball_gz),
        seen: 0,
        tripped: tripped.clone(),
    };
    let mut archive = tar::Archive::new(limited);
    let err = |e: std::io::Error| {
        let _ = e;
        if tripped.load(Ordering::Relaxed) {
            WheelError::TooLarge
        } else {
            WheelError::BadArchive
        }
    };

    // (in_src, wheel path) -> content
    let mut found: BTreeMap<(bool, String), Vec<u8>> = BTreeMap::new();
    for entry in archive.entries().map_err(err)? {
        let mut entry = entry.map_err(err)?;
        let kind = entry.header().entry_type();
        if kind.is_pax_global_extensions() || kind.is_pax_local_extensions() || kind.is_dir() {
            continue;
        }
        let path = entry.path().map_err(err)?.into_owned();
        if path.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        }) {
            return Err(WheelError::BadArchive);
        }
        let parts: Vec<String> = path
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect();
        if parts.len() < 2 {
            continue;
        }
        let rel = parts[1..].join("/");
        if rel == "setup.py" && kind.is_file() {
            let mut text = Vec::new();
            entry.read_to_end(&mut text).map_err(err)?;
            if String::from_utf8_lossy(&text).contains("ext_modules") {
                return Err(WheelError::NeedsCompiling);
            }
            continue;
        }
        let Some(wanted) = match_path(&rel, &names) else {
            continue;
        };
        if kind.is_symlink() || kind.is_hard_link() {
            return Err(WheelError::BadArchive);
        }
        if !kind.is_file() {
            continue;
        }
        if wanted.wheel_path.split('/').any(|c| c == "__pycache__")
            || wanted.wheel_path.ends_with(".pyc")
        {
            continue;
        }
        let mut data = Vec::with_capacity(entry.size().min(1 << 20) as usize);
        entry.read_to_end(&mut data).map_err(err)?;
        found.insert((wanted.in_src, wanted.wheel_path), data);
    }

    // Per name: a package directory counts only with an `__init__.py`; a
    // single-file module counts as is. The archive root wins over `src/`.
    let mut tops: BTreeMap<&str, bool> = BTreeMap::new();
    for n in &names {
        let init = format!("{n}/__init__.py");
        let module = format!("{n}.py");
        if let Some(in_src) = [false, true].into_iter().find(|s| {
            found.contains_key(&(*s, init.clone())) || found.contains_key(&(*s, module.clone()))
        }) {
            tops.insert(n, in_src);
        }
    }
    // Every listed package must be there, a nested one with at least a file:
    // a wheel without it would only fail on the PC.
    let is_there = |package: &str| {
        let top = package.split('.').next().unwrap_or("");
        let Some(&in_src) = tops.get(top) else {
            return false;
        };
        let dir = format!("{}/", package.replace('.', "/"));
        top == package
            || found
                .keys()
                .any(|(s, path)| *s == in_src && path.starts_with(&dir))
    };
    if let Some(missing) = project.packages.iter().flatten().find(|p| !is_there(p)) {
        return Err(WheelError::MissingPackage(
            missing.chars().take(100).collect(),
        ));
    }
    let mut files: BTreeMap<String, Vec<u8>> = found
        .into_iter()
        .filter(|((in_src, path), _)| {
            let first = path.split('/').next().unwrap_or(path);
            tops.get(first.strip_suffix(".py").unwrap_or(first)) == Some(in_src)
        })
        .map(|((_, path), data)| (path, data))
        .collect();
    if files.is_empty() {
        return Err(WheelError::NoPackage);
    }
    // RECORD is comma-separated with one file per line.
    if files
        .keys()
        .any(|p| p.contains([',', '"']) || p.chars().any(char::is_control))
    {
        return Err(WheelError::BadFileName);
    }
    if files.keys().any(|p| is_compiled(p)) {
        return Err(WheelError::NeedsCompiling);
    }
    let normalized = normalize_dist_name(&project.name);
    let import_name = if tops.contains_key(normalized.as_str()) {
        normalized.clone()
    } else {
        tops.keys().next().map_or("", |n| *n).to_string()
    };

    let dist_info = format!("{normalized}-{}.dist-info", project.version);
    files.insert(
        format!("{dist_info}/METADATA"),
        metadata(project).into_bytes(),
    );
    files.insert(format!("{dist_info}/WHEEL"), WHEEL.as_bytes().to_vec());

    // RECORD lists everything else, then itself.
    let mut record = String::new();
    for (path, data) in &files {
        let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(data));
        record.push_str(&format!("{path},sha256={digest},{}\n", data.len()));
    }
    record.push_str(&format!("{dist_info}/RECORD,,\n"));
    files.insert(format!("{dist_info}/RECORD"), record.into_bytes());

    // Dist-info last, RECORD very last; everything else sorted.
    let record_path = format!("{dist_info}/RECORD");
    let mut order: Vec<&String> = files
        .keys()
        .filter(|p| !p.starts_with(&format!("{dist_info}/")))
        .collect();
    order.extend(
        files
            .keys()
            .filter(|p| p.starts_with(&format!("{dist_info}/")) && **p != record_path),
    );
    order.push(&record_path);

    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(0o644);
    for path in order {
        zip.start_file(path.as_str(), opts)
            .map_err(|_| WheelError::BadArchive)?;
        zip.write_all(&files[path])
            .map_err(|_| WheelError::BadArchive)?;
    }
    let bytes = zip
        .finish()
        .map_err(|_| WheelError::BadArchive)?
        .into_inner();

    Ok(BuiltWheel {
        file_name: format!("{normalized}-{}-py3-none-any.whl", project.version),
        bytes,
        import_name,
    })
}

const WHEEL: &str =
    "Wheel-Version: 1.0\nGenerator: localorcacloud\nRoot-Is-Purelib: true\nTag: py3-none-any\n";

fn metadata(p: &Project) -> String {
    let mut m = format!(
        "Metadata-Version: 2.1\nName: {}\nVersion: {}\n",
        p.name, p.version
    );
    if let Some(s) = &p.summary {
        let one_line = s.split_whitespace().collect::<Vec<_>>().join(" ");
        if !one_line.is_empty() {
            m.push_str(&format!("Summary: {one_line}\n"));
        }
    }
    if let Some(r) = &p.requires_python {
        m.push_str(&format!("Requires-Python: {r}\n"));
    }
    for d in &p.dependencies {
        m.push_str(&format!("Requires-Dist: {d}\n"));
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    const SPOOLMAN: &str = r#"[build-system]
requires = ["setuptools>=61.0"]
build-backend = "setuptools.build_meta"

[project]
name = "orcaslicer_plugin_spoolman"
version = "1.0.0"
description = "Spoolman integration"
requires-python = ">=3.7"
dependencies = ["requests"]

[tool.setuptools]
packages = ["orcaslicer_plugin_spoolman"]
"#;

    fn project(name: &str) -> Project {
        Project {
            name: name.into(),
            version: "1.0.0".into(),
            summary: None,
            requires_python: None,
            dependencies: vec![],
            packages: None,
        }
    }

    /// Builds a tarball; each item is (path, kind) where kind is a file body,
    /// a symlink target, or a large zero file of the given size.
    enum Item<'a> {
        File(&'a [u8]),
        Link(&'a str),
        Zeros(u64),
    }

    fn tarball(items: &[(&str, Item)]) -> Vec<u8> {
        let gz = GzEncoder::new(Vec::new(), Compression::fast());
        let mut b = tar::Builder::new(gz);
        for (path, item) in items {
            let mut h = tar::Header::new_gnu();
            match item {
                Item::File(d) => {
                    h.set_size(d.len() as u64);
                    h.set_mode(0o644);
                    // set_path rejects `..`, so write the raw name field.
                    h.as_old_mut().name[..path.len()].copy_from_slice(path.as_bytes());
                    h.set_cksum();
                    b.append(&h, *d).unwrap();
                }
                Item::Link(t) => {
                    h.set_entry_type(tar::EntryType::Symlink);
                    h.set_size(0);
                    h.set_path(path).unwrap();
                    h.set_link_name(t).unwrap();
                    h.set_cksum();
                    b.append(&h, std::io::empty()).unwrap();
                }
                Item::Zeros(n) => {
                    h.set_size(*n);
                    h.set_mode(0o644);
                    h.set_path(path).unwrap();
                    h.set_cksum();
                    b.append(&h, std::io::repeat(0).take(*n)).unwrap();
                }
            }
        }
        b.into_inner().unwrap().finish().unwrap()
    }

    fn zip_names(bytes: &[u8]) -> Vec<String> {
        let z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
        z.file_names().map(|n| n.unwrap().into_owned()).collect()
    }

    fn zip_read(bytes: &[u8], name: &str) -> String {
        let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
        let mut s = String::new();
        z.by_name(name).unwrap().read_to_string(&mut s).unwrap();
        s
    }

    #[test]
    fn parses_spoolman_pyproject() {
        let p = parse_pyproject(SPOOLMAN).unwrap();
        assert_eq!(p.name, "orcaslicer_plugin_spoolman");
        assert_eq!(p.version, "1.0.0");
        assert_eq!(p.summary.as_deref(), Some("Spoolman integration"));
        assert_eq!(p.requires_python.as_deref(), Some(">=3.7"));
        assert_eq!(p.dependencies, vec!["requests".to_string()]);
        assert_eq!(
            p.packages,
            Some(vec!["orcaslicer_plugin_spoolman".to_string()])
        );
    }

    #[test]
    fn dynamic_version_refused() {
        let t = "[project]\nname = \"x\"\ndynamic = [\"version\"]\n";
        assert_eq!(parse_pyproject(t), Err(WheelError::DynamicVersion));
        assert_eq!(
            parse_pyproject("[tool.x]\na = 1\n"),
            Err(WheelError::NoProject)
        );
    }

    #[test]
    fn builds_spoolman_like_wheel() {
        let top = "zaosoula-orcaslicer-plugin-spoolman-f587c6d";
        let init = b"print('hi')\n";
        let tgz = tarball(&[
            (
                &format!("{top}/pyproject.toml"),
                Item::File(SPOOLMAN.as_bytes()),
            ),
            (&format!("{top}/README.md"), Item::File(b"readme")),
            (
                &format!("{top}/orcaslicer_plugin_spoolman/__init__.py"),
                Item::File(init),
            ),
            (
                &format!("{top}/orcaslicer_plugin_spoolman/__pycache__/x.pyc"),
                Item::File(b"\0"),
            ),
            (&format!("{top}/docs/a.png"), Item::File(b"png")),
        ]);
        let p = parse_pyproject(SPOOLMAN).unwrap();
        let w = build_wheel(&p, &tgz).unwrap();
        assert_eq!(
            w.file_name,
            "orcaslicer_plugin_spoolman-1.0.0-py3-none-any.whl"
        );
        assert_eq!(w.import_name, "orcaslicer_plugin_spoolman");
        let di = "orcaslicer_plugin_spoolman-1.0.0.dist-info";
        let mut names = zip_names(&w.bytes);
        names.sort();
        let mut want = vec![
            "orcaslicer_plugin_spoolman/__init__.py".to_string(),
            format!("{di}/METADATA"),
            format!("{di}/RECORD"),
            format!("{di}/WHEEL"),
        ];
        want.sort();
        assert_eq!(names, want);

        let md = zip_read(&w.bytes, &format!("{di}/METADATA"));
        for l in [
            "Metadata-Version: 2.1",
            "Name: orcaslicer_plugin_spoolman",
            "Version: 1.0.0",
            "Requires-Python: >=3.7",
            "Requires-Dist: requests",
        ] {
            assert!(md.lines().any(|x| x == l), "missing {l}: {md}");
        }
        let wh = zip_read(&w.bytes, &format!("{di}/WHEEL"));
        for l in [
            "Wheel-Version: 1.0",
            "Root-Is-Purelib: true",
            "Tag: py3-none-any",
        ] {
            assert!(wh.lines().any(|x| x == l), "missing {l}");
        }
        let rec = zip_read(&w.bytes, &format!("{di}/RECORD"));
        let hash = URL_SAFE_NO_PAD.encode(Sha256::digest(init));
        assert!(rec.contains(&format!(
            "orcaslicer_plugin_spoolman/__init__.py,sha256={hash},{}\n",
            init.len()
        )));
        assert!(rec.contains(&format!("{di}/METADATA,sha256=")));
        assert!(rec.contains(&format!("{di}/WHEEL,sha256=")));
        assert!(rec.ends_with(&format!("{di}/RECORD,,\n")));
        assert_eq!(rec.lines().count(), 4);
    }

    #[test]
    fn finds_package_without_setuptools_table() {
        let p = project("my-plugin");
        let w = build_wheel(
            &p,
            &tarball(&[("t/my_plugin/__init__.py", Item::File(b"a"))]),
        )
        .unwrap();
        assert!(zip_names(&w.bytes).contains(&"my_plugin/__init__.py".to_string()));
        assert_eq!(w.import_name, "my_plugin");

        let w = build_wheel(
            &p,
            &tarball(&[
                ("t/src/my_plugin/__init__.py", Item::File(b"a")),
                ("t/src/my_plugin/sub/m.py", Item::File(b"b")),
            ]),
        )
        .unwrap();
        let names = zip_names(&w.bytes);
        assert!(names.contains(&"my_plugin/__init__.py".to_string()));
        assert!(names.contains(&"my_plugin/sub/m.py".to_string()));

        let w = build_wheel(&p, &tarball(&[("t/my_plugin.py", Item::File(b"a"))])).unwrap();
        assert!(zip_names(&w.bytes).contains(&"my_plugin.py".to_string()));
        assert_eq!(w.import_name, "my_plugin");
    }

    #[test]
    fn refuses() {
        let p = project("my-plugin");
        for bad in ["t/my_plugin/a.c", "t/my_plugin/a.pyx", "t/my_plugin/a.so"] {
            let tgz = tarball(&[
                ("t/my_plugin/__init__.py", Item::File(b"a")),
                (bad, Item::File(b"x")),
            ]);
            assert_eq!(
                build_wheel(&p, &tgz).err(),
                Some(WheelError::NeedsCompiling),
                "{bad}"
            );
        }
        let tgz = tarball(&[("t/other/__init__.py", Item::File(b"a"))]);
        assert_eq!(build_wheel(&p, &tgz).err(), Some(WheelError::NoPackage));

        for bad in ["top/../../etc/passwd", "/etc/passwd"] {
            let tgz = tarball(&[
                (bad, Item::File(b"x")),
                ("t/my_plugin/__init__.py", Item::File(b"a")),
            ]);
            assert_eq!(
                build_wheel(&p, &tgz).err(),
                Some(WheelError::BadArchive),
                "{bad}"
            );
        }
        let tgz = tarball(&[
            ("t/my_plugin/__init__.py", Item::File(b"a")),
            ("t/my_plugin/link.py", Item::Link("/etc/passwd")),
        ]);
        assert_eq!(build_wheel(&p, &tgz).err(), Some(WheelError::BadArchive));

        assert_eq!(
            build_wheel(&p, b"not gzip").err(),
            Some(WheelError::BadArchive)
        );

        // 51 MB of zeros compresses to almost nothing; the limit applies to
        // what is read, and trips while streaming.
        let tgz = tarball(&[
            ("t/my_plugin/__init__.py", Item::File(b"a")),
            ("t/docs/big.bin", Item::Zeros(51 * 1024 * 1024)),
        ]);
        assert!(tgz.len() < 1024 * 1024);
        assert_eq!(build_wheel(&p, &tgz).err(), Some(WheelError::TooLarge));
    }

    fn bad_meta(r: Result<Project, WheelError>) -> bool {
        matches!(r, Err(WheelError::BadMetadata(_)))
    }

    #[test]
    fn rejects_unsafe_metadata() {
        let mk = |name: &str, version: &str, extra: &str| {
            format!("[project]\nname = {name}\nversion = {version}\n{extra}\n")
        };
        assert!(bad_meta(parse_pyproject(&mk("\"x\"", "\"../../x\"", ""))));
        assert!(bad_meta(parse_pyproject(&mk("\"a/b\"", "\"1.0\"", ""))));
        assert!(bad_meta(parse_pyproject(&mk("\"x\"", "\"1.0-beta\"", ""))));
        assert!(bad_meta(parse_pyproject(&mk(
            "\"x\"",
            "\"1.0\"",
            "dependencies = [\"requests\\nX-Evil: 1\"]"
        ))));
        assert!(bad_meta(parse_pyproject(&mk(
            "\"x\"",
            "\"1.0\"",
            "requires-python = \">=3\\r\\nX: 1\""
        ))));
        assert!(parse_pyproject(&mk("\"x-y.z\"", "\"1.0.post1+local\"", "")).is_ok());
    }

    #[test]
    fn refuses_automatic_package_discovery() {
        let t = "[project]\nname = \"x\"\nversion = \"1.0\"\n[tool.setuptools.packages.find]\nwhere = [\"src\"]\n";
        assert_eq!(parse_pyproject(t), Err(WheelError::UnsupportedLayout));
    }

    #[test]
    fn refuses_more_compiled_code() {
        let p = project("my-plugin");
        let tgz = tarball(&[
            ("t/my_plugin/__init__.py", Item::File(b"a")),
            ("t/my_plugin/a.dylib", Item::File(b"x")),
        ]);
        assert_eq!(
            build_wheel(&p, &tgz).err(),
            Some(WheelError::NeedsCompiling)
        );
        let tgz = tarball(&[
            ("t/my_plugin/__init__.py", Item::File(b"a")),
            (
                "t/setup.py",
                Item::File(b"setup(ext_modules=[Extension('a', ['a.c'])])"),
            ),
        ]);
        assert_eq!(
            build_wheel(&p, &tgz).err(),
            Some(WheelError::NeedsCompiling)
        );
    }

    #[test]
    fn package_dir_needs_init() {
        let p = project("my-plugin");
        let tgz = tarball(&[("t/my_plugin/README.md", Item::File(b"docs"))]);
        assert_eq!(build_wheel(&p, &tgz).err(), Some(WheelError::NoPackage));
    }

    #[test]
    fn leading_v_is_not_part_of_the_version() {
        let version = |v: &str| {
            parse_pyproject(&format!("[project]\nname = \"x\"\nversion = \"{v}\"\n"))
                .map(|p| p.version)
        };
        assert_eq!(version("v1.0.0").as_deref(), Ok("1.0.0"));
        assert_eq!(version(" V2.1 ").as_deref(), Ok("2.1"));
        assert_eq!(version("1.0.0").as_deref(), Ok("1.0.0"));
    }

    #[test]
    fn refuses_unsafe_file_names() {
        let p = project("my-plugin");
        for bad in [
            "a,b.py",
            "a\"b.py",
            "a\nb.py",
            "a\rb.py",
            "a\u{7f}b.py",
            "a,b/c.py",
        ] {
            let path = format!("t/my_plugin/{bad}");
            let tgz = tarball(&[
                ("t/my_plugin/__init__.py", Item::File(b"a")),
                (&path, Item::File(b"x")),
            ]);
            assert_eq!(
                build_wheel(&p, &tgz)
                    .err()
                    .map(|e| e.to_string())
                    .as_deref(),
                Some("the plugin has a file name that cannot be packaged"),
                "{bad:?}"
            );
        }
        // Files that are not packaged may be named anything.
        let tgz = tarball(&[
            ("t/my_plugin/__init__.py", Item::File(b"a")),
            ("t/docs/a,b.md", Item::File(b"x")),
        ]);
        assert!(build_wheel(&p, &tgz).is_ok());
    }

    #[test]
    fn refuses_when_a_listed_package_is_missing() {
        let mut p = project("my-plugin");
        let files = [
            ("t/my_plugin/__init__.py", Item::File(b"a")),
            ("t/src/helpers/__init__.py", Item::File(b"b")),
            ("t/src/helpers/deep/m.py", Item::File(b"c")),
        ];
        let tgz = tarball(&files);
        let build = |packages: &[&str]| {
            p.packages = Some(packages.iter().map(|s| s.to_string()).collect());
            build_wheel(&p, &tgz).map(|w| zip_names(&w.bytes).len())
        };
        let mut build = build;
        assert_eq!(build(&["my_plugin", "helpers", "helpers.deep"]), Ok(6));
        for (packages, missing) in [
            (vec!["my_plugin", "extra"], "extra"),
            (vec!["my_plugin", "my_plugin.gone"], "my_plugin.gone"),
            (vec!["nowhere"], "nowhere"),
        ] {
            assert_eq!(
                build(&packages).err().map(|e| e.to_string()),
                Some(format!(
                    "the package {missing:?} listed in pyproject.toml was not found in the repository"
                ))
            );
        }
    }
}

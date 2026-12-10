//! Version comparison that mirrors what OrcaSlicer does with plugin versions.

/// Drops a leading `v` or `V` when a digit follows it.
pub fn strip_v(tag: &str) -> &str {
    match tag.strip_prefix(['v', 'V']) {
        Some(rest) if rest.starts_with(|c: char| c.is_ascii_digit()) => rest,
        _ => tag,
    }
}

/// A parsed `MAJOR[.MINOR[.PATCH]][-PRE][+BUILD]` version.
struct Semver<'a> {
    core: [u64; 3],
    pre: Vec<&'a str>,
}

fn parse(v: &str) -> Option<Semver<'_>> {
    let v = v.split('+').next()?;
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    let mut nums = [0u64; 3];
    for (count, part) in core.split('.').enumerate() {
        if count == 3 || part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        nums[count] = part.parse().ok()?;
    }
    let pre = match pre {
        None => Vec::new(),
        Some(p) => {
            let ids: Vec<&str> = p.split('.').collect();
            if ids
                .iter()
                .any(|i| i.is_empty() || !i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
            {
                return None;
            }
            ids
        }
    };
    Some(Semver { core: nums, pre })
}

fn cmp_pre(a: &[&str], b: &[&str]) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    match (a.is_empty(), b.is_empty()) {
        (true, true) => return Equal,
        (true, false) => return Greater,
        (false, true) => return Less,
        _ => {}
    }
    for (x, y) in a.iter().zip(b) {
        let nx = x.bytes().all(|c| c.is_ascii_digit());
        let ny = y.bytes().all(|c| c.is_ascii_digit());
        let o = match (nx, ny) {
            (true, true) => {
                let (x, y) = (x.trim_start_matches('0'), y.trim_start_matches('0'));
                x.len().cmp(&y.len()).then_with(|| x.cmp(y))
            }
            (true, false) => Less,
            (false, true) => Greater,
            (false, false) => x.cmp(y),
        };
        if o != Equal {
            return o;
        }
    }
    a.len().cmp(&b.len())
}

/// True when `candidate` should replace `installed`: semver order when both
/// parse, otherwise any difference counts.
pub fn is_newer(candidate: &str, installed: &str) -> bool {
    match (parse(candidate), parse(installed)) {
        (Some(c), Some(i)) => c
            .core
            .cmp(&i.core)
            .then_with(|| cmp_pre(&c.pre, &i.pre))
            .is_gt(),
        _ => candidate != installed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_v() {
        assert_eq!(strip_v("v0.2.80"), "0.2.80");
        assert_eq!(strip_v("V1.0"), "1.0");
        assert_eq!(strip_v("1.0.0"), "1.0.0");
        assert_eq!(strip_v("version1"), "version1");
    }

    #[test]
    fn semver_order() {
        assert!(is_newer("0.2.80", "0.2.79"));
        assert!(!is_newer("0.2.79", "0.2.80"));
        assert!(!is_newer("1.0.0", "1.0.0"));
        assert!(is_newer("1.0.0", "1.0.0-rc1"));
        assert!(!is_newer("1.0.0-rc1", "1.0.0"));
        assert!(is_newer("1.10.0", "1.9.9"));
        assert!(!is_newer("1.0.0+b2", "1.0.0+b1"));
        assert!(is_newer("1.1", "1.0.9"));
    }

    #[test]
    fn prerelease_order() {
        assert!(is_newer("1.0.0-rc.10", "1.0.0-rc.9"));
        assert!(is_newer("1.0.0-rc", "1.0.0-beta"));
        assert!(is_newer("1.0.0-alpha.1", "1.0.0-alpha"));
        assert!(is_newer("1.0.0-alpha", "1.0.0-1"));
        assert!(!is_newer("1.0.0-1", "1.0.0-alpha"));
    }

    #[test]
    fn non_semver_uses_inequality() {
        assert!(is_newer("abc", "abd"));
        assert!(!is_newer("abc", "abc"));
        assert!(is_newer("abc", "1.0.0"));
    }
}

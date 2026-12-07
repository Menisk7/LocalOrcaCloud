//! Time-based one-time codes (RFC 6238), and the helpers around them: the
//! base32 and `otpauth://` forms an authenticator app needs, a QR code, and
//! authenticated encryption of the shared secret for storage.

use anyhow::{Context, bail};
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;
use subtle::ConstantTimeEq;

/// Length of one code's validity window.
pub const STEP_S: i64 = 30;
/// Length of a freshly generated shared secret (the size RFC 4226 recommends).
pub const SECRET_LEN: usize = 20;
/// Key that protects stored secrets.
pub type MfaKey = [u8; 32];

const ISSUER: &str = "LocalOrcaCloud";
const NONCE_LEN: usize = 24;
const KEY_FILE: &str = "mfa.key";

/// A new random shared secret.
pub fn new_secret() -> [u8; SECRET_LEN] {
    let mut s = [0u8; SECRET_LEN];
    rand::rngs::OsRng.fill_bytes(&mut s);
    s
}

/// The 30-second step that contains `now_ms`.
pub fn step_at(now_ms: i64) -> i64 {
    now_ms / 1000 / STEP_S
}

/// The six-digit code for `step` (RFC 4226 HOTP over HMAC-SHA1).
pub fn code_at(secret: &[u8], step: i64) -> String {
    let mut mac =
        <Hmac<Sha1> as hmac::KeyInit>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(&step.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[h.len() - 1] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[off] & 0x7f, h[off + 1], h[off + 2], h[off + 3]]);
    format!("{:06}", bin % 1_000_000)
}

/// The step `code` is valid for at `now_ms`: the current one or the one
/// before it (clock drift). Spaces and other whitespace in `code` are ignored;
/// anything but six ASCII digits is rejected. Both candidates are always
/// compared, in constant time.
pub fn matching_step(secret: &[u8], now_ms: i64, code: &str) -> Option<i64> {
    let code: String = code.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let now = step_at(now_ms);
    let mut found = None;
    for step in [now, now - 1] {
        let ok = code_at(secret, step).as_bytes().ct_eq(code.as_bytes());
        if bool::from(ok) && found.is_none() {
            found = Some(step);
        }
    }
    found
}

/// RFC 4648 base32, upper case, without padding.
pub fn base32(secret: &[u8]) -> String {
    data_encoding::BASE32_NOPAD.encode(secret)
}

/// The URI an authenticator app reads from a QR code.
pub fn otpauth_uri(username: &str, secret: &[u8]) -> String {
    format!(
        "otpauth://totp/{ISSUER}:{}?secret={}&issuer={ISSUER}",
        percent_encode(username),
        base32(secret)
    )
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `text` as a QR code, ready for an `<img src>`.
pub fn qr_data_uri(text: &str) -> String {
    let code = qrcode::QrCode::new(text.as_bytes()).expect("text fits in a QR code");
    let svg = code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(200, 200)
        .build();
    format!(
        "data:image/svg+xml;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(svg)
    )
}

/// Encrypts `secret` for storage: a random 24-byte nonce followed by the
/// ciphertext and tag. `user_id` is authenticated, so a sealed secret cannot be
/// moved to another account.
pub fn seal(key: &MfaKey, user_id: &str, secret: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ct = XChaCha20Poly1305::new(key.into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: secret,
                aad: user_id.as_bytes(),
            },
        )
        .expect("encrypting in memory cannot fail");
    [nonce.as_slice(), &ct].concat()
}

/// Reverses [`seal`]; `None` when the key, the user or the data is wrong.
pub fn open(key: &MfaKey, user_id: &str, sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < NONCE_LEN {
        return None;
    }
    let (nonce, ct) = sealed.split_at(NONCE_LEN);
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: user_id.as_bytes(),
            },
        )
        .ok()
}

/// The key in `<data_dir>/mfa.key`, created with a random value if the file
/// does not exist yet, and whether this call created it. Always returns what
/// is on disk, even when another process creates the file at the same moment.
/// Meant to be called once, at server start, and the key passed around.
///
/// A key that was created here opens none of the secrets sealed before: the
/// caller should say so if the database already holds some.
pub fn load_or_create_key(data_dir: &std::path::Path) -> anyhow::Result<(MfaKey, bool)> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let path = data_dir.join(KEY_FILE);
    // A concurrent creator may be between creating the file and writing the
    // key; give it a moment before calling the file the wrong length.
    let mut attempts = 0;
    loop {
        match std::fs::read(&path) {
            Ok(bytes) => match MfaKey::try_from(bytes.as_slice()) {
                Ok(key) => return Ok((key, false)),
                Err(_) if attempts < 20 => {
                    attempts += 1;
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    continue;
                }
                Err(_) => bail!(
                    "{} must be exactly {} bytes, found {}",
                    path.display(),
                    std::mem::size_of::<MfaKey>(),
                    bytes.len()
                ),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        }
        let mut key = MfaKey::default();
        rand::rngs::OsRng.fill_bytes(&mut key);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(mut f) => {
                f.write_all(&key)?;
                f.sync_all()?;
                return Ok((key, true));
            }
            // Someone else just created it: read theirs.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e).with_context(|| format!("creating {}", path.display())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC: &[u8] = b"12345678901234567890";

    #[test]
    fn rfc6238_sha1_vectors() {
        for (secs, code) in [
            (59i64, "287082"),
            (1111111109, "081804"),
            (1111111111, "050471"),
            (1234567890, "005924"),
            (2000000000, "279037"),
            (20000000000, "353130"),
        ] {
            assert_eq!(code_at(RFC, secs / 30), code);
        }
    }

    #[test]
    fn accepts_current_and_previous_step_only() {
        let now = 1_700_000_010_000;
        let s = step_at(now);
        assert_eq!(matching_step(RFC, now, &code_at(RFC, s)), Some(s));
        assert_eq!(matching_step(RFC, now, &code_at(RFC, s - 1)), Some(s - 1));
        assert_eq!(matching_step(RFC, now, &code_at(RFC, s + 1)), None);
        assert_eq!(matching_step(RFC, now, &code_at(RFC, s - 2)), None);
    }

    #[test]
    fn code_input_is_forgiving_but_strict() {
        let now = 1_700_000_010_000;
        let c = code_at(RFC, step_at(now));
        assert!(matching_step(RFC, now, &format!("{} {}", &c[..3], &c[3..])).is_some());
        assert!(matching_step(RFC, now, &format!(" {c}\n")).is_some());
        for bad in ["", "12345", "1234567", "abcdef", "１２３４５６", "12345a"] {
            assert_eq!(matching_step(RFC, now, bad), None);
        }
    }

    #[test]
    fn base32_and_uri() {
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32(RFC), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(
            otpauth_uri("duck", RFC),
            "otpauth://totp/LocalOrcaCloud:duck?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=LocalOrcaCloud"
        );
        assert!(qr_data_uri("otpauth://x").starts_with("data:image/svg+xml;base64,"));
    }

    #[test]
    fn seal_round_trip_and_binding() {
        let (k, k2) = ([1u8; 32], [2u8; 32]);
        let s = seal(&k, "u1", RFC);
        assert_eq!(open(&k, "u1", &s).as_deref(), Some(RFC));
        assert_eq!(open(&k, "u2", &s), None);
        assert_eq!(open(&k2, "u1", &s), None);
        assert_eq!(open(&k, "u1", &s[..10]), None);
        assert_ne!(seal(&k, "u1", RFC), s);
    }

    #[test]
    fn key_file_is_created_0600_and_stable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mfa.key");
        let (k1, created) = load_or_create_key(dir.path()).unwrap();
        assert!(created);
        assert_eq!(std::fs::read(&path).unwrap().len(), 32);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(load_or_create_key(dir.path()).unwrap(), (k1, false));
        std::fs::write(&path, b"short").unwrap();
        let err = load_or_create_key(dir.path()).unwrap_err();
        assert!(err.to_string().contains("mfa.key"), "{err}");
    }

    #[test]
    fn concurrent_first_use_returns_one_key() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let keys: Vec<(MfaKey, bool)> = (0..8)
            .map(|_| {
                let p = dir.path().to_path_buf();
                std::thread::spawn(move || load_or_create_key(&p).unwrap())
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect();
        let path = dir.path().join("mfa.key");
        let on_disk = std::fs::read(&path).unwrap();
        assert_eq!(on_disk.len(), 32);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        for (k, _) in &keys {
            assert_eq!(k.as_slice(), on_disk.as_slice());
        }
        // Exactly one of them made the file.
        assert_eq!(keys.iter().filter(|(_, created)| *created).count(), 1);
    }
}

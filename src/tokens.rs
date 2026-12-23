//! Access JWTs, PKCE auth codes and rotating refresh tokens (no HTTP).

use crate::accounts::{User, VerifiedLogin};
use crate::db::{Db, lock};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use rand::{RngCore, rngs::OsRng};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, PartialEq, Eq)]
pub enum TokenError {
    InvalidGrant,
    RefreshTokenNotFound,
    RefreshTokenAlreadyUsed,
    Unauthorized,
    /// Storage failure; the HTTP layer maps this to 500, never to a grant error.
    Internal,
}

impl TokenError {
    pub fn error_code(&self) -> &'static str {
        match self {
            TokenError::InvalidGrant => "invalid_grant",
            TokenError::RefreshTokenNotFound => "refresh_token_not_found",
            TokenError::RefreshTokenAlreadyUsed => "refresh_token_already_used",
            TokenError::Unauthorized => "unauthorized",
            TokenError::Internal => "server_error",
        }
    }
}

#[derive(Serialize, Debug)]
pub struct UserMetadata {
    pub username: String,
    pub display_name: String,
}

#[derive(Serialize, Debug)]
pub struct SessionUser {
    pub id: String,
    pub user_metadata: UserMetadata,
}

#[derive(Serialize, Debug)]
pub struct SessionResponse {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
    pub expires_at: i64,
    pub refresh_token: String,
    pub user: SessionUser,
}

const ACCESS_TTL_S: i64 = 3600;
const CODE_TTL_MS: i64 = 300_000;
const REFRESH_GRACE_MS: i64 = 10_000;

#[derive(Serialize, Deserialize)]
struct Claims {
    sub: String,
    exp: i64,
    iat: i64,
    sid: String,
}

pub(crate) fn random_token() -> String {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}

pub(crate) fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Logs a storage/signing failure and turns it into `TokenError::Internal`.
fn internal(e: impl std::fmt::Display) -> TokenError {
    tracing::error!("token store error: {e}");
    TokenError::Internal
}

pub fn load_or_create_secret(db: &Db) -> Result<Vec<u8>, TokenError> {
    let conn = lock(db);
    let mut fresh = [0u8; 32];
    OsRng.fill_bytes(&mut fresh);
    conn.execute(
        "INSERT OR IGNORE INTO meta(key, value) VALUES('jwt_secret', ?)",
        params![fresh.to_vec()],
    )
    .map_err(internal)?;
    conn.query_row("SELECT value FROM meta WHERE key='jwt_secret'", [], |r| {
        r.get(0)
    })
    .map_err(internal)
}

/// An auth code for `user_id`, whatever happened to the account since the
/// caller looked at it. For an account that was created just now (sign-up);
/// a sign-in uses `issue_auth_code_for`.
pub fn issue_auth_code(
    db: &Db,
    now_ms: i64,
    user_id: &str,
    code_challenge: &str,
) -> Result<String, TokenError> {
    insert_auth_code(&lock(db), now_ms, user_id, code_challenge)
}

/// `issue_auth_code` as one step of the caller's transaction.
pub(crate) fn insert_auth_code(
    conn: &rusqlite::Connection,
    now_ms: i64,
    user_id: &str,
    code_challenge: &str,
) -> Result<String, TokenError> {
    let code = random_token();
    conn.execute(
        "INSERT INTO auth_codes(code_hash, user_id, code_challenge, expires_at, used) VALUES(?,?,?,?,0)",
        params![sha256_hex(&code), user_id, code_challenge, now_ms + CODE_TTL_MS],
    )
    .map_err(internal)?;
    Ok(code)
}

/// The auth code for a sign-in whose password was checked a moment ago.
///
/// Between that check and this call the password can be replaced (a reset,
/// made because someone else knows the old one). The sign-in must not outlive
/// that, so the code is stored only while the account's password hash is
/// still the one the check was made against: `Ok(None)` when it is not, or
/// when the account is gone, and nothing is stored then.
///
/// The comparison and the insert are one statement, so nothing can come
/// between them. A reset replaces the hash and deletes the account's codes in
/// one transaction; whichever of the two runs first, no code is left from a
/// password that was replaced.
pub fn issue_auth_code_for(
    db: &Db,
    now_ms: i64,
    login: &VerifiedLogin,
    code_challenge: &str,
) -> Result<Option<String>, TokenError> {
    let code = random_token();
    let stored = lock(db)
        .execute(
            "INSERT INTO auth_codes(code_hash, user_id, code_challenge, expires_at, used)
             SELECT ?1, id, ?3, ?4, 0 FROM users WHERE id = ?2 AND password_hash = ?5",
            params![
                sha256_hex(&code),
                login.user.id,
                code_challenge,
                now_ms + CODE_TTL_MS,
                login.password_hash()
            ],
        )
        .map_err(internal)?;
    Ok((stored == 1).then_some(code))
}

/// Single use: the code is consumed by any redemption attempt, successful or not.
pub fn redeem_auth_code(
    db: &Db,
    now_ms: i64,
    code: &str,
    code_verifier: &str,
) -> Result<String, TokenError> {
    let mut conn = lock(db);
    let tx = conn.transaction().map_err(|_| TokenError::Internal)?;
    let hash = sha256_hex(code);
    let row: Option<(String, String, i64, bool)> = tx
        .query_row(
            "SELECT user_id, code_challenge, expires_at, used FROM auth_codes WHERE code_hash=?",
            params![hash],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|_| TokenError::Internal)?;
    let Some((user_id, challenge, expires_at, used)) = row else {
        return Err(TokenError::InvalidGrant);
    };
    tx.execute(
        "UPDATE auth_codes SET used=1 WHERE code_hash=?",
        params![hash],
    )
    .map_err(|_| TokenError::Internal)?;
    tx.commit().map_err(|_| TokenError::Internal)?;
    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
    if used || now_ms > expires_at || computed != challenge {
        return Err(TokenError::InvalidGrant);
    }
    Ok(user_id)
}

fn mint_refresh(
    conn: &rusqlite::Connection,
    session_id: &str,
    now_ms: i64,
) -> Result<String, TokenError> {
    let token = random_token();
    conn.execute(
        "INSERT INTO refresh_tokens(token_hash, session_id, issued_at, used_at) VALUES(?,?,?,NULL)",
        params![sha256_hex(&token), session_id, now_ms],
    )
    .map_err(internal)?;
    Ok(token)
}

fn build_response(
    secret: &[u8],
    now_ms: i64,
    session_id: &str,
    user: &User,
    refresh_token: String,
) -> Result<SessionResponse, TokenError> {
    let iat = now_ms / 1000;
    let exp = iat + ACCESS_TTL_S;
    let claims = Claims {
        sub: user.id.clone(),
        exp,
        iat,
        sid: session_id.to_string(),
    };
    let access_token = encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret),
    )
    .map_err(internal)?;
    Ok(SessionResponse {
        access_token,
        token_type: "bearer",
        expires_in: ACCESS_TTL_S,
        expires_at: exp,
        refresh_token,
        user: SessionUser {
            id: user.id.clone(),
            user_metadata: UserMetadata {
                username: user.username.clone(),
                display_name: user.display_name.clone(),
            },
        },
    })
}

pub fn start_session(
    db: &Db,
    secret: &[u8],
    now_ms: i64,
    user: &User,
) -> Result<SessionResponse, TokenError> {
    let sid = uuid::Uuid::new_v4().to_string();
    let refresh_token = {
        let conn = lock(db);
        conn.execute(
            "INSERT INTO sessions(id, user_id, created_at, revoked) VALUES(?,?,?,0)",
            params![sid, user.id, now_ms],
        )
        .map_err(internal)?;
        mint_refresh(&conn, &sid, now_ms)?
    };
    build_response(secret, now_ms, &sid, user, refresh_token)
}

pub fn refresh(
    db: &Db,
    secret: &[u8],
    now_ms: i64,
    refresh_token: &str,
) -> Result<SessionResponse, TokenError> {
    let mut conn = lock(db);
    let tx = conn.transaction().map_err(|_| TokenError::Internal)?;
    let hash = sha256_hex(refresh_token);
    let row: Option<(String, String, Option<i64>)> = tx
        .query_row(
            "SELECT t.session_id, s.user_id, t.used_at FROM refresh_tokens t
             JOIN sessions s ON s.id = t.session_id
             WHERE t.token_hash=? AND s.revoked=0",
            params![hash],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|_| TokenError::Internal)?;
    let Some((session_id, user_id, used_at)) = row else {
        return Err(TokenError::RefreshTokenNotFound);
    };
    match used_at {
        None => {
            tx.execute(
                "UPDATE refresh_tokens SET used_at=? WHERE token_hash=?",
                params![now_ms, hash],
            )
            .map_err(|_| TokenError::Internal)?;
        }
        Some(t) if now_ms - t <= REFRESH_GRACE_MS => {}
        Some(_) => {
            tx.execute(
                "UPDATE sessions SET revoked=1 WHERE id=?",
                params![session_id],
            )
            .map_err(|_| TokenError::Internal)?;
            tx.commit().map_err(|_| TokenError::Internal)?;
            return Err(TokenError::RefreshTokenAlreadyUsed);
        }
    }
    let user = tx
        .query_row(
            "SELECT id, username, display_name, role FROM users WHERE id=?",
            params![user_id],
            User::from_row,
        )
        .map_err(|_| TokenError::Internal)?;
    let new_token = mint_refresh(&tx, &session_id, now_ms)?;
    tx.commit().map_err(|_| TokenError::Internal)?;
    build_response(secret, now_ms, &session_id, &user, new_token)
}

fn decode_claims(secret: &[u8], jwt: &str) -> Option<Claims> {
    let mut v = Validation::new(Algorithm::HS256);
    v.validate_exp = false;
    v.leeway = 0;
    v.required_spec_claims.clear();
    decode::<Claims>(jwt, &DecodingKey::from_secret(secret), &v)
        .ok()
        .map(|d| d.claims)
}

pub fn verify_access(db: &Db, secret: &[u8], now_ms: i64, jwt: &str) -> Result<String, TokenError> {
    let c = decode_claims(secret, jwt).ok_or(TokenError::Unauthorized)?;
    if c.exp.saturating_mul(1000) < now_ms {
        return Err(TokenError::Unauthorized);
    }
    let live: bool = lock(db)
        .query_row(
            "SELECT 1 FROM sessions WHERE id=? AND user_id=? AND revoked=0",
            params![c.sid, c.sub],
            |_| Ok(()),
        )
        .optional()
        .map_err(|_| TokenError::Internal)?
        .is_some();
    if live {
        Ok(c.sub)
    } else {
        Err(TokenError::Unauthorized)
    }
}

/// Why `verify_access` turned an access token down, for debug mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Not signed by this server (or damaged).
    Foreign,
    /// Older than an hour; the slicer renews it by itself.
    Expired,
    /// Its session was ended on the server.
    Ended,
}

/// The reason `verify_access` refuses `jwt`.
pub fn refusal(secret: &[u8], now_ms: i64, jwt: &str) -> Refusal {
    match decode_claims(secret, jwt) {
        None => Refusal::Foreign,
        Some(c) if c.exp.saturating_mul(1000) < now_ms => Refusal::Expired,
        Some(_) => Refusal::Ended,
    }
}

/// Revokes a live session; false when there was none to revoke.
pub fn logout(db: &Db, session_id: &str) -> Result<bool, TokenError> {
    let n = lock(db)
        .execute(
            "UPDATE sessions SET revoked=1 WHERE id=? AND revoked=0",
            params![session_id],
        )
        .map_err(internal)?;
    Ok(n > 0)
}

/// Revokes the live session that owns `refresh_token` (used or not); false
/// when there was none.
pub fn logout_by_refresh(db: &Db, refresh_token: &str) -> Result<bool, TokenError> {
    let n = lock(db)
        .execute(
            "UPDATE sessions SET revoked=1 WHERE revoked=0 AND id=
               (SELECT session_id FROM refresh_tokens WHERE token_hash=?)",
            params![sha256_hex(refresh_token)],
        )
        .map_err(internal)?;
    Ok(n > 0)
}

/// Session id from a validly signed token, ignoring expiry.
pub fn session_of(secret: &[u8], jwt: &str) -> Option<String> {
    decode_claims(secret, jwt).map(|c| c.sid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{accounts, db};

    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    fn setup() -> (Db, Vec<u8>, User) {
        let d = db::open_in_memory();
        let user = accounts::create_user(&d, 0, "duck", "Duck", "correct horse battery").unwrap();
        let sec = load_or_create_secret(&d).unwrap();
        (d, sec, user)
    }

    #[test]
    fn pkce_code_round_trip() {
        let (d, _, u) = setup();
        let code = issue_auth_code(&d, 0, &u.id, CHALLENGE).unwrap();
        assert_eq!(redeem_auth_code(&d, 1000, &code, VERIFIER).unwrap(), u.id);
        assert!(matches!(
            redeem_auth_code(&d, 1000, &code, VERIFIER),
            Err(TokenError::InvalidGrant)
        ));
    }

    fn codes_stored(d: &Db) -> i64 {
        d.lock()
            .unwrap()
            .query_row("SELECT count(*) FROM auth_codes", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn sign_in_code_needs_the_password_that_was_checked() {
        const PW: &str = "correct horse battery";
        let (d, _, u) = setup();
        // The password is checked, then replaced before the code is issued.
        let stale = accounts::verify_login(&d, "duck", PW).unwrap();
        let new_pw = accounts::reset_password(&d, "duck").unwrap();
        assert_eq!(issue_auth_code_for(&d, 0, &stale, CHALLENGE), Ok(None));
        assert_eq!(codes_stored(&d), 0);

        // Checked against the password the account has now: issued.
        let current = accounts::verify_login(&d, "duck", &new_pw).unwrap();
        let code = issue_auth_code_for(&d, 0, &current, CHALLENGE)
            .unwrap()
            .expect("a code");
        assert_eq!(codes_stored(&d), 1);
        assert_eq!(redeem_auth_code(&d, 1000, &code, VERIFIER).unwrap(), u.id);

        // The same password set again is a new hash: still refused.
        let stale = accounts::verify_login(&d, "duck", &new_pw).unwrap();
        accounts::change_password(&d, &u.id, &new_pw, &new_pw).unwrap();
        assert_eq!(issue_auth_code_for(&d, 0, &stale, CHALLENGE), Ok(None));

        // An account deleted in between gets no code either.
        let gone = accounts::verify_login(&d, "duck", &new_pw).unwrap();
        accounts::delete_user(&d, "duck").unwrap();
        assert_eq!(issue_auth_code_for(&d, 0, &gone, CHALLENGE), Ok(None));
        assert_eq!(codes_stored(&d), 0);
    }

    #[test]
    fn code_rejects_wrong_verifier_and_expiry() {
        let (d, _, u) = setup();
        let code = issue_auth_code(&d, 0, &u.id, CHALLENGE).unwrap();
        assert!(matches!(
            redeem_auth_code(&d, 1000, &code, "wrong-verifier"),
            Err(TokenError::InvalidGrant)
        ));
        // a failed attempt consumes the code
        assert!(matches!(
            redeem_auth_code(&d, 1000, &code, VERIFIER),
            Err(TokenError::InvalidGrant)
        ));
        let ok = issue_auth_code(&d, 0, &u.id, CHALLENGE).unwrap();
        assert_eq!(redeem_auth_code(&d, 300_000, &ok, VERIFIER).unwrap(), u.id);
        let code2 = issue_auth_code(&d, 0, &u.id, CHALLENGE).unwrap();
        assert!(matches!(
            redeem_auth_code(&d, 300_001, &code2, VERIFIER),
            Err(TokenError::InvalidGrant)
        ));
        assert!(matches!(
            redeem_auth_code(&d, 0, "nonexistent", VERIFIER),
            Err(TokenError::InvalidGrant)
        ));
    }

    #[test]
    fn access_token_has_sub_and_exp() {
        let (d, sec, user) = setup();
        let s = start_session(&d, &sec, 1_000_000, &user).unwrap();
        assert_eq!(
            verify_access(&d, &sec, 1_000_000, &s.access_token).unwrap(),
            user.id
        );
        assert_eq!(s.expires_in, 3600);
        assert_eq!(s.expires_at, 1_000 + 3600);
        assert_eq!(s.token_type, "bearer");
        assert_eq!(s.user.id, user.id);
        assert_eq!(s.user.user_metadata.username, "duck");
        assert!(verify_access(&d, &sec, 1_000_000 + 3_600_001, &s.access_token).is_err());
        assert!(
            verify_access(
                &d,
                b"other-secret-other-secret-other!",
                1_000_000,
                &s.access_token
            )
            .is_err()
        );
        assert!(session_of(&sec, &s.access_token).is_some());
    }

    #[test]
    fn refresh_rotates() {
        let (d, sec, user) = setup();
        let r1 = start_session(&d, &sec, 0, &user).unwrap().refresh_token;
        let s2 = refresh(&d, &sec, 1000, &r1).unwrap();
        assert_ne!(s2.refresh_token, r1);
        let s3 = refresh(&d, &sec, 2000, &s2.refresh_token).unwrap();
        assert_ne!(s3.refresh_token, s2.refresh_token);
        assert_eq!(
            verify_access(&d, &sec, 2000, &s3.access_token).unwrap(),
            user.id
        );
        assert_eq!(
            refresh(&d, &sec, 0, "bogus").unwrap_err(),
            TokenError::RefreshTokenNotFound
        );
    }

    #[test]
    fn refresh_reuse_within_grace_keeps_both_alive() {
        let (d, sec, user) = setup();
        let r1 = start_session(&d, &sec, 0, &user).unwrap().refresh_token;
        let a = refresh(&d, &sec, 10_000, &r1).unwrap();
        let b = refresh(&d, &sec, 15_000, &r1).unwrap();
        assert!(refresh(&d, &sec, 16_000, &a.refresh_token).is_ok());
        assert!(refresh(&d, &sec, 16_000, &b.refresh_token).is_ok());
    }

    #[test]
    fn refresh_reuse_after_grace_revokes_family() {
        let (d, sec, user) = setup();
        let s1 = start_session(&d, &sec, 0, &user).unwrap();
        let r2 = refresh(&d, &sec, 0, &s1.refresh_token).unwrap();
        assert_eq!(
            refresh(&d, &sec, 10_001, &s1.refresh_token).unwrap_err(),
            TokenError::RefreshTokenAlreadyUsed
        );
        assert_eq!(
            refresh(&d, &sec, 10_002, &r2.refresh_token).unwrap_err(),
            TokenError::RefreshTokenNotFound
        );
        assert!(verify_access(&d, &sec, 10_002, &s1.access_token).is_err());
    }

    #[test]
    fn db_errors_are_internal_not_grant_errors() {
        let (d, sec, user) = setup();
        let s = start_session(&d, &sec, 0, &user).unwrap();
        let code = issue_auth_code(&d, 0, &user.id, CHALLENGE).unwrap();
        d.lock()
            .unwrap()
            .execute_batch("DROP TABLE refresh_tokens")
            .unwrap();
        assert_eq!(
            refresh(&d, &sec, 0, &s.refresh_token).unwrap_err(),
            TokenError::Internal
        );
        d.lock()
            .unwrap()
            .execute_batch("DROP TABLE auth_codes")
            .unwrap();
        assert_eq!(
            redeem_auth_code(&d, 0, &code, VERIFIER).unwrap_err(),
            TokenError::Internal
        );
        d.lock()
            .unwrap()
            .execute_batch("DROP TABLE sessions")
            .unwrap();
        assert_eq!(
            verify_access(&d, &sec, 0, &s.access_token).unwrap_err(),
            TokenError::Internal
        );
        assert_eq!(TokenError::Internal.error_code(), "server_error");
    }

    #[test]
    fn logout_revokes() {
        let (d, sec, user) = setup();
        let s = start_session(&d, &sec, 0, &user).unwrap();
        let sid = session_of(&sec, &s.access_token).unwrap();
        assert!(logout(&d, &sid).unwrap());
        assert!(!logout(&d, &sid).unwrap());
        assert!(verify_access(&d, &sec, 0, &s.access_token).is_err());
        assert_eq!(
            refresh(&d, &sec, 0, &s.refresh_token).unwrap_err(),
            TokenError::RefreshTokenNotFound
        );
    }

    #[test]
    fn tokens_stored_hashed() {
        let (d, sec, user) = setup();
        let s = start_session(&d, &sec, 0, &user).unwrap();
        let code = issue_auth_code(&d, 0, &user.id, CHALLENGE).unwrap();
        let conn = d.lock().unwrap();
        let n: i64 = conn
            .query_row(
                "SELECT (SELECT COUNT(*) FROM refresh_tokens WHERE token_hash=?1)
                      + (SELECT COUNT(*) FROM auth_codes WHERE code_hash=?2)",
                [&s.refresh_token, &code],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 0);
        let h: String = conn
            .query_row("SELECT token_hash FROM refresh_tokens", [], |r| r.get(0))
            .unwrap();
        assert_eq!(h.len(), 64);
    }

    #[test]
    fn secret_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.db");
        let a = load_or_create_secret(&db::open(&path).unwrap()).unwrap();
        let b = load_or_create_secret(&db::open(&path).unwrap()).unwrap();
        assert_eq!(a.len(), 32);
        assert_eq!(a, b);
    }
}

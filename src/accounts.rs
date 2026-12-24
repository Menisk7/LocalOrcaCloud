use crate::db::{Db, lock};
use crate::twostep;
use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use rand::Rng;
use rand::distributions::Alphanumeric;
use rand::rngs::OsRng;
use rusqlite::{OptionalExtension, params};
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Admin,
    User,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::User => "user",
        }
    }

    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "admin" => Some(Role::Admin),
            "user" => Some(Role::User),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub role: Role,
}

impl User {
    /// Reads `id, username, display_name, role` (in that order) from a row.
    /// An unknown role reads as a normal user.
    pub(crate) fn from_row(r: &rusqlite::Row) -> rusqlite::Result<User> {
        let role: String = r.get(3)?;
        Ok(User {
            id: r.get(0)?,
            username: r.get(1)?,
            display_name: r.get(2)?,
            role: Role::parse(&role).unwrap_or(Role::User),
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AccountError {
    #[error("invalid username")]
    InvalidUsername,
    #[error("password too weak")]
    WeakPassword,
    #[error("username already taken")]
    UsernameTaken,
    #[error("bad credentials")]
    BadCredentials,
    #[error("not found")]
    NotFound,
    #[error("two-step verification is not turned on for this account")]
    NeedsTwoStep,
    #[error("a two-step code is required")]
    TotpRequired,
    #[error("wrong two-step code")]
    BadTotp,
    #[error("too many wrong two-step codes")]
    TotpLocked,
    #[error("internal error: {0}")]
    Internal(anyhow::Error),
}

impl From<rusqlite::Error> for AccountError {
    fn from(e: rusqlite::Error) -> Self {
        AccountError::Internal(e.into())
    }
}

fn hash_password(password: &str) -> Result<String, AccountError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AccountError::Internal(anyhow::anyhow!("hashing password: {e}")))
}

fn verify_hash(hash: &str, password: &str) -> bool {
    PasswordHash::new(hash)
        .map(|h| {
            Argon2::default()
                .verify_password(password.as_bytes(), &h)
                .is_ok()
        })
        .unwrap_or(false)
}

/// Precomputed once; used to equalise timing when the username is unknown.
fn dummy_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| hash_password("dummy-password-for-timing").expect("dummy hash"))
}

fn valid_username(u: &str) -> bool {
    (3..=32).contains(&u.len())
        && u.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'))
}

pub fn create_user(
    db: &Db,
    now_ms: i64,
    username: &str,
    display_name: &str,
    password: &str,
) -> Result<User, AccountError> {
    let username = username.to_ascii_lowercase();
    if !valid_username(&username) {
        return Err(AccountError::InvalidUsername);
    }
    if password.chars().count() < 10 {
        return Err(AccountError::WeakPassword);
    }
    let display_name = match display_name.trim() {
        "" => username.clone(),
        d => d.to_string(),
    };
    let hash = hash_password(password)?;
    let id = uuid::Uuid::new_v4().to_string();
    let conn = lock(db);
    match conn.execute(
        "INSERT INTO users(id, username, display_name, password_hash, created_at) VALUES(?,?,?,?,?)",
        params![id, username, display_name, hash, now_ms],
    ) {
        Ok(_) => Ok(User {
            id,
            username,
            display_name,
            role: Role::User,
        }),
        Err(rusqlite::Error::SqliteFailure(e, _))
            if e.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            Err(AccountError::UsernameTaken)
        }
        Err(e) => Err(e.into()),
    }
}

/// The account of an OpenID Connect identity, created on its first sign-in.
/// An existing account is never linked by its name.
pub fn sign_in_external(
    db: &Db,
    now_ms: i64,
    issuer: &str,
    subject: &str,
    preferred_username: Option<&str>,
    display_name: Option<&str>,
) -> Result<User, AccountError> {
    let linked = |conn: &rusqlite::Connection| {
        conn.query_row(
            "SELECT u.id, u.username, u.display_name, u.role FROM oidc_identities i
             JOIN users u ON u.id = i.user_id WHERE i.issuer=? AND i.subject=?",
            params![issuer, subject],
            User::from_row,
        )
        .optional()
    };
    if let Some(user) = linked(&lock(db))? {
        return Ok(user);
    }
    let (_, hash) = generate_password()?;
    let base = username_base(preferred_username);
    let conn = lock(db);
    let tx = conn.unchecked_transaction()?;
    if let Some(user) = linked(&tx)? {
        return Ok(user);
    }
    let taken = |name: &str| -> rusqlite::Result<bool> {
        tx.query_row("SELECT 1 FROM users WHERE username=?", [name], |_| Ok(()))
            .optional()
            .map(|r| r.is_some())
    };
    let mut username = base.clone();
    while taken(&username)? {
        username = format!("{base}-{}", &uuid::Uuid::new_v4().simple().to_string()[..6]);
    }
    let display_name = display_name
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .unwrap_or(&username)
        .to_string();
    let id = uuid::Uuid::new_v4().to_string();
    tx.execute(
        "INSERT INTO users(id, username, display_name, password_hash, created_at) VALUES(?,?,?,?,?)",
        params![id, username, display_name, hash, now_ms],
    )?;
    tx.execute(
        "INSERT INTO oidc_identities(issuer, subject, user_id, created_at) VALUES(?,?,?,?)",
        params![issuer, subject, id, now_ms],
    )?;
    tx.commit()?;
    Ok(User {
        id,
        username,
        display_name,
        role: Role::User,
    })
}

/// A valid username made from a provider's preferred one (the part before any `@`).
fn username_base(preferred: Option<&str>) -> String {
    let name: String = preferred
        .unwrap_or("")
        .split('@')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
        .chars()
        .filter(|c| matches!(c, 'a'..='z' | '0'..='9' | '_' | '.' | '-'))
        .take(25)
        .collect();
    if valid_username(&name) {
        name
    } else {
        "user".to_string()
    }
}

/// An account whose password `verify_login` or `verify_login_by_id` has just
/// checked. It keeps the
/// stored hash the check was made against, so that what the sign-in does next
/// can depend on that hash still being the account's (see
/// `tokens::issue_auth_code_for`). The hash cannot be read outside this crate
/// and is left out of `Debug`.
pub struct VerifiedLogin {
    pub user: User,
    password_hash: String,
    two_step_since: Option<i64>,
}

impl VerifiedLogin {
    pub(crate) fn password_hash(&self) -> &str {
        &self.password_hash
    }

    /// When two-step verification had been turned on, as of the moment the
    /// password hash was read. `None` while it was off.
    pub(crate) fn two_step_since(&self) -> Option<i64> {
        self.two_step_since
    }
}

impl std::fmt::Debug for VerifiedLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedLogin")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

pub fn verify_login(
    db: &Db,
    username: &str,
    password: &str,
) -> Result<VerifiedLogin, AccountError> {
    let username = username.to_ascii_lowercase();
    let row = {
        let conn = lock(db);
        conn.query_row(
            "SELECT id, username, display_name, role, password_hash,
                    (SELECT enabled_at FROM user_totp WHERE user_id = users.id AND confirmed = 1)
             FROM users WHERE username=?",
            [&username],
            |r| Ok((User::from_row(r)?, r.get::<_, String>(4)?, r.get(5)?)),
        )
        .optional()?
    };
    match row {
        Some((user, password_hash, two_step_since)) if verify_hash(&password_hash, password) => {
            Ok(VerifiedLogin {
                user,
                password_hash,
                two_step_since,
            })
        }
        Some(_) => Err(AccountError::BadCredentials),
        None => {
            verify_hash(dummy_hash(), password);
            Err(AccountError::BadCredentials)
        }
    }
}

pub fn find_by_id(db: &Db, id: &str) -> Result<User, AccountError> {
    user_by_id(&lock(db), id)?.ok_or(AccountError::NotFound)
}

pub fn list_users(db: &Db) -> Vec<User> {
    let conn = lock(db);
    let Ok(mut stmt) =
        conn.prepare("SELECT id, username, display_name, role FROM users ORDER BY username")
    else {
        return Vec::new();
    };
    stmt.query_map([], User::from_row)
        .map(|rows| rows.filter_map(Result::ok).collect())
        .unwrap_or_default()
}

/// Replaces the password of `user_id` after checking `current`. Desktop
/// sessions and passkeys are kept, so OrcaSlicer stays signed in.
/// `BadCredentials` also when the password was replaced by someone else while
/// this ran.
pub fn change_password(
    db: &Db,
    user_id: &str,
    current: &str,
    new: &str,
) -> Result<(), AccountError> {
    if new.chars().count() < 10 {
        return Err(AccountError::WeakPassword);
    }
    let hash: String = lock(db)
        .query_row(
            "SELECT password_hash FROM users WHERE id=?",
            [user_id],
            |r| r.get(0),
        )
        .optional()?
        .ok_or(AccountError::NotFound)?;
    if !verify_hash(&hash, current) {
        return Err(AccountError::BadCredentials);
    }
    let new_hash = hash_password(new)?;
    store_password_if_unchanged(db, user_id, &hash, &new_hash)
}

/// The last step of `change_password`: stores `new_hash` only while the
/// account's hash is still `verified`, the one the current password was
/// checked against. Hashing the new password takes a while, and a password
/// set in that time (a reset) is newer than this request: it stays, and this
/// is `BadCredentials`, because the password that was checked is not the
/// account's any more.
fn store_password_if_unchanged(
    db: &Db,
    user_id: &str,
    verified: &str,
    new_hash: &str,
) -> Result<(), AccountError> {
    let stored = lock(db).execute(
        "UPDATE users SET password_hash=?1 WHERE id=?2 AND password_hash=?3",
        params![new_hash, user_id, verified],
    )?;
    if stored == 0 {
        return Err(AccountError::BadCredentials);
    }
    Ok(())
}

fn user_id(conn: &rusqlite::Connection, username: &str) -> Result<String, AccountError> {
    conn.query_row(
        "SELECT id FROM users WHERE username=?",
        [username.to_ascii_lowercase()],
        |r| r.get(0),
    )
    .optional()?
    .ok_or(AccountError::NotFound)
}

pub fn reset_password(db: &Db, username: &str) -> Result<String, AccountError> {
    let (new_pw, hash) = generate_password()?;
    let mut conn = lock(db);
    let id = user_id(&conn, username)?;
    let tx = conn.transaction()?;
    replace_password(&tx, &id, &hash)?;
    tx.commit()?;
    Ok(new_pw)
}

pub fn delete_user(db: &Db, username: &str) -> Result<(), AccountError> {
    let conn = lock(db);
    let id = user_id(&conn, username)?;
    delete_by_id(&conn, &id)?;
    Ok(())
}

// The helpers below take an account id and the caller's connection, so a
// caller can make them one step of its own transaction. The functions for the
// command line (by username) and the admin operations of the pane (by id)
// share them.

pub(crate) fn user_by_id(conn: &rusqlite::Connection, id: &str) -> rusqlite::Result<Option<User>> {
    conn.query_row(
        "SELECT id, username, display_name, role FROM users WHERE id=?",
        [id],
        User::from_row,
    )
    .optional()
}

/// A new random password and its hash. Hashing is slow: call this before
/// taking the database lock.
pub(crate) fn generate_password() -> Result<(String, String), AccountError> {
    let password: String = OsRng
        .sample_iter(&Alphanumeric)
        .take(20)
        .map(char::from)
        .collect();
    let hash = hash_password(&password)?;
    Ok((password, hash))
}

/// Stores `hash` as the password of `user_id`, signs the account out
/// everywhere and removes its passkeys: whoever the reset is meant to keep
/// out may have added one. Two-step verification is left as it is. Run it
/// inside a transaction: a sign-in that checked the old password must find
/// either the old hash and have its code removed here, or the new hash and get
/// no code (see `tokens::issue_auth_code_for`). A passkey being added at that
/// moment is kept out the same way (see `passkeys::Passkeys::finish_add`).
pub(crate) fn replace_password(
    conn: &rusqlite::Connection,
    user_id: &str,
    hash: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE users SET password_hash=? WHERE id=?",
        params![hash, user_id],
    )?;
    sign_out_everywhere(conn, user_id)?;
    conn.execute("DELETE FROM passkeys WHERE user_id=?", [user_id])?;
    Ok(())
}

/// Deletes the account. Everything stored for it goes with it (foreign keys).
pub(crate) fn delete_by_id(conn: &rusqlite::Connection, user_id: &str) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM users WHERE id=?", [user_id])?;
    Ok(())
}

/// Revokes the desktop sessions of `user_id` and ends its cloud-pane sessions.
/// What could still become a session goes too: pending pane handoffs, and
/// sign-in codes that were issued but not redeemed yet. Returns how many
/// sessions that ended.
pub(crate) fn sign_out_everywhere(
    conn: &rusqlite::Connection,
    user_id: &str,
) -> rusqlite::Result<usize> {
    let desktop = conn.execute("UPDATE sessions SET revoked=1 WHERE user_id=?", [user_id])?;
    let pane = conn.execute("DELETE FROM web_sessions WHERE user_id=?", [user_id])?;
    conn.execute("DELETE FROM web_handoffs WHERE user_id=?", [user_id])?;
    conn.execute("DELETE FROM auth_codes WHERE user_id=?", [user_id])?;
    Ok(desktop + pane)
}

/// Changes the role of `user_id`. An admin needs two-step verification turned
/// on; going back to a normal user also ends the admin unlock of its pane
/// sessions. Run it inside a transaction.
pub(crate) fn set_role_by_id(
    conn: &rusqlite::Connection,
    user_id: &str,
    role: Role,
) -> Result<(), AccountError> {
    if role == Role::Admin {
        let enabled = conn
            .query_row(
                "SELECT 1 FROM user_totp WHERE user_id=? AND confirmed=1",
                [user_id],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !enabled {
            return Err(AccountError::NeedsTwoStep);
        }
    }
    conn.execute(
        "UPDATE users SET role=? WHERE id=?",
        params![role.as_str(), user_id],
    )?;
    if role == Role::User {
        // The count also voids an unlock that is under way, in case the
        // account is an admin again before it finishes (see `admin::unlock_in`).
        conn.execute(
            "UPDATE web_sessions SET elevated_until=0, unlock_epoch=unlock_epoch+1
             WHERE user_id=?",
            [user_id],
        )?;
    }
    Ok(())
}

/// An account as the admin views show it. Never touches presets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRow {
    pub user: User,
    pub two_step: bool,
    pub created_at: i64,
}

pub fn list_accounts(db: &Db) -> rusqlite::Result<Vec<AccountRow>> {
    let conn = lock(db);
    let mut stmt = conn.prepare(
        "SELECT u.id, u.username, u.display_name, u.role, u.created_at,
                EXISTS(SELECT 1 FROM user_totp t WHERE t.user_id = u.id AND t.confirmed = 1)
         FROM users u ORDER BY u.username",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(AccountRow {
            user: User::from_row(r)?,
            created_at: r.get(4)?,
            two_step: r.get(5)?,
        })
    })?;
    rows.collect()
}

/// Changes an account's role. An admin needs two-step verification turned on;
/// going back to a normal user also ends the admin unlock of its pane sessions.
pub fn set_role(db: &Db, username: &str, role: Role) -> Result<(), AccountError> {
    let mut conn = lock(db);
    let id = user_id(&conn, username)?;
    let tx = conn.transaction()?;
    set_role_by_id(&tx, &id, role)?;
    tx.commit()?;
    Ok(())
}

/// Turns two-step verification off for an account (an admin becomes a normal user).
pub fn disable_two_step(db: &Db, username: &str) -> Result<twostep::Removed, AccountError> {
    let mut conn = lock(db);
    let id = user_id(&conn, username)?;
    let tx = conn.transaction()?;
    let removed = twostep::remove(&tx, &id)?;
    tx.commit()?;
    Ok(removed)
}

/// Checks `password` against the account `user_id`, for what must depend on
/// the checked password still being the account's (see `VerifiedLogin`).
pub fn verify_login_by_id(
    db: &Db,
    user_id: &str,
    password: &str,
) -> Result<VerifiedLogin, AccountError> {
    let (user, password_hash, two_step_since) = lock(db)
        .query_row(
            "SELECT id, username, display_name, role, password_hash,
                    (SELECT enabled_at FROM user_totp WHERE user_id = users.id AND confirmed = 1)
             FROM users WHERE id=?",
            [user_id],
            |r| Ok((User::from_row(r)?, r.get::<_, String>(4)?, r.get(5)?)),
        )
        .optional()?
        .ok_or(AccountError::NotFound)?;
    if !verify_hash(&password_hash, password) {
        return Err(AccountError::BadCredentials);
    }
    Ok(VerifiedLogin {
        user,
        password_hash,
        two_step_since,
    })
}

/// Checks `password` against the account `user_id`.
pub fn check_password(db: &Db, user_id: &str, password: &str) -> Result<(), AccountError> {
    verify_login_by_id(db, user_id, password).map(drop)
}

pub fn revoke_sessions(db: &Db, username: &str) -> Result<usize, AccountError> {
    let mut conn = lock(db);
    let id = user_id(&conn, username)?;
    let tx = conn.transaction()?;
    let n = sign_out_everywhere(&tx, &id)?;
    tx.commit()?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::open_in_memory;

    #[test]
    fn external_identity_gets_its_own_account() {
        let db = open_in_memory();
        create_user(&db, 1, "duck", "Duck", PW).unwrap();
        let first = sign_in_external(
            &db,
            2,
            "https://idp",
            "sub-1",
            Some("Duck@idp"),
            Some("Donald"),
        )
        .unwrap();
        assert!(first.username.starts_with("duck-"));
        assert!(valid_username(&first.username));
        assert_eq!(first.display_name, "Donald");
        assert_eq!(first.role, Role::User);
        let again =
            sign_in_external(&db, 3, "https://idp", "sub-1", Some("renamed"), None).unwrap();
        assert_eq!(again.id, first.id);
        let other_issuer =
            sign_in_external(&db, 4, "https://other", "sub-1", Some("duck"), None).unwrap();
        assert!(![first.username.as_str(), "duck"].contains(&other_issuer.username.as_str()));
        let password_user = verify_login(&db, "duck", PW).unwrap();
        assert_ne!(password_user.user.id, first.id);
    }

    #[test]
    fn external_usernames_are_valid() {
        assert_eq!(username_base(Some("Ann.Lee@example.org")), "ann.lee");
        assert_eq!(username_base(Some("x")), "user");
        assert_eq!(username_base(None), "user");
        assert_eq!(username_base(Some(&"a".repeat(40))).len(), 25);
    }

    #[test]
    fn suffixed_usernames_fit() {
        let db = open_in_memory();
        let base = "a".repeat(40);
        sign_in_external(&db, 1, "https://idp", "sub-1", Some(&base), None).unwrap();
        let u = sign_in_external(&db, 2, "https://idp", "sub-2", Some(&base), None).unwrap();
        assert_eq!(u.username.len(), 32);
        assert!(valid_username(&u.username));
    }

    #[test]
    fn deleting_an_account_drops_its_identity() {
        let db = open_in_memory();
        let u = sign_in_external(&db, 1, "https://idp", "sub-1", Some("ann"), None).unwrap();
        delete_user(&db, &u.username).unwrap();
        let again = sign_in_external(&db, 2, "https://idp", "sub-1", Some("ann"), None).unwrap();
        assert_ne!(again.id, u.id);
        assert_eq!(again.username, "ann");
    }

    const PW: &str = "correct horse";

    #[test]
    fn create_and_login() {
        let db = open_in_memory();
        let u = create_user(&db, 0, "duck", "Duck", PW).unwrap();
        assert_eq!(verify_login(&db, "duck", PW).unwrap().user.id, u.id);
        assert!(matches!(
            verify_login(&db, "duck", "wrong pass!!"),
            Err(AccountError::BadCredentials)
        ));
        assert!(matches!(
            verify_login(&db, "nobody", PW),
            Err(AccountError::BadCredentials)
        ));
        assert_eq!(find_by_id(&db, &u.id).unwrap(), u);
        assert!(matches!(
            find_by_id(&db, "nope"),
            Err(AccountError::NotFound)
        ));
        assert_eq!(list_users(&db), vec![u]);
    }

    #[test]
    fn username_is_case_insensitive() {
        let db = open_in_memory();
        let u = create_user(&db, 0, "Duck", "", PW).unwrap();
        assert_eq!(u.display_name, "duck");
        assert_eq!(verify_login(&db, "DUCK", PW).unwrap().user.username, "duck");
        assert!(matches!(
            create_user(&db, 0, "dUcK", "", PW),
            Err(AccountError::UsernameTaken)
        ));
    }

    #[test]
    fn validation() {
        let db = open_in_memory();
        for bad in ["ab", "has space", &"a".repeat(33), "bad/char"] {
            assert!(
                matches!(
                    create_user(&db, 0, bad, "", PW),
                    Err(AccountError::InvalidUsername)
                ),
                "{bad}"
            );
        }
        // Unicode lower-casing would fold the Kelvin sign into an ASCII 'k'.
        assert!(matches!(
            create_user(&db, 0, "duc\u{212A}", "", PW),
            Err(AccountError::InvalidUsername)
        ));
        assert!(matches!(
            create_user(&db, 0, "okname", "", "short"),
            Err(AccountError::WeakPassword)
        ));
        assert!(
            create_user(&db, 0, &"a".repeat(32), "  Trim Me ", PW)
                .is_ok_and(|u| u.display_name == "Trim Me")
        );
    }

    #[test]
    fn password_not_stored_plain() {
        let db = open_in_memory();
        create_user(&db, 0, "duck", "", PW).unwrap();
        let h: String = db
            .lock()
            .unwrap()
            .query_row(
                "SELECT password_hash FROM users WHERE username='duck'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert_ne!(h, PW);
    }

    fn insert_session(db: &Db, user_id: &str) {
        db.lock()
            .unwrap()
            .execute(
                "INSERT INTO sessions(id,user_id,created_at) VALUES('s1',?,0)",
                [user_id],
            )
            .unwrap();
    }

    #[test]
    fn reset_password_revokes_sessions_and_old_password() {
        let db = open_in_memory();
        let u = create_user(&db, 0, "duck", "", PW).unwrap();
        insert_session(&db, &u.id);
        let new = reset_password(&db, "duck").unwrap();
        assert_eq!(new.len(), 20);
        assert!(new.chars().all(|c| c.is_ascii_alphanumeric()));
        let revoked: i64 = db
            .lock()
            .unwrap()
            .query_row("SELECT revoked FROM sessions WHERE id='s1'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(revoked, 1);
        assert!(matches!(
            verify_login(&db, "duck", PW),
            Err(AccountError::BadCredentials)
        ));
        assert!(verify_login(&db, "duck", &new).is_ok());
        assert!(matches!(
            reset_password(&db, "ghost"),
            Err(AccountError::NotFound)
        ));
    }

    #[test]
    fn change_password_does_not_overwrite_a_newer_password() {
        let db = open_in_memory();
        let u = create_user(&db, 0, "duck", "", PW).unwrap();
        // A change gets as far as checking the current password ...
        let verified = verify_login(&db, "duck", PW).unwrap();
        // ... the password is reset while the new one is being hashed ...
        let reset = reset_password(&db, "duck").unwrap();
        // ... and the change comes back to store its own.
        let late = hash_password("the late password").unwrap();
        assert!(matches!(
            store_password_if_unchanged(&db, &u.id, verified.password_hash(), &late),
            Err(AccountError::BadCredentials)
        ));
        assert!(verify_login(&db, "duck", &reset).is_ok());
        assert!(matches!(
            verify_login(&db, "duck", "the late password"),
            Err(AccountError::BadCredentials)
        ));

        // With nothing in between, the change goes through.
        change_password(&db, &u.id, &reset, "a newer password").unwrap();
        assert!(verify_login(&db, "duck", "a newer password").is_ok());
    }

    #[test]
    fn verified_login_debug_leaves_the_hash_out() {
        let db = open_in_memory();
        create_user(&db, 0, "duck", "", PW).unwrap();
        let verified = verify_login(&db, "duck", PW).unwrap();
        let shown = format!("{verified:?}");
        assert!(shown.contains("duck"), "{shown}");
        assert!(!shown.contains("argon2"), "{shown}");
        assert!(!shown.contains(verified.password_hash()), "{shown}");
    }

    #[test]
    fn signing_out_everywhere_drops_unredeemed_sign_in_codes() {
        let db = open_in_memory();
        let duck = create_user(&db, 0, "duck", "", PW).unwrap();
        let teal = create_user(&db, 0, "teal", "", PW).unwrap();
        for (hash, user) in [("c1", &duck), ("c2", &duck), ("c3", &teal)] {
            db.lock()
                .unwrap()
                .execute(
                    "INSERT INTO auth_codes(code_hash,user_id,code_challenge,expires_at) VALUES(?,?,'x',9)",
                    [hash, user.id.as_str()],
                )
                .unwrap();
        }
        let left = |db: &Db| -> Vec<String> {
            let conn = db.lock().unwrap();
            let mut stmt = conn
                .prepare("SELECT code_hash FROM auth_codes ORDER BY code_hash")
                .unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.map(Result::unwrap).collect()
        };
        // Codes are not sessions: the count stays what it was.
        assert_eq!(revoke_sessions(&db, "duck").unwrap(), 0);
        assert_eq!(left(&db), ["c3"]);
        reset_password(&db, "teal").unwrap();
        assert!(left(&db).is_empty());
    }

    #[test]
    fn revoke_sessions_counts() {
        let db = open_in_memory();
        let u = create_user(&db, 0, "duck", "", PW).unwrap();
        insert_session(&db, &u.id);
        assert_eq!(revoke_sessions(&db, "Duck").unwrap(), 1);
        assert!(matches!(
            revoke_sessions(&db, "ghost"),
            Err(AccountError::NotFound)
        ));
    }

    #[test]
    fn delete_user_removes_profiles() {
        let db = open_in_memory();
        let u = create_user(&db, 0, "duck", "", PW).unwrap();
        db.lock().unwrap().execute(
            "INSERT INTO profiles(user_id,id,name,content,created_time,updated_time) VALUES(?,'p','n','{}',0,0)",
            [&u.id],
        ).unwrap();
        insert_session(&db, &u.id);
        delete_user(&db, "duck").unwrap();
        let c: i64 = db
            .lock()
            .unwrap()
            .query_row(
                "SELECT (SELECT count(*) FROM profiles)+(SELECT count(*) FROM sessions)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(c, 0);
        assert!(matches!(
            delete_user(&db, "duck"),
            Err(AccountError::NotFound)
        ));
    }

    fn enable_two_step(db: &Db, user: &User) {
        let key = [7u8; 32];
        let setup =
            twostep::begin_setup(db, &key, 1_700_000_000_000, &user.id, &user.username).unwrap();
        let secret = data_encoding::BASE32_NOPAD
            .decode(setup.secret.as_bytes())
            .unwrap();
        let code = crate::totp::code_at(&secret, crate::totp::step_at(1_700_000_000_000));
        twostep::confirm_setup(db, &key, 1_700_000_000_000, &user.id, &code).unwrap();
    }

    #[test]
    fn new_accounts_are_users() {
        let db = open_in_memory();
        let u = create_user(&db, 0, "duck", "Duck", PW).unwrap();
        assert_eq!(u.role, Role::User);
        assert_eq!(verify_login(&db, "duck", PW).unwrap().user.role, Role::User);
        assert_eq!(find_by_id(&db, &u.id).unwrap().role, Role::User);
        assert_eq!(list_users(&db)[0].role, Role::User);
    }

    #[test]
    fn admin_needs_two_step() {
        let db = open_in_memory();
        let u = create_user(&db, 0, "duck", "Duck", PW).unwrap();
        assert!(matches!(
            set_role(&db, "duck", Role::Admin),
            Err(AccountError::NeedsTwoStep)
        ));
        assert_eq!(find_by_id(&db, &u.id).unwrap().role, Role::User);
        enable_two_step(&db, &u);
        set_role(&db, "duck", Role::Admin).unwrap();
        assert_eq!(find_by_id(&db, &u.id).unwrap().role, Role::Admin);
    }

    #[test]
    fn set_role_unknown_user() {
        let db = open_in_memory();
        assert!(matches!(
            set_role(&db, "ghost", Role::User),
            Err(AccountError::NotFound)
        ));
        let u = create_user(&db, 0, "duck", "Duck", PW).unwrap();
        enable_two_step(&db, &u);
        set_role(&db, "Duck", Role::Admin).unwrap();
        assert_eq!(find_by_id(&db, &u.id).unwrap().role, Role::Admin);
    }

    #[test]
    fn demotion_ends_the_unlock() {
        let db = open_in_memory();
        let u = create_user(&db, 0, "duck", "Duck", PW).unwrap();
        enable_two_step(&db, &u);
        set_role(&db, "duck", Role::Admin).unwrap();
        db.lock()
            .unwrap()
            .execute(
                "INSERT INTO web_sessions(token_hash,user_id,expires_at,elevated_until) VALUES('h',?,10,99)",
                [&u.id],
            )
            .unwrap();
        set_role(&db, "duck", Role::User).unwrap();
        let until: i64 = db
            .lock()
            .unwrap()
            .query_row(
                "SELECT elevated_until FROM web_sessions WHERE token_hash='h'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(until, 0);
    }

    #[test]
    fn disable_two_step_demotes_admin() {
        let db = open_in_memory();
        let u = create_user(&db, 0, "duck", "Duck", PW).unwrap();
        assert_eq!(
            disable_two_step(&db, "duck").unwrap(),
            twostep::Removed {
                had_two_step: false,
                demoted: false
            }
        );
        enable_two_step(&db, &u);
        set_role(&db, "duck", Role::Admin).unwrap();
        assert_eq!(
            disable_two_step(&db, "duck").unwrap(),
            twostep::Removed {
                had_two_step: true,
                demoted: true
            }
        );
        assert_eq!(find_by_id(&db, &u.id).unwrap().role, Role::User);
        assert!(!twostep::is_enabled(&db, &u.id).unwrap());
        assert!(matches!(
            disable_two_step(&db, "ghost"),
            Err(AccountError::NotFound)
        ));
    }

    #[test]
    fn check_password_works() {
        let db = open_in_memory();
        let u = create_user(&db, 0, "duck", "Duck", PW).unwrap();
        assert!(check_password(&db, &u.id, PW).is_ok());
        assert!(matches!(
            check_password(&db, &u.id, "wrong pass!!"),
            Err(AccountError::BadCredentials)
        ));
        assert!(matches!(
            check_password(&db, "nope", PW),
            Err(AccountError::NotFound)
        ));
    }

    #[test]
    fn list_accounts_reports_role_and_two_step() {
        let db = open_in_memory();
        let a = create_user(&db, 5, "duck", "Duck", PW).unwrap();
        let b = create_user(&db, 7, "teal", "Teal", PW).unwrap();
        enable_two_step(&db, &a);
        set_role(&db, "duck", Role::Admin).unwrap();
        let rows = list_accounts(&db).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].user.id, a.id);
        assert_eq!(rows[0].user.role, Role::Admin);
        assert!(rows[0].two_step);
        assert_eq!(rows[0].created_at, 5);
        assert_eq!(rows[1].user.id, b.id);
        assert_eq!(rows[1].user.role, Role::User);
        assert!(!rows[1].two_step);
        assert_eq!(rows[1].created_at, 7);
    }
}

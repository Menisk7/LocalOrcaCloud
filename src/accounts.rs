use crate::db::{Db, lock};
use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use rand::Rng;
use rand::distributions::Alphanumeric;
use rand::rngs::OsRng;
use rusqlite::{OptionalExtension, params};
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub id: String,
    pub username: String,
    pub display_name: String,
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
        Ok(_) => Ok(User { id, username, display_name }),
        Err(rusqlite::Error::SqliteFailure(e, _))
            if e.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            Err(AccountError::UsernameTaken)
        }
        Err(e) => Err(e.into()),
    }
}

pub fn verify_login(db: &Db, username: &str, password: &str) -> Result<User, AccountError> {
    let username = username.to_ascii_lowercase();
    let row = {
        let conn = lock(db);
        conn.query_row(
            "SELECT id, display_name, password_hash FROM users WHERE username=?",
            [&username],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?
    };
    match row {
        Some((id, display_name, hash)) if verify_hash(&hash, password) => Ok(User {
            id,
            username,
            display_name,
        }),
        Some(_) => Err(AccountError::BadCredentials),
        None => {
            verify_hash(dummy_hash(), password);
            Err(AccountError::BadCredentials)
        }
    }
}

pub fn find_by_id(db: &Db, id: &str) -> Result<User, AccountError> {
    let conn = lock(db);
    conn.query_row(
        "SELECT id, username, display_name FROM users WHERE id=?",
        [id],
        row_to_user,
    )
    .optional()?
    .ok_or(AccountError::NotFound)
}

fn row_to_user(r: &rusqlite::Row) -> rusqlite::Result<User> {
    Ok(User {
        id: r.get(0)?,
        username: r.get(1)?,
        display_name: r.get(2)?,
    })
}

pub fn list_users(db: &Db) -> Vec<User> {
    let conn = lock(db);
    let Ok(mut stmt) =
        conn.prepare("SELECT id, username, display_name FROM users ORDER BY username")
    else {
        return Vec::new();
    };
    stmt.query_map([], row_to_user)
        .map(|rows| rows.filter_map(Result::ok).collect())
        .unwrap_or_default()
}

/// Replaces the password of `user_id` after checking `current`. Desktop
/// sessions are kept, so OrcaSlicer stays signed in.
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
    lock(db).execute(
        "UPDATE users SET password_hash=? WHERE id=?",
        params![new_hash, user_id],
    )?;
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
    let new_pw: String = OsRng
        .sample_iter(&Alphanumeric)
        .take(20)
        .map(char::from)
        .collect();
    let hash = hash_password(&new_pw)?;
    let mut conn = lock(db);
    let id = user_id(&conn, username)?;
    let tx = conn.transaction()?;
    tx.execute(
        "UPDATE users SET password_hash=? WHERE id=?",
        params![hash, id],
    )?;
    sign_out_everywhere(&tx, &id)?;
    tx.commit()?;
    Ok(new_pw)
}

pub fn delete_user(db: &Db, username: &str) -> Result<(), AccountError> {
    let conn = lock(db);
    let id = user_id(&conn, username)?;
    conn.execute("DELETE FROM users WHERE id=?", [id])?;
    Ok(())
}

/// Revokes the desktop sessions of `user_id` and ends its cloud-pane sessions,
/// pending pane handoffs included. Returns how many sessions that ended.
fn sign_out_everywhere(conn: &rusqlite::Connection, user_id: &str) -> rusqlite::Result<usize> {
    let desktop = conn.execute("UPDATE sessions SET revoked=1 WHERE user_id=?", [user_id])?;
    let pane = conn.execute("DELETE FROM web_sessions WHERE user_id=?", [user_id])?;
    conn.execute("DELETE FROM web_handoffs WHERE user_id=?", [user_id])?;
    Ok(desktop + pane)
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

    const PW: &str = "correct horse";

    #[test]
    fn create_and_login() {
        let db = open_in_memory();
        let u = create_user(&db, 0, "duck", "Duck", PW).unwrap();
        assert_eq!(verify_login(&db, "duck", PW).unwrap().id, u.id);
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
        assert_eq!(verify_login(&db, "DUCK", PW).unwrap().username, "duck");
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
}

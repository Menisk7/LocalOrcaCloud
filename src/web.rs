//! Web sessions for OrcaSlicer's cloud pane. The desktop mints a one-time
//! handoff token (`POST /api/v1/account/web-session-handoff`); the pane trades
//! it for a cookie session. Tokens are stored only as SHA-256 hashes.

use crate::accounts::User;
use crate::db::{Db, lock};
use crate::tokens::{random_token, sha256_hex};
use rusqlite::{OptionalExtension, params};

pub const HANDOFF_TTL_MS: i64 = 120_000;
pub const SESSION_TTL_MS: i64 = 30 * 24 * 3600 * 1000;

/// A one-time token the cloud pane exchanges for a web session.
/// `desktop_session` is the slicer session that asked for it.
pub fn issue_handoff(
    db: &Db,
    now_ms: i64,
    user_id: &str,
    desktop_session: &str,
) -> rusqlite::Result<String> {
    let token = random_token();
    let conn = lock(db);
    conn.execute("DELETE FROM web_handoffs WHERE expires_at < ?", [now_ms])?;
    conn.execute(
        "INSERT INTO web_handoffs(token_hash, user_id, expires_at, desktop_session)
         VALUES(?,?,?,?)",
        params![
            sha256_hex(&token),
            user_id,
            now_ms + HANDOFF_TTL_MS,
            desktop_session
        ],
    )?;
    Ok(token)
}

/// Consumes a handoff token (single use) and opens a web session for its user.
/// Returns the session cookie value, or `None` for an unknown, used or expired token.
pub fn redeem_handoff(db: &Db, now_ms: i64, token: &str) -> rusqlite::Result<Option<String>> {
    let mut conn = lock(db);
    let tx = conn.transaction()?;
    let row: Option<(String, i64, i64, Option<String>)> = tx
        .query_row(
            "SELECT user_id, expires_at, used, desktop_session
             FROM web_handoffs WHERE token_hash=?",
            [sha256_hex(token)],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((user_id, expires_at, used, desktop_session)) = row else {
        return Ok(None);
    };
    tx.execute(
        "UPDATE web_handoffs SET used=1 WHERE token_hash=?",
        [sha256_hex(token)],
    )?;
    if used != 0 || now_ms > expires_at {
        tx.commit()?;
        return Ok(None);
    }
    let session = random_token();
    tx.execute("DELETE FROM web_sessions WHERE expires_at < ?", [now_ms])?;
    tx.execute(
        "INSERT INTO web_sessions(token_hash, user_id, expires_at, desktop_session)
         VALUES(?,?,?,?)",
        params![
            sha256_hex(&session),
            user_id,
            now_ms + SESSION_TTL_MS,
            desktop_session
        ],
    )?;
    tx.commit()?;
    Ok(Some(session))
}

/// A live pane session: who it belongs to and until when it is unlocked for admin work.
#[derive(Debug, Clone)]
pub struct PaneSession {
    pub user: User,
    pub token_hash: String,
    pub elevated_until: i64,
}

/// The pane session behind a cookie value, if it is live.
pub fn session(db: &Db, now_ms: i64, session: &str) -> rusqlite::Result<Option<PaneSession>> {
    let token_hash = sha256_hex(session);
    lock(db)
        .query_row(
            "SELECT u.id, u.username, u.display_name, u.role, s.elevated_until
             FROM web_sessions s JOIN users u ON u.id = s.user_id
             WHERE s.token_hash=? AND s.expires_at >= ?",
            params![token_hash, now_ms],
            |r| {
                Ok(PaneSession {
                    user: User::from_row(r)?,
                    token_hash: token_hash.clone(),
                    elevated_until: r.get(4)?,
                })
            },
        )
        .optional()
}

/// The user behind a web session cookie, if it is live.
pub fn session_user(db: &Db, now_ms: i64, session_cookie: &str) -> rusqlite::Result<Option<User>> {
    Ok(session(db, now_ms, session_cookie)?.map(|s| s.user))
}

/// Ends a web session (sign-out of the pane). With `with_slicer` it also
/// revokes the slicer session the pane was opened from: the slicer's next
/// request and its refresh are then refused, and it signs itself out.
pub fn end_session(db: &Db, session: &str, with_slicer: bool) -> rusqlite::Result<()> {
    let hash = sha256_hex(session);
    let mut conn = lock(db);
    let tx = conn.transaction()?;
    if with_slicer {
        // The user check keeps a pane session from ever touching another
        // account's slicer session.
        tx.execute(
            "UPDATE sessions SET revoked=1 WHERE revoked=0 AND (id, user_id) =
               (SELECT desktop_session, user_id FROM web_sessions WHERE token_hash=?)",
            [&hash],
        )?;
    }
    tx.execute("DELETE FROM web_sessions WHERE token_hash=?", [&hash])?;
    tx.commit()
}

/// Profile summary for the pane's list.
#[derive(Debug, serde::Serialize)]
pub struct ProfileSummary {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub inherits: String,
    pub created_time: i64,
    pub updated_time: i64,
}

/// Live (not deleted) profiles of a user, newest first.
pub fn list_profiles(db: &Db, user_id: &str) -> rusqlite::Result<Vec<ProfileSummary>> {
    let conn = lock(db);
    let mut stmt = conn.prepare(
        "SELECT id, name, content, created_time, updated_time FROM profiles
         WHERE user_id=? AND deleted=0 ORDER BY updated_time DESC",
    )?;
    let rows = stmt.query_map([user_id], |r| {
        let content: String = r.get(2)?;
        let v: serde_json::Value = serde_json::from_str(&content).unwrap_or_default();
        let field = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        Ok(ProfileSummary {
            id: r.get(0)?,
            name: r.get(1)?,
            kind: field("type"),
            inherits: field("inherits"),
            created_time: r.get(3)?,
            updated_time: r.get(4)?,
        })
    })?;
    rows.collect()
}

/// One live profile with its full content.
pub fn get_profile(
    db: &Db,
    user_id: &str,
    id: &str,
) -> rusqlite::Result<Option<serde_json::Value>> {
    lock(db)
        .query_row(
            "SELECT id, name, content, created_time, updated_time FROM profiles
             WHERE user_id=? AND id=? AND deleted=0",
            params![user_id, id],
            |r| {
                let content: String = r.get(2)?;
                Ok(serde_json::json!({
                    "id": r.get::<_, String>(0)?,
                    "name": r.get::<_, String>(1)?,
                    "created_time": r.get::<_, i64>(3)?,
                    "updated_time": r.get::<_, i64>(4)?,
                    "content": serde_json::from_str::<serde_json::Value>(&content).unwrap_or_default(),
                }))
            },
        )
        .optional()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::{Role, create_user};
    use crate::db::open_in_memory;

    #[test]
    fn session_reports_role_and_unlock() {
        let db = open_in_memory();
        let u = create_user(&db, 0, "duck", "Duck", "correct horse").unwrap();
        let handoff = issue_handoff(&db, 1_000, &u.id, "desk").unwrap();
        let cookie = redeem_handoff(&db, 1_000, &handoff).unwrap().unwrap();
        let s = session(&db, 2_000, &cookie).unwrap().unwrap();
        assert_eq!(s.user.id, u.id);
        assert_eq!(s.user.role, Role::User);
        assert_eq!(s.elevated_until, 0);
        assert_eq!(s.token_hash, sha256_hex(&cookie));
        lock(&db)
            .execute("UPDATE users SET role='admin'", [])
            .unwrap();
        let s = session(&db, 2_000, &cookie).unwrap().unwrap();
        assert_eq!(s.user.role, Role::Admin);
        assert_eq!(
            session_user(&db, 2_000, &cookie).unwrap().unwrap().role,
            Role::Admin
        );
        assert!(session(&db, 2_000, "bogus").unwrap().is_none());
    }
}

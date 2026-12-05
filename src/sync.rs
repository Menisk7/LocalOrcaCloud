//! Preset store: pull, push, force-push and delete, all scoped to one user.
//!
//! `updated_time` is a per-user, strictly increasing Unix-seconds version
//! (`max(now_ms / 1000, highest-existing + 1)`; seconds because the slicer reads
//! these as 32-bit ints, tombstones included). It serves as the
//! optimistic-concurrency token and as the pull cursor. Every write runs in a
//! `BEGIN IMMEDIATE` transaction so version assignment and the conflict check
//! are atomic.

use crate::db::Db;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

pub const CONFLICT_STALE: i32 = -1;
pub const CONFLICT_DUPLICATE: i32 = -2;
pub const CONFLICT_DELETED: i32 = -3;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub content: Value,
    pub created_time: i64,
    pub updated_time: i64,
}

#[derive(Debug, PartialEq)]
pub enum Pull {
    NotModified,
    Changes {
        next_cursor: i64,
        upserts: Vec<Profile>,
        deletes: Vec<String>,
    },
}

#[derive(Debug, Deserialize)]
pub struct PushRequest {
    pub id: String,
    pub name: String,
    pub content: Value,
    #[serde(default, deserialize_with = "string_or_number")]
    pub original_updated_time: Option<i64>,
}

fn string_or_number<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum V {
        N(i64),
        S(String),
    }
    match Option::<V>::deserialize(d)? {
        None => Ok(None),
        Some(V::N(n)) => Ok(Some(n)),
        Some(V::S(s)) => s
            .trim()
            .parse()
            .map(Some)
            .map_err(|_| serde::de::Error::custom("original_updated_time is not an integer")),
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ServerProfile {
    pub id: String,
    pub name: String,
    pub updated_time: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Conflict {
    pub code: i32,
    pub server_profile: Option<ServerProfile>,
}

/// Why a push did not succeed: an expected version conflict, or a store failure.
#[derive(Debug)]
pub enum PushError {
    Conflict(Conflict),
    Store(rusqlite::Error),
}

impl From<rusqlite::Error> for PushError {
    fn from(e: rusqlite::Error) -> Self {
        PushError::Store(e)
    }
}

fn lock(db: &Db) -> std::sync::MutexGuard<'_, Connection> {
    db.lock().unwrap_or_else(|p| p.into_inner())
}

/// All ids and times are the caller's; no query below ever omits `user_id`.
pub fn pull(db: &Db, user_id: &str, cursor: Option<i64>) -> Result<Pull, rusqlite::Error> {
    let conn = lock(db);
    let max: i64 = conn.query_row(
        "SELECT COALESCE(MAX(updated_time),0) FROM profiles WHERE user_id=?1",
        [user_id],
        |r| r.get(0),
    )?;
    let Some(cursor) = cursor else {
        let mut st = conn.prepare(
            "SELECT id,name,content,created_time,updated_time FROM profiles
             WHERE user_id=?1 AND deleted=0 ORDER BY updated_time",
        )?;
        let upserts = st
            .query_map([user_id], row_profile)?
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(Pull::Changes {
            next_cursor: max,
            upserts,
            deletes: vec![],
        });
    };
    if max <= cursor {
        return Ok(Pull::NotModified);
    }
    let mut st = conn.prepare(
        "SELECT id,name,content,created_time,updated_time,deleted FROM profiles
         WHERE user_id=?1 AND updated_time>?2 ORDER BY updated_time",
    )?;
    let rows = st.query_map(params![user_id, cursor], |r| {
        Ok((row_profile(r)?, r.get::<_, i64>(5)? != 0))
    })?;
    let (mut upserts, mut deletes) = (vec![], vec![]);
    for row in rows {
        let (p, deleted) = row?;
        if deleted {
            deletes.push(p.id);
        } else {
            upserts.push(p);
        }
    }
    Ok(Pull::Changes {
        next_cursor: max,
        upserts,
        deletes,
    })
}

fn row_profile(r: &rusqlite::Row<'_>) -> rusqlite::Result<Profile> {
    let content: String = r.get(2)?;
    Ok(Profile {
        id: r.get(0)?,
        name: r.get(1)?,
        content: serde_json::from_str(&content).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(e))
        })?,
        created_time: r.get(3)?,
        updated_time: r.get(4)?,
    })
}

fn next_version(tx: &Transaction, now_ms: i64, user_id: &str) -> rusqlite::Result<i64> {
    let max: i64 = tx.query_row(
        "SELECT COALESCE(MAX(updated_time),0) FROM profiles WHERE user_id=?1",
        [user_id],
        |r| r.get(0),
    )?;
    Ok((now_ms / 1000).max(max + 1))
}

struct Existing {
    name: String,
    updated_time: i64,
    deleted: bool,
}

fn existing(tx: &Transaction, user_id: &str, id: &str) -> rusqlite::Result<Option<Existing>> {
    tx.query_row(
        "SELECT name,updated_time,deleted FROM profiles WHERE user_id=?1 AND id=?2",
        params![user_id, id],
        |r| {
            Ok(Existing {
                name: r.get(0)?,
                updated_time: r.get(1)?,
                deleted: r.get::<_, i64>(2)? != 0,
            })
        },
    )
    .optional()
}

fn conflict(code: i32, id: &str, e: Option<&Existing>) -> PushError {
    PushError::Conflict(Conflict {
        code,
        server_profile: e.map(|e| ServerProfile {
            id: id.to_string(),
            name: e.name.clone(),
            updated_time: e.updated_time,
        }),
    })
}

/// Returns the new `updated_time`.
pub fn push(
    db: &Db,
    now_ms: i64,
    user_id: &str,
    req: &PushRequest,
    force: bool,
) -> Result<i64, PushError> {
    let mut conn = lock(db);
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let row = existing(&tx, user_id, &req.id)?;
    // Decide: insert / update / conflict.
    enum Action {
        Insert,
        Update { revive: bool },
    }
    let action = match (&row, force, req.original_updated_time) {
        (None, _, _) => Action::Insert,
        (Some(e), true, _) => Action::Update { revive: e.deleted },
        (Some(e), false, None) => {
            return Err(if e.deleted {
                conflict(CONFLICT_DELETED, &req.id, None)
            } else {
                conflict(CONFLICT_DUPLICATE, &req.id, Some(e))
            });
        }
        (Some(e), false, Some(orig)) => {
            if e.deleted {
                return Err(conflict(CONFLICT_DELETED, &req.id, None));
            }
            if e.updated_time != orig {
                return Err(conflict(CONFLICT_STALE, &req.id, Some(e)));
            }
            Action::Update { revive: false }
        }
    };
    let new = next_version(&tx, now_ms, user_id)?;
    let content = serde_json::to_string(&req.content).expect("Value serializes");
    match action {
        Action::Insert => tx.execute(
            "INSERT INTO profiles(user_id,id,name,content,created_time,updated_time,deleted)
             VALUES(?1,?2,?3,?4,?5,?5,0)",
            params![user_id, req.id, req.name, content, new],
        )?,
        Action::Update { revive } => tx.execute(
            "UPDATE profiles SET name=?3, content=?4, updated_time=?5, deleted=0,
               created_time=CASE WHEN ?6 THEN ?5 ELSE created_time END
             WHERE user_id=?1 AND id=?2",
            params![user_id, req.id, req.name, content, new, revive],
        )?,
    };
    tx.commit()?;
    Ok(new)
}

/// `true` when a live row was tombstoned; `false` when there was nothing to delete.
pub fn delete(db: &Db, now_ms: i64, user_id: &str, id: &str) -> Result<bool, rusqlite::Error> {
    let mut conn = lock(db);
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    match existing(&tx, user_id, id)? {
        Some(e) if !e.deleted => {
            let new = next_version(&tx, now_ms, user_id)?;
            tx.execute(
                "UPDATE profiles SET deleted=1, updated_time=?3 WHERE user_id=?1 AND id=?2",
                params![user_id, id, new],
            )?;
            tx.commit()?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

use anyhow::Context;
use rusqlite::Connection;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

pub type Db = Arc<Mutex<Connection>>;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS users(
  id TEXT PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  display_name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS auth_codes(
  code_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  code_challenge TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sessions(
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS refresh_tokens(
  token_hash TEXT PRIMARY KEY,
  session_id TEXT NOT NULL REFERENCES sessions ON DELETE CASCADE,
  issued_at INTEGER NOT NULL,
  used_at INTEGER);
CREATE TABLE IF NOT EXISTS profiles(
  user_id TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  id TEXT NOT NULL,
  name TEXT NOT NULL,
  content TEXT NOT NULL,
  created_time INTEGER NOT NULL,
  updated_time INTEGER NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(user_id, id));
CREATE INDEX IF NOT EXISTS idx_profiles_user_updated ON profiles(user_id, updated_time);
CREATE TABLE IF NOT EXISTS web_handoffs(
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  expires_at INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS web_sessions(
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS meta(
  key TEXT PRIMARY KEY,
  value BLOB NOT NULL);
PRAGMA user_version = 1;
";

/// Locks the connection, recovering from poison: a panic in one request must
/// not turn every later request into a 500. SQLite itself stays consistent
/// (an interrupted transaction is rolled back when its guard drops).
pub fn lock(db: &Db) -> MutexGuard<'_, Connection> {
    db.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn open(path: &Path) -> anyhow::Result<Db> {
    // Create the file with 0600 before SQLite touches it.
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    init(&conn)?;
    Ok(Arc::new(Mutex::new(conn)))
}

pub fn open_in_memory() -> Db {
    let conn = Connection::open_in_memory().expect("open in-memory sqlite");
    init(&conn).expect("init schema");
    Arc::new(Mutex::new(conn))
}

fn init(conn: &Connection) -> anyhow::Result<()> {
    conn.pragma_update(None, "foreign_keys", "ON")?;
    // Temp tables/indices in memory: the container root filesystem is read-only.
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    conn.execute_batch(SCHEMA)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn open_creates_schema_and_0600_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("loc.db");
        let db = open(&p).unwrap();
        let v: i64 = db
            .lock()
            .unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 1);
        // temp files must not land on a read-only root filesystem
        let ts: i64 = db
            .lock()
            .unwrap()
            .query_row("PRAGMA temp_store", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ts, 2);
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(db);
        open(&p).unwrap();
    }

    #[test]
    fn in_memory_has_tables_and_fk_cascade() {
        let db = open_in_memory();
        let c = db.lock().unwrap();
        c.execute("INSERT INTO users VALUES('u','n','N','h',1)", [])
            .unwrap();
        c.execute(
            "INSERT INTO sessions(id,user_id,created_at) VALUES('s','u',1)",
            [],
        )
        .unwrap();
        c.execute("DELETE FROM users", []).unwrap();
        let n: i64 = c
            .query_row("SELECT count(*) FROM sessions", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
    }
}

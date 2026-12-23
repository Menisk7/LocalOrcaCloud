use anyhow::Context;
use rusqlite::Connection;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

pub type Db = Arc<Mutex<Connection>>;

/// Schema version stamped into `PRAGMA user_version` once migrations have run.
pub const SCHEMA_VERSION: i64 = 6;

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
    migrate(conn)?;
    Ok(())
}

fn has_column(conn: &Connection, table: &str, col: &str) -> rusqlite::Result<bool> {
    let mut st = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut names = st.query_map([], |r| r.get::<_, String>(1))?;
    names.try_fold(false, |found, n| Ok(found || n? == col))
}

/// Brings any database up to `SCHEMA_VERSION`. It inspects what is actually
/// there and never trusts the stored version number, so it is safe to run on
/// every start and on files that were restamped or only partly upgraded.
fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    let tx = conn.unchecked_transaction()?;
    if !has_column(&tx, "users", "role")? {
        tx.execute_batch(
            "ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user' \
             CHECK(role IN ('admin','user'))",
        )?;
    }
    if !has_column(&tx, "web_sessions", "elevated_until")? {
        tx.execute_batch(
            "ALTER TABLE web_sessions ADD COLUMN elevated_until INTEGER NOT NULL DEFAULT 0",
        )?;
    }
    // The slicer session a pane session was opened from, so that "Sign out"
    // in the pane can end both. NULL for rows written before this existed.
    for table in ["web_handoffs", "web_sessions"] {
        if !has_column(&tx, table, "desktop_session")? {
            tx.execute_batch(&format!(
                "ALTER TABLE {table} ADD COLUMN desktop_session TEXT"
            ))?;
        }
    }
    if !has_column(&tx, "web_sessions", "unlock_epoch")? {
        tx.execute_batch(
            "ALTER TABLE web_sessions ADD COLUMN unlock_epoch INTEGER NOT NULL DEFAULT 0",
        )?;
    }
    // One row per account that has started or finished setting up two-step
    // verification; `confirmed = 1` means it is on. An admin always has a
    // confirmed row here. Four places keep that true:
    // `accounts::set_role_by_id` (no admin role without the row),
    // `twostep::remove` (removing the row also takes the role away),
    // `twostep::remove_unless_admin` (an admin cannot remove it themselves)
    // and `admin::unlock` (nothing is unlocked for an admin without it).
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS user_totp(
           user_id TEXT PRIMARY KEY REFERENCES users ON DELETE CASCADE,
           secret_enc BLOB NOT NULL,
           confirmed INTEGER NOT NULL DEFAULT 0,
           last_step INTEGER NOT NULL DEFAULT 0,
           failures INTEGER NOT NULL DEFAULT 0,
           locked_until INTEGER NOT NULL DEFAULT 0,
           created_at INTEGER NOT NULL,
           enabled_at INTEGER);",
    )?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS oidc_identities(
           issuer TEXT NOT NULL,
           subject TEXT NOT NULL,
           user_id TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
           created_at INTEGER NOT NULL,
           PRIMARY KEY(issuer, subject));",
    )?;
    // GitHub plugins (version 4). A source is one watched repository, shared
    // by every account that subscribed to it. `id` is a UUID v5 of the
    // repository. `assets`, `changelog` and `built` hold JSON text;
    // `built` lists `[{version, sha, file}]`, newest first. `import_name` is
    // the Python import name of a plugin built from source. The remaining
    // columns are filled in by the checker. `plugin_http_cache` keeps GitHub
    // answers with their ETag, so unchanged ones are not sent again; with
    // LOC_GITHUB_TOKEN they also do not count against GitHub's request limit.
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS plugin_sources(
           id TEXT PRIMARY KEY,
           owner TEXT NOT NULL,
           repo TEXT NOT NULL,
           kind TEXT NOT NULL,
           name TEXT NOT NULL,
           description TEXT,
           author TEXT,
           latest_version TEXT,
           latest_ref TEXT,
           assets TEXT,
           changelog TEXT,
           import_name TEXT,
           built TEXT,
           checked_at INTEGER,
           error TEXT,
           created_at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS plugin_subscriptions(
           user_id TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
           source_id TEXT NOT NULL REFERENCES plugin_sources ON DELETE CASCADE,
           added_at INTEGER NOT NULL,
           downloaded_version TEXT,
           downloaded_at INTEGER,
           PRIMARY KEY(user_id, source_id));
         CREATE TABLE IF NOT EXISTS plugin_http_cache(
           url TEXT PRIMARY KEY,
           etag TEXT NOT NULL,
           body BLOB NOT NULL,
           fetched_at INTEGER NOT NULL);",
    )?;
    // Version 5: a repository's installable releases and pre-releases (JSON
    // `[{version, tag, prerelease, published_s, notes, assets}]`), and per
    // account whether it takes pre-releases and which version it picked.
    for (table, column, def) in [
        ("plugin_sources", "releases", "TEXT"),
        (
            "plugin_subscriptions",
            "prereleases",
            "INTEGER NOT NULL DEFAULT 0",
        ),
        ("plugin_subscriptions", "chosen_version", "TEXT"),
        ("plugin_subscriptions", "chosen_baseline", "TEXT"),
    ] {
        if !has_column(&tx, table, column)? {
            tx.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {def}"))?;
        }
    }
    // Version 6: passkeys. `cred_id` is the id the authenticator gave the
    // passkey, unique across accounts. `credential` is the `Passkey` of
    // webauthn-rs as JSON: the public key, and the counter and flags of its
    // last use. Nothing in it is secret.
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS passkeys(
           id TEXT PRIMARY KEY,
           user_id TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
           cred_id BLOB NOT NULL UNIQUE,
           name TEXT NOT NULL,
           credential TEXT NOT NULL,
           created_at INTEGER NOT NULL,
           last_used_at INTEGER);
         CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_id);",
    )?;
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    tx.commit()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// The schema as shipped at version 1.
    const V1_SCHEMA: &str = "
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

    /// A version 1 file from before the web pane tables existed.
    const OLD_V1_SCHEMA: &str = "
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
CREATE TABLE IF NOT EXISTS meta(
  key TEXT PRIMARY KEY,
  value BLOB NOT NULL);
PRAGMA user_version = 1;
";

    fn has(conn: &Connection, table: &str, col: &str) -> bool {
        let mut st = conn
            .prepare(&format!("PRAGMA table_info({table})"))
            .unwrap();
        let names: Vec<String> = st
            .query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        names.iter().any(|n| n == col)
    }

    fn version(conn: &Connection) -> i64 {
        conn.query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap()
    }

    fn make_v1_file(path: &Path, schema: &str) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(schema).unwrap();
        conn.execute(
            "INSERT INTO users(id,username,display_name,password_hash,created_at) VALUES('u1','duck','Duck','h',1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO profiles(user_id,id,name,content,created_time,updated_time) VALUES('u1','p1','pla','{}',1,1)",
            [],
        )
        .unwrap();
    }

    #[test]
    fn fresh_db_is_current_version() {
        let db = open_in_memory();
        let c = db.lock().unwrap();
        assert_eq!(version(&c), SCHEMA_VERSION);
        assert_eq!(SCHEMA_VERSION, 6);
        assert!(has(&c, "passkeys", "credential"));
        assert!(has(&c, "oidc_identities", "subject"));
        assert!(has(&c, "plugin_sources", "releases"));
        assert!(has(&c, "plugin_subscriptions", "chosen_baseline"));
        assert!(has(&c, "users", "role"));
        assert!(has(&c, "web_sessions", "elevated_until"));
        assert!(has(&c, "web_sessions", "unlock_epoch"));
        assert!(has(&c, "user_totp", "secret_enc"));
    }

    #[test]
    fn v1_file_upgrades_and_keeps_data() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("loc.db");
        make_v1_file(&p, V1_SCHEMA);
        let db = open(&p).unwrap();
        let c = db.lock().unwrap();
        let role: String = c
            .query_row("SELECT role FROM users WHERE username='duck'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(role, "user");
        let n: i64 = c
            .query_row("SELECT count(*) FROM profiles", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);
        assert!(has(&c, "web_sessions", "elevated_until"));
        assert!(has(&c, "web_sessions", "unlock_epoch"));
        assert_eq!(version(&c), SCHEMA_VERSION);
        assert!(has(&c, "oidc_identities", "subject"));
        assert!(has(&c, "passkeys", "credential"));
    }

    #[test]
    fn old_v1_file_without_web_sessions_upgrades() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("loc.db");
        make_v1_file(&p, OLD_V1_SCHEMA);
        let db = open(&p).unwrap();
        let c = db.lock().unwrap();
        assert!(has(&c, "web_sessions", "elevated_until"));
        assert!(has(&c, "web_sessions", "unlock_epoch"));
        assert_eq!(version(&c), SCHEMA_VERSION);
    }

    /// What turns a version 1 file into a version 2 file from before
    /// `web_sessions.unlock_epoch` was added.
    const EARLY_V2_CHANGES: &str = "
ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('admin','user'));
ALTER TABLE web_sessions ADD COLUMN elevated_until INTEGER NOT NULL DEFAULT 0;
CREATE TABLE user_totp(
  user_id TEXT PRIMARY KEY REFERENCES users ON DELETE CASCADE,
  secret_enc BLOB NOT NULL,
  confirmed INTEGER NOT NULL DEFAULT 0,
  last_step INTEGER NOT NULL DEFAULT 0,
  failures INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  enabled_at INTEGER);
PRAGMA user_version = 2;
";

    #[test]
    fn v2_file_without_unlock_epoch_upgrades() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("loc.db");
        make_v1_file(&p, V1_SCHEMA);
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(EARLY_V2_CHANGES).unwrap();
            conn.execute_batch(
                "UPDATE users SET role='admin';
                 INSERT INTO web_sessions(token_hash,user_id,expires_at,elevated_until) VALUES('t','u1',9,7);
                 INSERT INTO user_totp(user_id,secret_enc,confirmed,created_at) VALUES('u1',x'00',1,1);",
            )
            .unwrap();
            assert_eq!(version(&conn), 2);
            assert!(has(&conn, "web_sessions", "elevated_until"));
            assert!(!has(&conn, "web_sessions", "unlock_epoch"));
        }
        let db = open(&p).unwrap();
        let c = db.lock().unwrap();
        assert!(has(&c, "web_sessions", "unlock_epoch"));
        assert_eq!(version(&c), SCHEMA_VERSION);
        // What the file held is kept, and the new column starts at 0.
        let session: (i64, i64) = c
            .query_row(
                "SELECT elevated_until, unlock_epoch FROM web_sessions WHERE token_hash='t'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(session, (7, 0));
        let kept: (String, i64) = c
            .query_row(
                "SELECT u.role, t.confirmed FROM users u JOIN user_totp t ON t.user_id = u.id",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(kept, ("admin".to_string(), 1));
    }

    #[test]
    fn upgrades_v2_to_current() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("loc.db");
        // A finished version 2 file: the v1 schema plus everything v2 added.
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(V1_SCHEMA).unwrap();
            conn.execute_batch(EARLY_V2_CHANGES).unwrap();
            conn.execute_batch(
                "ALTER TABLE web_sessions ADD COLUMN unlock_epoch INTEGER NOT NULL DEFAULT 0;
                 ALTER TABLE web_handoffs ADD COLUMN desktop_session TEXT;
                 ALTER TABLE web_sessions ADD COLUMN desktop_session TEXT;
                 INSERT INTO users(id,username,display_name,password_hash,created_at) VALUES('u1','duck','Duck','h',1);",
            )
            .unwrap();
            assert_eq!(version(&conn), 2);
        }
        for _ in 0..2 {
            let db = open(&p).unwrap();
            let c = db.lock().unwrap();
            assert_eq!(version(&c), SCHEMA_VERSION);
            assert!(has(&c, "plugin_sources", "import_name"));
            assert!(has(&c, "plugin_sources", "built"));
            assert!(has(&c, "plugin_subscriptions", "downloaded_version"));
            assert!(has(&c, "plugin_http_cache", "etag"));
            let n: i64 = c
                .query_row("SELECT count(*) FROM users WHERE id='u1'", [], |r| r.get(0))
                .unwrap();
            assert_eq!(n, 1);
        }
    }

    #[test]
    fn plugin_subscriptions_cascade() {
        let db = open_in_memory();
        let c = db.lock().unwrap();
        c.execute_batch(
            "INSERT INTO users(id,username,display_name,password_hash,created_at) VALUES('u','n','N','h',1);
             INSERT INTO plugin_sources(id,owner,repo,kind,name,created_at) VALUES('s','o','r','wheel','r',1);
             INSERT INTO plugin_subscriptions(user_id,source_id,added_at) VALUES('u','s',1);",
        )
        .unwrap();
        c.execute("DELETE FROM plugin_sources", []).unwrap();
        let n: i64 = c
            .query_row("SELECT count(*) FROM plugin_subscriptions", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn restamped_to_1_upgrades_again() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("loc.db");
        let db = open(&p).unwrap();
        db.lock()
            .unwrap()
            .execute_batch("PRAGMA user_version = 1;")
            .unwrap();
        drop(db);
        let db = open(&p).unwrap();
        assert_eq!(version(&db.lock().unwrap()), SCHEMA_VERSION);
    }

    /// A version 4 file with a plugin on an account gains the version 5
    /// columns, keeps the row, and the account takes no pre-releases.
    #[test]
    fn upgrades_v4_to_v5() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("loc.db");
        {
            let db = open(&p).unwrap();
            let c = db.lock().unwrap();
            c.execute_batch(
                "ALTER TABLE plugin_sources DROP COLUMN releases;
                 ALTER TABLE plugin_subscriptions DROP COLUMN prereleases;
                 ALTER TABLE plugin_subscriptions DROP COLUMN chosen_version;
                 ALTER TABLE plugin_subscriptions DROP COLUMN chosen_baseline;
                 PRAGMA user_version = 4;
                 INSERT INTO users(id,username,display_name,password_hash,created_at) VALUES('u','n','N','h',1);
                 INSERT INTO plugin_sources(id,owner,repo,kind,name,latest_version,created_at) VALUES('s','o','r','release','r','1.0',1);
                 INSERT INTO plugin_subscriptions(user_id,source_id,added_at,downloaded_version) VALUES('u','s',1,'0.9');",
            )
            .unwrap();
            assert!(!has(&c, "plugin_subscriptions", "prereleases"));
        }
        for _ in 0..2 {
            let db = open(&p).unwrap();
            let c = db.lock().unwrap();
            assert_eq!(version(&c), SCHEMA_VERSION);
            let row: (i64, Option<String>, String) = c
                .query_row(
                    "SELECT prereleases, chosen_version, downloaded_version FROM plugin_subscriptions",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            assert_eq!(row, (0, None, "0.9".to_string()));
        }
    }

    /// A version 5 file gains the passkeys table and keeps its accounts, and
    /// passkeys stored in it are still there after the next start.
    #[test]
    fn upgrades_v5_to_v6() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("loc.db");
        {
            let db = open(&p).unwrap();
            let c = db.lock().unwrap();
            c.execute_batch(
                "DROP TABLE passkeys;
                 PRAGMA user_version = 5;
                 INSERT INTO users(id,username,display_name,password_hash,created_at) VALUES('u','n','N','h',1);",
            )
            .unwrap();
            assert!(!has(&c, "passkeys", "id"));
        }
        for start in 0..2 {
            let db = open(&p).unwrap();
            let c = db.lock().unwrap();
            assert_eq!(version(&c), 6);
            let count = |table: &str| -> i64 {
                c.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                    .unwrap()
            };
            assert_eq!((count("users"), count("passkeys")), (1, start));
            if start == 0 {
                c.execute_batch(
                    "INSERT INTO passkeys(id,user_id,cred_id,name,credential,created_at)
                     VALUES('k','u',x'01','Key','{}',1);",
                )
                .unwrap();
            }
        }
    }

    #[test]
    fn role_check_rejects_other_values() {
        let db = open_in_memory();
        let c = db.lock().unwrap();
        c.execute(
            "INSERT INTO users(id,username,display_name,password_hash,created_at) VALUES('u','n','N','h',1)",
            [],
        )
        .unwrap();
        assert!(
            c.execute("UPDATE users SET role='root' WHERE id='u'", [])
                .is_err()
        );
        c.execute("UPDATE users SET role='admin' WHERE id='u'", [])
            .unwrap();
    }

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
        assert_eq!(v, SCHEMA_VERSION);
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
        c.execute(
            "INSERT INTO users(id,username,display_name,password_hash,created_at) VALUES('u','n','N','h',1)",
            [],
        )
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

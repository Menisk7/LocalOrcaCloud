//! Server settings an admin can change at runtime (stored in `meta`, so the
//! running server sees them on the next request without a restart).

use crate::db::{Db, lock};
use rusqlite::{Connection, OptionalExtension, params};

const REGISTRATION: &str = "registration";

/// Opens (`true`) or closes (`false`) sign-ups. Overrides `LOC_REGISTRATION`.
pub fn set_registration(db: &Db, open: bool) -> rusqlite::Result<()> {
    set_registration_on(&lock(db), open)
}

/// `set_registration` on the caller's connection, so a caller can make it one
/// step of its own transaction.
pub(crate) fn set_registration_on(conn: &Connection, open: bool) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO meta(key, value) VALUES(?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![REGISTRATION, if open { "open" } else { "closed" }],
    )?;
    Ok(())
}

/// Whether sign-ups are open: the admin setting if one was made, else `default`
/// (from `LOC_REGISTRATION`).
pub fn registration_open(db: &Db, default: bool) -> bool {
    let v: Option<String> = lock(db)
        .query_row(
            "SELECT CAST(value AS TEXT) FROM meta WHERE key=?",
            [REGISTRATION],
            |r| r.get(0),
        )
        .optional()
        .unwrap_or(None);
    match v.as_deref() {
        Some("open") => true,
        Some("closed") => false,
        _ => default,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_setting_overrides_default() {
        let db = crate::db::open_in_memory();
        assert!(registration_open(&db, true));
        assert!(!registration_open(&db, false));
        set_registration(&db, false).unwrap();
        assert!(!registration_open(&db, true));
        set_registration(&db, true).unwrap();
        assert!(registration_open(&db, false));
    }
}

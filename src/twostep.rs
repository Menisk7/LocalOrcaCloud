//! Two-step verification state: starting a setup, confirming it, checking a
//! code (with replay protection and a lockout) and removing it. Time is Unix
//! milliseconds, passed in by the caller.

use crate::db::{Db, lock};
use crate::totp::{self, MfaKey};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

/// Wrong codes in a row that lock the account's second step.
pub const MAX_FAILURES: i64 = 5;
/// How long the lock lasts.
pub const LOCK_MS: i64 = 15 * 60_000;
/// How long a started setup can be confirmed.
pub const PENDING_TTL_MS: i64 = 10 * 60_000;

#[derive(Debug, PartialEq, Eq)]
pub enum CodeError {
    NotSetUp,
    AlreadyEnabled,
    Locked,
    Wrong,
    Internal,
}

/// What an authenticator app needs to enrol a new secret.
pub struct Setup {
    /// The secret as base32, for typing in by hand.
    pub secret: String,
    pub otpauth_uri: String,
    /// The `otpauth_uri` as a QR code, ready for an `<img src>`.
    pub qr: String,
}

/// What `remove` found and did.
#[derive(Debug, PartialEq, Eq)]
pub struct Removed {
    /// Two-step verification was on (the same question `is_enabled` asks). A
    /// setup that was started but never confirmed is removed without this.
    pub had_two_step: bool,
    /// The account was an admin and is a normal user now.
    pub demoted: bool,
}

fn internal(e: rusqlite::Error) -> CodeError {
    tracing::error!("two-step store error: {e}");
    CodeError::Internal
}

/// Whether two-step verification is on for the account: its setup was
/// confirmed. Everything that asks this question reads `confirmed`.
pub fn is_enabled(db: &Db, user_id: &str) -> rusqlite::Result<bool> {
    lock(db).query_row(
        "SELECT EXISTS(SELECT 1 FROM user_totp WHERE user_id = ?1 AND confirmed = 1)",
        [user_id],
        |r| r.get(0),
    )
}

/// Whether any account has two-step verification on. Each of them has a
/// secret in the database that only the key file can open.
pub fn any_enabled(db: &Db) -> rusqlite::Result<bool> {
    lock(db).query_row(
        "SELECT EXISTS(SELECT 1 FROM user_totp WHERE confirmed = 1)",
        [],
        |r| r.get(0),
    )
}

/// When two-step verification was turned on, if it is on.
pub fn enabled_at(db: &Db, user_id: &str) -> rusqlite::Result<Option<i64>> {
    let conn = lock(db);
    let at: Option<Option<i64>> = conn
        .query_row(
            "SELECT enabled_at FROM user_totp WHERE user_id = ?1 AND confirmed = 1",
            [user_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(at.flatten())
}

/// Starts (or restarts) enrolment with a fresh secret. A pending setup is
/// replaced; an active one is refused.
pub fn begin_setup(
    db: &Db,
    key: &MfaKey,
    now_ms: i64,
    user_id: &str,
    username: &str,
) -> Result<Setup, CodeError> {
    let secret = totp::new_secret();
    let sealed = totp::seal(key, user_id, &secret);
    {
        let mut conn = lock(db);
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(internal)?;
        let active: bool = tx
            .query_row(
                "SELECT 1 FROM user_totp WHERE user_id = ?1 AND confirmed = 1",
                [user_id],
                |_| Ok(true),
            )
            .optional()
            .map_err(internal)?
            .unwrap_or(false);
        if active {
            return Err(CodeError::AlreadyEnabled);
        }
        tx.execute(
            "INSERT OR REPLACE INTO user_totp(user_id, secret_enc, confirmed, last_step, failures,
                                              locked_until, created_at, enabled_at)
             VALUES (?1, ?2, 0, 0, 0, 0, ?3, NULL)",
            params![user_id, sealed, now_ms],
        )
        .map_err(internal)?;
        tx.commit().map_err(internal)?;
    }
    // The database is free again here: drawing the QR code takes a moment
    // that other requests should not have to wait for.
    let uri = totp::otpauth_uri(username, &secret);
    Ok(Setup {
        secret: totp::base32(&secret),
        qr: totp::qr_data_uri(&uri),
        otpauth_uri: uri,
    })
}

/// Activates a pending setup when `code` is right.
pub fn confirm_setup(
    db: &Db,
    key: &MfaKey,
    now_ms: i64,
    user_id: &str,
    code: &str,
) -> Result<(), CodeError> {
    verify(db, key, now_ms, user_id, code, true)
}

/// Checks a sign-in code against an active setup. A code is accepted once.
pub fn check_code(
    db: &Db,
    key: &MfaKey,
    now_ms: i64,
    user_id: &str,
    code: &str,
) -> Result<(), CodeError> {
    verify(db, key, now_ms, user_id, code, false)
}

struct Row {
    sealed: Vec<u8>,
    confirmed: bool,
    last_step: i64,
    failures: i64,
    locked_until: i64,
    created_at: i64,
}

/// Shared by `confirm_setup` (`confirming`, a pending row) and `check_code`
/// (an active row). Everything happens in one transaction, and a wrong code's
/// counter update is committed before the error is returned.
fn verify(
    db: &Db,
    key: &MfaKey,
    now_ms: i64,
    user_id: &str,
    code: &str,
    confirming: bool,
) -> Result<(), CodeError> {
    let mut conn = lock(db);
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(internal)?;
    let row = tx
        .query_row(
            "SELECT secret_enc, confirmed, last_step, failures, locked_until, created_at
             FROM user_totp WHERE user_id = ?1",
            [user_id],
            |r| {
                Ok(Row {
                    sealed: r.get(0)?,
                    confirmed: r.get::<_, i64>(1)? != 0,
                    last_step: r.get(2)?,
                    failures: r.get(3)?,
                    locked_until: r.get(4)?,
                    created_at: r.get(5)?,
                })
            },
        )
        .optional()
        .map_err(internal)?
        .ok_or(CodeError::NotSetUp)?;
    if confirming {
        if row.confirmed {
            return Err(CodeError::AlreadyEnabled);
        }
        if now_ms - row.created_at > PENDING_TTL_MS {
            return Err(CodeError::NotSetUp);
        }
    } else if !row.confirmed {
        return Err(CodeError::NotSetUp);
    }
    if row.locked_until > now_ms {
        return Err(CodeError::Locked);
    }
    let Some(secret) = totp::open(key, user_id, &row.sealed) else {
        tracing::error!(
            "cannot decrypt the two-step secret of user {user_id}: wrong mfa.key? \
             Run `admin disable-mfa` for this user to reset it"
        );
        return Err(CodeError::Internal);
    };
    match totp::matching_step(&secret, now_ms, code).filter(|s| *s > row.last_step) {
        Some(step) => {
            // Only a confirmation turns two-step verification on: checking
            // a code leaves `confirmed` and `enabled_at` as they are.
            tx.execute(
                "UPDATE user_totp SET last_step = ?2, failures = 0, locked_until = 0,
                        confirmed = CASE WHEN ?3 THEN 1 ELSE confirmed END,
                        enabled_at = CASE WHEN ?3 THEN ?4 ELSE enabled_at END
                 WHERE user_id = ?1",
                params![user_id, step, confirming, now_ms],
            )
            .map_err(internal)?;
            tx.commit().map_err(internal)?;
            Ok(())
        }
        None => {
            let failures = row.failures + 1;
            let (failures, locked_until) = if failures >= MAX_FAILURES {
                (0, now_ms + LOCK_MS)
            } else {
                (failures, 0)
            };
            tx.execute(
                "UPDATE user_totp SET failures = ?2, locked_until = ?3 WHERE user_id = ?1",
                params![user_id, failures, locked_until],
            )
            .map_err(internal)?;
            tx.commit().map_err(internal)?;
            Err(CodeError::Wrong)
        }
    }
}

/// Runs inside the caller's transaction: deletes the row (a pending setup
/// too), sets role 'user' if it was 'admin', and zeroes `elevated_until` on
/// that user's pane sessions.
pub fn remove(conn: &Connection, user_id: &str) -> rusqlite::Result<Removed> {
    let had_two_step = conn.execute(
        "DELETE FROM user_totp WHERE user_id = ?1 AND confirmed = 1",
        [user_id],
    )? > 0;
    conn.execute("DELETE FROM user_totp WHERE user_id = ?1", [user_id])?;
    let demoted = conn.execute(
        "UPDATE users SET role = 'user' WHERE id = ?1 AND role = 'admin'",
        [user_id],
    )? > 0;
    // The count also voids an unlock that is under way (see `admin::unlock_in`).
    conn.execute(
        "UPDATE web_sessions SET elevated_until = 0, unlock_epoch = unlock_epoch + 1
         WHERE user_id = ?1",
        [user_id],
    )?;
    Ok(Removed {
        had_two_step,
        demoted,
    })
}

/// Removes the account's two-step setup unless it is an admin, checked in the
/// same transaction as the removal. `Ok(false)` means refused, nothing changed.
pub fn remove_unless_admin(db: &Db, user_id: &str) -> rusqlite::Result<bool> {
    let mut conn = lock(db);
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let role: Option<String> = tx
        .query_row("SELECT role FROM users WHERE id = ?1", [user_id], |r| {
            r.get(0)
        })
        .optional()?;
    if role.as_deref() == Some("admin") {
        return Ok(false);
    }
    remove(&tx, user_id)?;
    tx.commit()?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::create_user;
    use crate::db::open_in_memory;

    const T0: i64 = 1_700_000_010_000;
    const KEY: MfaKey = [7u8; 32];

    fn user(db: &Db) -> String {
        create_user(db, T0, "duck", "Duck", "correct horse")
            .unwrap()
            .id
    }

    fn setup(db: &Db, key: &MfaKey, now: i64, uid: &str) -> Vec<u8> {
        let s = begin_setup(db, key, now, uid, "duck").unwrap();
        data_encoding::BASE32_NOPAD
            .decode(s.secret.as_bytes())
            .unwrap()
    }

    fn code(secret: &[u8], now: i64) -> String {
        totp::code_at(secret, totp::step_at(now))
    }

    fn enabled(db: &Db, uid: &str) -> Vec<u8> {
        let s = setup(db, &KEY, T0, uid);
        confirm_setup(db, &KEY, T0, uid, &code(&s, T0)).unwrap();
        s
    }

    #[test]
    fn setup_then_confirm_enables() {
        let db = open_in_memory();
        let uid = user(&db);
        assert!(!is_enabled(&db, &uid).unwrap());
        let s = setup(&db, &KEY, T0, &uid);
        assert!(!is_enabled(&db, &uid).unwrap());
        confirm_setup(&db, &KEY, T0, &uid, &code(&s, T0)).unwrap();
        assert!(is_enabled(&db, &uid).unwrap());
        assert_eq!(enabled_at(&db, &uid).unwrap(), Some(T0));
    }

    #[test]
    fn confirm_with_wrong_code_fails() {
        let db = open_in_memory();
        let uid = user(&db);
        let s = setup(&db, &KEY, T0, &uid);
        let right = code(&s, T0);
        let wrong = if right == "000000" {
            "000001"
        } else {
            "000000"
        };
        assert_eq!(
            confirm_setup(&db, &KEY, T0, &uid, wrong),
            Err(CodeError::Wrong)
        );
        assert!(!is_enabled(&db, &uid).unwrap());
    }

    #[test]
    fn pending_setup_expires() {
        let db = open_in_memory();
        let uid = user(&db);
        let s = setup(&db, &KEY, T0, &uid);
        let late = T0 + PENDING_TTL_MS + 1;
        assert_eq!(
            confirm_setup(&db, &KEY, late, &uid, &code(&s, late)),
            Err(CodeError::NotSetUp)
        );
    }

    #[test]
    fn second_begin_replaces_pending() {
        let db = open_in_memory();
        let uid = user(&db);
        let first = setup(&db, &KEY, T0, &uid);
        let second = setup(&db, &KEY, T0, &uid);
        assert_eq!(
            confirm_setup(&db, &KEY, T0, &uid, &code(&first, T0)),
            Err(CodeError::Wrong)
        );
        confirm_setup(&db, &KEY, T0, &uid, &code(&second, T0)).unwrap();
    }

    #[test]
    fn begin_on_active_is_refused() {
        let db = open_in_memory();
        let uid = user(&db);
        let s = enabled(&db, &uid);
        assert!(matches!(
            begin_setup(&db, &KEY, T0, &uid, "duck"),
            Err(CodeError::AlreadyEnabled)
        ));
        let later = T0 + 60_000;
        check_code(&db, &KEY, later, &uid, &code(&s, later)).unwrap();
    }

    #[test]
    fn code_is_single_use() {
        let db = open_in_memory();
        let uid = user(&db);
        let s = setup(&db, &KEY, T0, &uid);
        let used = code(&s, T0);
        confirm_setup(&db, &KEY, T0, &uid, &used).unwrap();
        assert_eq!(
            check_code(&db, &KEY, T0, &uid, &used),
            Err(CodeError::Wrong)
        );
        let now = T0 + 30_000;
        let c = code(&s, now);
        check_code(&db, &KEY, now, &uid, &c).unwrap();
        assert_eq!(check_code(&db, &KEY, now, &uid, &c), Err(CodeError::Wrong));
    }

    #[test]
    fn previous_step_accepted_once() {
        let db = open_in_memory();
        let uid = user(&db);
        let s = enabled(&db, &uid);
        // Confirmation used step(T0); move on two steps, then present the code
        // of the step just before the current one.
        let now = T0 + 60_000;
        let prev = totp::code_at(&s, totp::step_at(now) - 1);
        check_code(&db, &KEY, now, &uid, &prev).unwrap();
        assert_eq!(
            check_code(&db, &KEY, now, &uid, &prev),
            Err(CodeError::Wrong)
        );
    }

    fn wrong_code(s: &[u8], now: i64) -> String {
        let right = code(s, now);
        let prev = code(s, now - 30_000);
        (0..1_000_000)
            .map(|n| format!("{n:06}"))
            .find(|c| *c != right && *c != prev)
            .unwrap()
    }

    #[test]
    fn five_wrong_codes_lock_for_15_minutes() {
        let db = open_in_memory();
        let uid = user(&db);
        let s = enabled(&db, &uid);
        let now = T0 + 60_000;
        let bad = wrong_code(&s, now);
        for _ in 0..5 {
            assert_eq!(
                check_code(&db, &KEY, now, &uid, &bad),
                Err(CodeError::Wrong)
            );
        }
        assert_eq!(
            check_code(&db, &KEY, now, &uid, &code(&s, now)),
            Err(CodeError::Locked)
        );
        let almost = now + LOCK_MS - 1;
        assert_eq!(
            check_code(&db, &KEY, almost, &uid, &code(&s, almost)),
            Err(CodeError::Locked)
        );
        let after = now + LOCK_MS;
        check_code(&db, &KEY, after, &uid, &code(&s, after)).unwrap();
    }

    #[test]
    fn success_resets_failure_count() {
        let db = open_in_memory();
        let uid = user(&db);
        let s = enabled(&db, &uid);
        let now = T0 + 60_000;
        let bad = wrong_code(&s, now);
        for _ in 0..4 {
            assert_eq!(
                check_code(&db, &KEY, now, &uid, &bad),
                Err(CodeError::Wrong)
            );
        }
        check_code(&db, &KEY, now, &uid, &code(&s, now)).unwrap();
        for _ in 0..4 {
            assert_eq!(
                check_code(&db, &KEY, now, &uid, &bad),
                Err(CodeError::Wrong)
            );
        }
        let later = now + 30_000;
        check_code(&db, &KEY, later, &uid, &code(&s, later)).unwrap();
    }

    #[test]
    fn check_without_two_step() {
        let db = open_in_memory();
        let uid = user(&db);
        assert_eq!(
            check_code(&db, &KEY, T0, &uid, "123456"),
            Err(CodeError::NotSetUp)
        );
        setup(&db, &KEY, T0, &uid);
        assert_eq!(
            check_code(&db, &KEY, T0, &uid, "123456"),
            Err(CodeError::NotSetUp)
        );
    }

    #[test]
    fn right_code_on_a_pending_row_does_not_enable_it() {
        let db = open_in_memory();
        let uid = user(&db);
        let s = setup(&db, &KEY, T0, &uid);
        let c = code(&s, T0);
        assert_eq!(
            check_code(&db, &KEY, T0, &uid, &c),
            Err(CodeError::NotSetUp)
        );
        assert!(!is_enabled(&db, &uid).unwrap());
        assert_eq!(enabled_at(&db, &uid).unwrap(), None);
        // The code was not used up either: it still confirms the setup.
        confirm_setup(&db, &KEY, T0, &uid, &c).unwrap();
        assert!(is_enabled(&db, &uid).unwrap());
    }

    #[test]
    fn enabled_means_confirmed() {
        let db = open_in_memory();
        let uid = user(&db);
        enabled(&db, &uid);
        // A confirmed row without the time it was turned on (never written
        // by the server) counts like it does everywhere else the row is read.
        lock(&db)
            .execute("UPDATE user_totp SET enabled_at = NULL", [])
            .unwrap();
        assert!(is_enabled(&db, &uid).unwrap());
    }

    #[test]
    fn wrong_key_during_confirm_is_internal() {
        let db = open_in_memory();
        let uid = user(&db);
        let s = setup(&db, &KEY, T0, &uid);
        let c = code(&s, T0);
        for _ in 0..6 {
            assert_eq!(
                confirm_setup(&db, &[9u8; 32], T0, &uid, &c),
                Err(CodeError::Internal)
            );
        }
        assert!(!is_enabled(&db, &uid).unwrap());
        // None of that counted as a wrong code.
        let counted: (i64, i64) = lock(&db)
            .query_row("SELECT failures, locked_until FROM user_totp", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(counted, (0, 0));
        confirm_setup(&db, &KEY, T0, &uid, &c).unwrap();
    }

    #[test]
    fn wrong_key_is_internal_not_a_failed_attempt() {
        let db = open_in_memory();
        let uid = user(&db);
        let s = enabled(&db, &uid);
        let now = T0 + 60_000;
        let c = code(&s, now);
        for _ in 0..6 {
            assert_eq!(
                check_code(&db, &[9u8; 32], now, &uid, &c),
                Err(CodeError::Internal)
            );
        }
        check_code(&db, &KEY, now, &uid, &c).unwrap();
    }

    #[test]
    fn remove_demotes_admin_and_clears_unlock() {
        let db = open_in_memory();
        let uid = user(&db);
        enabled(&db, &uid);
        {
            let c = lock(&db);
            c.execute("UPDATE users SET role = 'admin' WHERE id = ?1", [&uid])
                .unwrap();
            c.execute(
                "INSERT INTO web_sessions(token_hash, user_id, expires_at, elevated_until)
                 VALUES ('h', ?1, 1000, 99)",
                [&uid],
            )
            .unwrap();
        }
        let r = remove(&lock(&db), &uid).unwrap();
        assert_eq!(
            r,
            Removed {
                had_two_step: true,
                demoted: true
            }
        );
        let c = lock(&db);
        let role: String = c
            .query_row("SELECT role FROM users WHERE id = ?1", [&uid], |r| r.get(0))
            .unwrap();
        let until: i64 = c
            .query_row("SELECT elevated_until FROM web_sessions", [], |r| r.get(0))
            .unwrap();
        assert_eq!((role.as_str(), until), ("user", 0));
        drop(c);
        assert!(!is_enabled(&db, &uid).unwrap());
        assert_eq!(
            remove(&lock(&db), &uid).unwrap(),
            Removed {
                had_two_step: false,
                demoted: false
            }
        );
    }

    #[test]
    fn removing_a_pending_setup_is_not_turning_two_step_off() {
        let db = open_in_memory();
        let uid = user(&db);
        setup(&db, &KEY, T0, &uid);
        let rows = |db: &Db| -> i64 {
            lock(db)
                .query_row("SELECT count(*) FROM user_totp", [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(rows(&db), 1);
        // The setup was never confirmed, so two-step verification was never
        // on: the row goes, and the answer says there was nothing to turn off.
        assert_eq!(
            remove(&lock(&db), &uid).unwrap(),
            Removed {
                had_two_step: false,
                demoted: false
            }
        );
        assert_eq!(rows(&db), 0);
        // A setup started afterwards begins from nothing.
        let s = setup(&db, &KEY, T0, &uid);
        confirm_setup(&db, &KEY, T0, &uid, &code(&s, T0)).unwrap();
        assert!(remove(&lock(&db), &uid).unwrap().had_two_step);
        assert_eq!(rows(&db), 0);
    }

    #[test]
    fn any_enabled_counts_confirmed_setups_only() {
        let db = open_in_memory();
        assert!(!any_enabled(&db).unwrap());
        let uid = user(&db);
        let s = setup(&db, &KEY, T0, &uid);
        assert!(!any_enabled(&db).unwrap());
        confirm_setup(&db, &KEY, T0, &uid, &code(&s, T0)).unwrap();
        assert!(any_enabled(&db).unwrap());
        remove(&lock(&db), &uid).unwrap();
        assert!(!any_enabled(&db).unwrap());
    }

    #[test]
    fn remove_unless_admin_refuses_admins_and_removes_for_users() {
        let db = open_in_memory();
        let uid = user(&db);
        enabled(&db, &uid);
        crate::accounts::set_role(&db, "duck", crate::accounts::Role::Admin).unwrap();
        assert!(!remove_unless_admin(&db, &uid).unwrap());
        assert!(is_enabled(&db, &uid).unwrap());
        let role: String = lock(&db)
            .query_row("SELECT role FROM users WHERE id = ?1", [&uid], |r| r.get(0))
            .unwrap();
        assert_eq!(role, "admin");

        let other = create_user(&db, T0, "teal", "Teal", "correct horse")
            .unwrap()
            .id;
        enabled(&db, &other);
        assert!(remove_unless_admin(&db, &other).unwrap());
        assert!(!is_enabled(&db, &other).unwrap());
    }
}

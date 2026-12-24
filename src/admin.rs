//! What an admin can do to accounts from the pane: list them, unlock and lock
//! the account actions of one pane session, and change other accounts.
//!
//! Every change runs in one transaction that first checks that the actor is
//! still an admin, so two admins acting at the same moment cannot both win
//! and leave the server without one. A change that needs an unlocked session
//! checks the unlock in that transaction too, so it is never written after
//! the unlock has ended. Nothing here reads what an account has stored;
//! deleting an account removes its data through the foreign keys.

use crate::accounts::{self, AccountError, Role, User};
use crate::db::{self, Db};
use crate::{settings, twostep};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

/// The lengths an unlock can have, in minutes.
pub const UNLOCK_MINUTES: [i64; 4] = [5, 10, 15, 480];

/// An account as the admin list shows it.
#[derive(serde::Serialize)]
pub struct Account {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub role: &'static str,
    pub totp_enabled: bool,
    pub created_at: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AdminError {
    /// The acting account is not an admin (any more).
    NotAdmin,
    /// The pane session the change was asked from is not unlocked (any more).
    Locked,
    NotFound,
    /// The action is not allowed on the actor's own account.
    Yourself,
    /// Only an account with two-step verification can be an admin.
    NeedsTwoStep,
    /// The typed username does not match the account to delete.
    ConfirmMismatch,
    Internal,
}

impl From<rusqlite::Error> for AdminError {
    fn from(e: rusqlite::Error) -> Self {
        tracing::error!("admin store error: {e}");
        AdminError::Internal
    }
}

impl From<AccountError> for AdminError {
    fn from(e: AccountError) -> Self {
        match e {
            AccountError::NeedsTwoStep => AdminError::NeedsTwoStep,
            AccountError::NotFound => AdminError::NotFound,
            other => {
                tracing::error!("admin action failed: {other}");
                AdminError::Internal
            }
        }
    }
}

/// All accounts, by username.
pub fn accounts(db: &Db) -> rusqlite::Result<Vec<Account>> {
    Ok(accounts::list_accounts(db)?
        .into_iter()
        .map(|row| Account {
            id: row.user.id,
            username: row.user.username,
            display_name: row.user.display_name,
            role: row.user.role.as_str(),
            totp_enabled: row.two_step,
            created_at: row.created_at,
        })
        .collect())
}

/// The first step of an unlock, taken before the password is checked: how
/// often the pane session `token_hash` has been locked so far (0 when there is
/// no such session). `unlock` takes it as `epoch`.
pub fn unlock_epoch(db: &Db, token_hash: &str) -> rusqlite::Result<i64> {
    let epoch = db::lock(db)
        .query_row(
            "SELECT unlock_epoch FROM web_sessions WHERE token_hash = ?1",
            [token_hash],
            |r| r.get(0),
        )
        .optional()?;
    Ok(epoch.unwrap_or(0))
}

/// The second step: unlocks the account actions of the pane session
/// `token_hash` for `minutes` and returns the time the unlock ends. The
/// caller has checked the password and the code. See `unlock_in`.
pub fn unlock(
    db: &Db,
    now_ms: i64,
    token_hash: &str,
    epoch: i64,
    minutes: i64,
) -> Result<i64, AdminError> {
    let mut conn = db::lock(db);
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let until = unlock_in(&tx, now_ms, None, token_hash, epoch, minutes)?;
    tx.commit()?;
    Ok(until)
}

/// Unlocks in the caller's transaction, which the caller commits: the one
/// place that decides whether an unlock may be written, for the password and
/// for a passkey.
///
/// Checking who asks takes a while, and a `lock` that arrives in that time
/// was asked for after this unlock, so it has to win. Every `lock` counts the
/// session's `unlock_epoch` up, and the unlock is written only while the
/// count is still `epoch`, the one `unlock_epoch` read in the first step;
/// otherwise this is `Locked` and nothing is written. Comparing
/// `elevated_until` instead would miss a lock that came after another unlock:
/// it is 0 before and after the two. Unlocks do not count up: of two that
/// overlap, each let in by its own check, the later write stands.
///
/// `NotAdmin`, with nothing unlocked, when the session is gone or its account
/// is no longer an admin with two-step verification: either can happen in
/// the meantime, and both are read here, at the end. The same when `owner`
/// names an account and the session belongs to another one.
pub fn unlock_in(
    tx: &Transaction,
    now_ms: i64,
    owner: Option<&str>,
    token_hash: &str,
    epoch: i64,
    minutes: i64,
) -> Result<i64, AdminError> {
    debug_assert!(UNLOCK_MINUTES.contains(&minutes));
    check_unlock(tx, now_ms, owner, token_hash, epoch)?;
    let until = now_ms + minutes * 60_000;
    tx.execute(
        "UPDATE web_sessions SET elevated_until = ?1 WHERE token_hash = ?2",
        params![until, token_hash],
    )?;
    Ok(until)
}

/// Whether an unlock of the pane session `token_hash` that began at `epoch`
/// may still go through; the errors are those of `unlock_in`.
pub fn check_unlock(
    conn: &Connection,
    now_ms: i64,
    owner: Option<&str>,
    token_hash: &str,
    epoch: i64,
) -> Result<(), AdminError> {
    let current: Option<i64> = conn
        .query_row(
            "SELECT s.unlock_epoch FROM web_sessions s
             JOIN users u ON u.id = s.user_id AND u.role = 'admin'
             JOIN user_totp t ON t.user_id = u.id AND t.confirmed = 1
             WHERE s.token_hash = ?1 AND s.expires_at >= ?2
               AND (?3 IS NULL OR s.user_id = ?3)",
            params![token_hash, now_ms, owner],
            |r| r.get(0),
        )
        .optional()?;
    match current {
        None => Err(AdminError::NotAdmin),
        Some(current) if current != epoch => Err(AdminError::Locked),
        Some(_) => Ok(()),
    }
}

/// Ends the unlock of the pane session `token_hash`, and with it any unlock
/// of that session that is under way (see `unlock`).
pub fn lock(db: &Db, token_hash: &str) -> rusqlite::Result<()> {
    db::lock(db).execute(
        "UPDATE web_sessions SET elevated_until = 0, unlock_epoch = unlock_epoch + 1
         WHERE token_hash = ?1",
        [token_hash],
    )?;
    Ok(())
}

/// Runs `change` in one transaction, after checking in that same transaction
/// that `actor_id` is still an admin and, when `unlocked` gives one of the
/// actor's pane sessions and a time, that this session is still there and
/// unlocked at that time. The request was let in on both counts, but either
/// can end before the change is written: that is `NotAdmin` or `Locked`, and
/// nothing is changed.
fn guarded<T>(
    db: &Db,
    actor_id: &str,
    unlocked: Option<(&str, i64)>,
    change: impl FnOnce(&Transaction) -> Result<T, AdminError>,
) -> Result<T, AdminError> {
    let mut conn = db::lock(db);
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let actor = accounts::user_by_id(&tx, actor_id)?;
    if !actor.is_some_and(|a| a.role == Role::Admin) {
        return Err(AdminError::NotAdmin);
    }
    if let Some((token_hash, now_ms)) = unlocked {
        let live = tx
            .query_row(
                "SELECT 1 FROM web_sessions
                 WHERE token_hash = ?1 AND user_id = ?2 AND elevated_until > ?3",
                params![token_hash, actor_id, now_ms],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if !live {
            return Err(AdminError::Locked);
        }
    }
    let out = change(&tx)?;
    tx.commit()?;
    Ok(out)
}

/// Runs `change` on the account `target_id` under the checks of `guarded`,
/// then checking in the same transaction that the target exists and, unless
/// `own_account` allows it, that the target is not the actor.
fn change_account<T>(
    db: &Db,
    actor_id: &str,
    unlocked: Option<(&str, i64)>,
    target_id: &str,
    own_account: bool,
    change: impl FnOnce(&Transaction, &User) -> Result<T, AdminError>,
) -> Result<T, AdminError> {
    guarded(db, actor_id, unlocked, |tx| {
        let target = accounts::user_by_id(tx, target_id)?.ok_or(AdminError::NotFound)?;
        if !own_account && target.id == actor_id {
            return Err(AdminError::Yourself);
        }
        change(tx, &target)
    })
}

/// Signs the target out everywhere (desktop and pane). Returns how many
/// sessions that ended. An admin may do this to their own account, and it
/// needs no unlock.
pub fn sign_out(db: &Db, actor_id: &str, target_id: &str) -> Result<usize, AdminError> {
    change_account(db, actor_id, None, target_id, true, |tx, target| {
        Ok(accounts::sign_out_everywhere(tx, &target.id)?)
    })
}

// The changes below need the actor's pane session `token_hash` to be unlocked
// at `now_ms`, the time read for the request.

/// Opens (`true`) or closes (`false`) sign-ups.
pub fn set_signups(
    db: &Db,
    actor_id: &str,
    token_hash: &str,
    now_ms: i64,
    open: bool,
) -> Result<(), AdminError> {
    guarded(db, actor_id, Some((token_hash, now_ms)), |tx| {
        Ok(settings::set_registration_on(tx, open)?)
    })
}

/// Makes the target an admin (it needs two-step verification) or a normal
/// user (which also ends the unlock of its pane sessions).
pub fn set_role(
    db: &Db,
    actor_id: &str,
    token_hash: &str,
    now_ms: i64,
    target_id: &str,
    role: Role,
) -> Result<(), AdminError> {
    let unlocked = Some((token_hash, now_ms));
    change_account(db, actor_id, unlocked, target_id, false, |tx, target| {
        Ok(accounts::set_role_by_id(tx, &target.id, role)?)
    })
}

/// Gives the target a new random password and signs it out everywhere. The
/// password is returned and stored nowhere else. Its passkeys are removed;
/// two-step verification stays as it is. Hashing the new password takes a
/// while, so the time the unlock is checked at is read from `now` after it.
pub fn reset_password(
    db: &Db,
    actor_id: &str,
    token_hash: &str,
    now: impl FnOnce() -> i64,
    target_id: &str,
) -> Result<String, AdminError> {
    let (password, hash) = accounts::generate_password()?;
    let unlocked = Some((token_hash, now()));
    change_account(db, actor_id, unlocked, target_id, false, |tx, target| {
        Ok(accounts::replace_password(tx, &target.id, &hash)?)
    })?;
    Ok(password)
}

/// Turns the target's two-step verification off. An admin becomes a normal user.
pub fn reset_two_step(
    db: &Db,
    actor_id: &str,
    token_hash: &str,
    now_ms: i64,
    target_id: &str,
) -> Result<twostep::Removed, AdminError> {
    let unlocked = Some((token_hash, now_ms));
    change_account(db, actor_id, unlocked, target_id, false, |tx, target| {
        Ok(twostep::remove(tx, &target.id)?)
    })
}

/// Deletes the target and everything stored for it. `confirm` must be the
/// target's username (surrounding spaces and ASCII case are ignored).
pub fn delete_account(
    db: &Db,
    actor_id: &str,
    token_hash: &str,
    now_ms: i64,
    target_id: &str,
    confirm: &str,
) -> Result<(), AdminError> {
    let unlocked = Some((token_hash, now_ms));
    change_account(db, actor_id, unlocked, target_id, false, |tx, target| {
        if !confirm.trim().eq_ignore_ascii_case(&target.username) {
            return Err(AdminError::ConfirmMismatch);
        }
        Ok(accounts::delete_by_id(tx, &target.id)?)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::create_user;
    use crate::db::open_in_memory;
    use crate::{totp, web};

    const T0: i64 = 1_700_000_000_000;
    const KEY: totp::MfaKey = [7u8; 32];
    const PW: &str = "correct horse";

    fn user(db: &Db, username: &str) -> User {
        create_user(db, T0, username, "", PW).unwrap()
    }

    fn two_step(db: &Db, user: &User) {
        let setup = twostep::begin_setup(db, &KEY, T0, &user.id, &user.username).unwrap();
        let secret = data_encoding::BASE32_NOPAD
            .decode(setup.secret.as_bytes())
            .unwrap();
        let code = totp::code_at(&secret, totp::step_at(T0));
        twostep::confirm_setup(db, &KEY, T0, &user.id, &code).unwrap();
    }

    fn admin(db: &Db, username: &str) -> User {
        let u = user(db, username);
        two_step(db, &u);
        accounts::set_role(db, username, Role::Admin).unwrap();
        u
    }

    /// Opens a pane session for `user`; returns its token hash.
    fn pane(db: &Db, user: &User) -> String {
        let handoff = web::issue_handoff(db, T0, &user.id, "desk").unwrap();
        let cookie = web::redeem_handoff(db, T0, &handoff).unwrap().unwrap();
        web::session(db, T0, &cookie).unwrap().unwrap().token_hash
    }

    /// Unlocks the pane session `token_hash` for `minutes`, both steps at once.
    fn unlock_now(db: &Db, token_hash: &str, minutes: i64) -> Result<i64, AdminError> {
        let epoch = unlock_epoch(db, token_hash).unwrap();
        unlock(db, T0, token_hash, epoch, minutes)
    }

    /// Opens a pane session for `user` and unlocks it; returns its token hash.
    fn unlocked(db: &Db, user: &User) -> String {
        let session = pane(db, user);
        unlock_now(db, &session, 480).unwrap();
        session
    }

    fn elevated(db: &Db, token_hash: &str) -> i64 {
        db::lock(db)
            .query_row(
                "SELECT elevated_until FROM web_sessions WHERE token_hash = ?1",
                [token_hash],
                |r| r.get(0),
            )
            .unwrap()
    }

    fn role(db: &Db, user: &User) -> Role {
        accounts::find_by_id(db, &user.id).unwrap().role
    }

    /// Everything a change can touch: per account its role, password, two-step
    /// setup and pane sessions, and whether sign-ups are open.
    fn snapshot(db: &Db) -> (Vec<String>, bool) {
        let rows = {
            let conn = db::lock(db);
            let mut stmt = conn
                .prepare(
                    "SELECT u.username || ' ' || u.role || ' ' || u.password_hash
                            || ' two-step ' || (SELECT count(*) FROM user_totp t
                                                WHERE t.user_id = u.id)
                            || ' sessions ' || (SELECT count(*) || ' until '
                                                       || ifnull(sum(s.elevated_until), 0)
                                                FROM web_sessions s WHERE s.user_id = u.id)
                     FROM users u ORDER BY u.username",
                )
                .unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.map(Result::unwrap).collect()
        };
        (rows, settings::registration_open(db, true))
    }

    #[test]
    fn unlock_and_lock_one_session() {
        let db = open_in_memory();
        let duck = admin(&db, "duck");
        let (first, second) = (pane(&db, &duck), pane(&db, &duck));
        assert_eq!(unlock_now(&db, &first, 5), Ok(T0 + 300_000));
        assert_eq!(elevated(&db, &first), T0 + 300_000);
        assert_eq!(elevated(&db, &second), 0);
        lock(&db, &second).unwrap();
        assert_eq!(elevated(&db, &first), T0 + 300_000);
        lock(&db, &first).unwrap();
        assert_eq!(elevated(&db, &first), 0);
        assert_eq!(
            unlock_now(&db, "no such session", 5),
            Err(AdminError::NotAdmin)
        );
    }

    #[test]
    fn unlock_only_for_an_admin_with_two_step() {
        let db = open_in_memory();
        let mallard = user(&db, "mallard");
        let session = pane(&db, &mallard);
        assert_eq!(unlock_now(&db, &session, 480), Err(AdminError::NotAdmin));
        two_step(&db, &mallard);
        assert_eq!(unlock_now(&db, &session, 480), Err(AdminError::NotAdmin));
        assert_eq!(elevated(&db, &session), 0);
        accounts::set_role(&db, "mallard", Role::Admin).unwrap();
        assert_eq!(unlock_now(&db, &session, 480), Ok(T0 + 28_800_000));

        // An admin whose two-step row is lost (never through the server).
        lock(&db, &session).unwrap();
        db::lock(&db).execute("DELETE FROM user_totp", []).unwrap();
        assert_eq!(unlock_now(&db, &session, 5), Err(AdminError::NotAdmin));
        assert_eq!(elevated(&db, &session), 0);
    }

    #[test]
    fn every_change_needs_an_admin_actor() {
        let db = open_in_memory();
        let duck = admin(&db, "duck");
        let mallard = user(&db, "mallard");
        let teal = user(&db, "teal");
        two_step(&db, &teal);
        let (m, t) = (mallard.id.as_str(), teal.id.as_str());
        // An unlock time on the session row does not make its account an admin.
        let session = pane(&db, &mallard);
        db::lock(&db)
            .execute("UPDATE web_sessions SET elevated_until = ?1", [T0 + 1])
            .unwrap();
        let s = session.as_str();
        for actor in [m, "nope"] {
            assert_eq!(sign_out(&db, actor, t), Err(AdminError::NotAdmin));
            assert_eq!(
                set_signups(&db, actor, s, T0, false),
                Err(AdminError::NotAdmin)
            );
            assert_eq!(
                set_role(&db, actor, s, T0, t, Role::Admin),
                Err(AdminError::NotAdmin)
            );
            assert_eq!(
                reset_password(&db, actor, s, || T0, t),
                Err(AdminError::NotAdmin)
            );
            assert_eq!(
                reset_two_step(&db, actor, s, T0, t),
                Err(AdminError::NotAdmin)
            );
            assert_eq!(
                delete_account(&db, actor, s, T0, t, "teal"),
                Err(AdminError::NotAdmin)
            );
            // Before anything else, also for a target that does not exist
            // and for the actor's own account.
            assert_eq!(
                delete_account(&db, actor, s, T0, "nope", ""),
                Err(AdminError::NotAdmin)
            );
            assert_eq!(
                set_role(&db, actor, s, T0, actor, Role::Admin),
                Err(AdminError::NotAdmin)
            );
        }
        assert_eq!(role(&db, &teal), Role::User);
        assert!(twostep::is_enabled(&db, &teal.id).unwrap());
        assert!(accounts::verify_login(&db, "teal", PW).is_ok());
        assert_eq!(role(&db, &duck), Role::Admin);
        assert!(settings::registration_open(&db, true));
    }

    #[test]
    fn checks_come_in_a_fixed_order() {
        let db = open_in_memory();
        let duck = admin(&db, "duck");
        let mallard = user(&db, "mallard");
        let (d, m) = (duck.id.as_str(), mallard.id.as_str());
        let session = unlocked(&db, &duck);
        let s = session.as_str();
        // Unknown target before anything about the request itself.
        assert_eq!(
            delete_account(&db, d, s, T0, "nope", "nope"),
            Err(AdminError::NotFound)
        );
        assert_eq!(
            set_role(&db, d, s, T0, "nope", Role::Admin),
            Err(AdminError::NotFound)
        );
        // The actor's own account before the confirmation and the two-step rule.
        assert_eq!(
            delete_account(&db, d, s, T0, d, "wrong"),
            Err(AdminError::Yourself)
        );
        assert_eq!(
            delete_account(&db, d, s, T0, d, "duck"),
            Err(AdminError::Yourself)
        );
        assert_eq!(
            set_role(&db, d, s, T0, d, Role::User),
            Err(AdminError::Yourself)
        );
        assert_eq!(
            reset_password(&db, d, s, || T0, d),
            Err(AdminError::Yourself)
        );
        assert_eq!(reset_two_step(&db, d, s, T0, d), Err(AdminError::Yourself));
        assert_eq!(
            delete_account(&db, d, s, T0, m, "duck"),
            Err(AdminError::ConfirmMismatch)
        );
        assert_eq!(
            set_role(&db, d, s, T0, m, Role::Admin),
            Err(AdminError::NeedsTwoStep)
        );
        // Signing out is the one thing an admin may do to their own account.
        assert_eq!(sign_out(&db, d, d), Ok(1));
        assert_eq!(sign_out(&db, d, m), Ok(0));
        assert_eq!(role(&db, &duck), Role::Admin);
        assert!(twostep::is_enabled(&db, &duck.id).unwrap());
        assert!(accounts::verify_login(&db, "duck", PW).is_ok());
        assert_eq!(accounts::list_users(&db).len(), 2);
    }

    #[test]
    fn change_is_refused_when_the_unlock_ended_meanwhile() {
        let db = open_in_memory();
        let duck = admin(&db, "duck");
        let teal = admin(&db, "teal");
        let mallard = user(&db, "mallard");
        const LOCKED: Result<(), AdminError> = Err(AdminError::Locked);
        const DONE: Result<(), AdminError> = Ok(());
        let d = duck.id.as_str();
        let teal_session = unlocked(&db, &teal);
        let (session, idle) = (pane(&db, &duck), pane(&db, &duck));
        let until = unlock_now(&db, &session, 5).unwrap();
        // Every change that needs an unlock, asked from `token_hash` at `now`.
        let changes = |token_hash: &str, now: i64| {
            [
                set_role(&db, d, token_hash, now, &teal.id, Role::User),
                reset_password(&db, d, token_hash, || now, &teal.id).map(drop),
                reset_two_step(&db, d, token_hash, now, &teal.id).map(drop),
                delete_account(&db, d, token_hash, now, &mallard.id, "mallard"),
                set_signups(&db, d, token_hash, now, false),
            ]
        };
        let before = snapshot(&db);

        // The unlock ran out.
        assert_eq!(changes(&session, until), [LOCKED; 5]);
        assert_eq!(changes(&session, until + 1), [LOCKED; 5]);
        // That comes before anything about the target.
        assert_eq!(
            delete_account(&db, d, &session, until, "nope", ""),
            Err(AdminError::Locked)
        );
        assert_eq!(
            set_role(&db, d, &session, until, d, Role::User),
            Err(AdminError::Locked)
        );
        // The session was locked.
        lock(&db, &session).unwrap();
        assert_eq!(changes(&session, T0), [LOCKED; 5]);
        unlock_now(&db, &session, 5).unwrap();
        // The same while the new password was being hashed, which is done
        // by the time the clock is read.
        let lock_then_now = || {
            lock(&db, &session).unwrap();
            T0
        };
        assert_eq!(
            reset_password(&db, d, &session, lock_then_now, &teal.id),
            Err(AdminError::Locked)
        );
        unlock_now(&db, &session, 5).unwrap();
        // Another session of the admin was never unlocked, and the unlocked
        // session of another admin is not the actor's.
        assert_eq!(changes(&idle, T0), [LOCKED; 5]);
        assert_eq!(changes(&teal_session, T0), [LOCKED; 5]);
        assert_eq!(snapshot(&db), before);

        // The session ended.
        db::lock(&db)
            .execute("DELETE FROM web_sessions WHERE token_hash = ?1", [&session])
            .unwrap();
        let before = snapshot(&db);
        assert_eq!(changes(&session, T0), [LOCKED; 5]);
        assert_eq!(snapshot(&db), before);

        // With a live unlock every one of them goes through.
        let session = pane(&db, &duck);
        let until = unlock_now(&db, &session, 5).unwrap();
        assert_eq!(changes(&session, until - 1), [DONE; 5]);
        assert_eq!(role(&db, &teal), Role::User);
        assert!(!twostep::is_enabled(&db, &teal.id).unwrap());
        assert!(accounts::verify_login(&db, "teal", PW).is_err());
        assert_eq!(accounts::list_users(&db).len(), 2);
        assert!(!settings::registration_open(&db, true));
    }

    #[test]
    fn lock_wins_over_an_unlock_in_flight() {
        let db = open_in_memory();
        let duck = admin(&db, "duck");
        let (session, other) = (pane(&db, &duck), pane(&db, &duck));
        let begin = || unlock_epoch(&db, &session).unwrap();
        let finish = |epoch: i64, minutes: i64| unlock(&db, T0, &session, epoch, minutes);
        let locked = Err(AdminError::Locked);

        // An unlock begins, the session is locked, the unlock finishes.
        let a = begin();
        lock(&db, &session).unwrap();
        assert_eq!(finish(a, 5), locked);
        assert_eq!(elevated(&db, &session), 0);

        // The same with a second unlock that began and finished before the
        // lock: the first one finds the session as it left it, locked.
        let (a, b) = (begin(), begin());
        assert_eq!(finish(b, 5), Ok(T0 + 300_000));
        lock(&db, &session).unwrap();
        assert_eq!(finish(a, 480), locked);
        assert_eq!(elevated(&db, &session), 0);

        // An unlock that begins after the lock stands, also when one from
        // before the lock finishes after it.
        let a = begin();
        lock(&db, &session).unwrap();
        assert_eq!(finish(begin(), 10), Ok(T0 + 600_000));
        assert_eq!(finish(a, 480), locked);
        assert_eq!(elevated(&db, &session), T0 + 600_000);

        // Two unlocks that overlap with no lock between them both go
        // through; the one written later stands.
        let (a, b) = (begin(), begin());
        assert_eq!(finish(a, 480), Ok(T0 + 28_800_000));
        assert_eq!(finish(b, 5), Ok(T0 + 300_000));
        assert_eq!(elevated(&db, &session), T0 + 300_000);

        // Locking another session of the account does not get in the way.
        let a = begin();
        lock(&db, &other).unwrap();
        assert_eq!(finish(a, 15), Ok(T0 + 900_000));
    }

    #[test]
    fn demoted_admin_cannot_strike_back() {
        let db = open_in_memory();
        let duck = admin(&db, "duck");
        let teal = admin(&db, "teal");
        let (session, teal_session) = (unlocked(&db, &duck), unlocked(&db, &teal));
        set_role(&db, &duck.id, &session, T0, &teal.id, Role::User).unwrap();
        assert_eq!(elevated(&db, &teal_session), 0);
        assert_eq!(
            set_role(&db, &teal.id, &teal_session, T0, &duck.id, Role::User),
            Err(AdminError::NotAdmin)
        );
        assert_eq!(
            reset_two_step(&db, &teal.id, &teal_session, T0, &duck.id),
            Err(AdminError::NotAdmin)
        );
        assert_eq!(
            delete_account(&db, &teal.id, &teal_session, T0, &duck.id, "duck"),
            Err(AdminError::NotAdmin)
        );
        assert_eq!(role(&db, &duck), Role::Admin);
        assert_eq!(role(&db, &teal), Role::User);
    }

    #[test]
    fn changes_do_what_they_say() {
        let db = open_in_memory();
        let duck = admin(&db, "duck");
        let teal = admin(&db, "teal");
        let mallard = user(&db, "mallard");
        let d = duck.id.as_str();
        let duck_session = unlocked(&db, &duck);
        let s = duck_session.as_str();

        let listed = accounts(&db).unwrap();
        let names: Vec<_> = listed.iter().map(|a| a.username.as_str()).collect();
        assert_eq!(names, ["duck", "mallard", "teal"]);
        assert_eq!((listed[0].role, listed[0].totp_enabled), ("admin", true));
        assert_eq!((listed[1].role, listed[1].totp_enabled), ("user", false));
        assert_eq!(listed[1].created_at, T0);

        // A new password signs the target out and keeps its two-step setup.
        let session = pane(&db, &teal);
        let new_pw = reset_password(&db, d, s, || T0, &teal.id).unwrap();
        assert_eq!(new_pw.len(), 20);
        assert!(accounts::verify_login(&db, "teal", &new_pw).is_ok());
        assert!(accounts::verify_login(&db, "teal", PW).is_err());
        assert_eq!(unlock_now(&db, &session, 5), Err(AdminError::NotAdmin));
        assert!(twostep::is_enabled(&db, &teal.id).unwrap());
        assert_eq!(role(&db, &teal), Role::Admin);

        let removed = reset_two_step(&db, d, s, T0, &teal.id).unwrap();
        assert!(removed.had_two_step && removed.demoted);
        assert_eq!(role(&db, &teal), Role::User);
        let removed = reset_two_step(&db, d, s, T0, &mallard.id).unwrap();
        assert!(!removed.had_two_step && !removed.demoted);

        delete_account(&db, d, s, T0, &mallard.id, " MALLARD\t").unwrap();
        assert_eq!(accounts(&db).unwrap().len(), 2);
        assert_eq!(
            delete_account(&db, d, s, T0, &mallard.id, "mallard"),
            Err(AdminError::NotFound)
        );
    }
}

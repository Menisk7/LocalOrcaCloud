//! What an admin can do to accounts from the pane: list them, unlock and lock
//! the account actions of one pane session, and change other accounts.
//!
//! Every change runs in one transaction that first checks that the actor is
//! still an admin, so two admins acting at the same moment cannot both win
//! and leave the server without one. Nothing here reads what an account has
//! stored; deleting an account removes its data through the foreign keys.

use crate::accounts::{self, AccountError, Role, User};
use crate::db::{self, Db};
use crate::twostep;
use rusqlite::{Transaction, TransactionBehavior, params};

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

/// Unlocks the account actions of the pane session `token_hash` for `minutes`
/// and returns the time the unlock ends. The caller has checked the password
/// and the code. Returns 0, with nothing unlocked, when the session is gone
/// or its account is no longer an admin with two-step verification: either
/// can happen while the password is being checked.
pub fn unlock(db: &Db, now_ms: i64, token_hash: &str, minutes: i64) -> rusqlite::Result<i64> {
    let until = now_ms + minutes * 60_000;
    let changed = db::lock(db).execute(
        "UPDATE web_sessions SET elevated_until = ?1
         WHERE token_hash = ?2
           AND user_id IN (SELECT u.id FROM users u
                           JOIN user_totp t ON t.user_id = u.id AND t.confirmed = 1
                           WHERE u.role = 'admin')",
        params![until, token_hash],
    )?;
    Ok(if changed > 0 { until } else { 0 })
}

/// Ends the unlock of the pane session `token_hash`.
pub fn lock(db: &Db, token_hash: &str) -> rusqlite::Result<()> {
    db::lock(db).execute(
        "UPDATE web_sessions SET elevated_until = 0 WHERE token_hash = ?1",
        [token_hash],
    )?;
    Ok(())
}

/// Runs `change` on the account `target_id` in one transaction, after
/// checking in that same transaction that `actor_id` is still an admin, that
/// the target exists and, unless `own_account` allows it, that the target is
/// not the actor.
fn change_account<T>(
    db: &Db,
    actor_id: &str,
    target_id: &str,
    own_account: bool,
    change: impl FnOnce(&Transaction, &User) -> Result<T, AdminError>,
) -> Result<T, AdminError> {
    let mut conn = db::lock(db);
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let actor = accounts::user_by_id(&tx, actor_id)?;
    if !actor.is_some_and(|a| a.role == Role::Admin) {
        return Err(AdminError::NotAdmin);
    }
    let target = accounts::user_by_id(&tx, target_id)?.ok_or(AdminError::NotFound)?;
    if !own_account && target.id == actor_id {
        return Err(AdminError::Yourself);
    }
    let out = change(&tx, &target)?;
    tx.commit()?;
    Ok(out)
}

/// Signs the target out everywhere (desktop and pane). Returns how many
/// sessions that ended. An admin may do this to their own account.
pub fn sign_out(db: &Db, actor_id: &str, target_id: &str) -> Result<usize, AdminError> {
    change_account(db, actor_id, target_id, true, |tx, target| {
        Ok(accounts::sign_out_everywhere(tx, &target.id)?)
    })
}

/// Makes the target an admin (it needs two-step verification) or a normal
/// user (which also ends the unlock of its pane sessions).
pub fn set_role(db: &Db, actor_id: &str, target_id: &str, role: Role) -> Result<(), AdminError> {
    change_account(db, actor_id, target_id, false, |tx, target| {
        Ok(accounts::set_role_by_id(tx, &target.id, role)?)
    })
}

/// Gives the target a new random password and signs it out everywhere. The
/// password is returned and stored nowhere else; two-step verification stays
/// as it is.
pub fn reset_password(db: &Db, actor_id: &str, target_id: &str) -> Result<String, AdminError> {
    let (password, hash) = accounts::generate_password()?;
    change_account(db, actor_id, target_id, false, |tx, target| {
        Ok(accounts::replace_password(tx, &target.id, &hash)?)
    })?;
    Ok(password)
}

/// Turns the target's two-step verification off. An admin becomes a normal user.
pub fn reset_two_step(
    db: &Db,
    actor_id: &str,
    target_id: &str,
) -> Result<twostep::Removed, AdminError> {
    change_account(db, actor_id, target_id, false, |tx, target| {
        Ok(twostep::remove(tx, &target.id)?)
    })
}

/// Deletes the target and everything stored for it. `confirm` must be the
/// target's username (surrounding spaces and ASCII case are ignored).
pub fn delete_account(
    db: &Db,
    actor_id: &str,
    target_id: &str,
    confirm: &str,
) -> Result<(), AdminError> {
    change_account(db, actor_id, target_id, false, |tx, target| {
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
        let handoff = web::issue_handoff(db, T0, &user.id).unwrap();
        let cookie = web::redeem_handoff(db, T0, &handoff).unwrap().unwrap();
        web::session(db, T0, &cookie).unwrap().unwrap().token_hash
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

    #[test]
    fn unlock_and_lock_one_session() {
        let db = open_in_memory();
        let duck = admin(&db, "duck");
        let (first, second) = (pane(&db, &duck), pane(&db, &duck));
        assert_eq!(unlock(&db, T0, &first, 5).unwrap(), T0 + 300_000);
        assert_eq!(elevated(&db, &first), T0 + 300_000);
        assert_eq!(elevated(&db, &second), 0);
        lock(&db, &second).unwrap();
        assert_eq!(elevated(&db, &first), T0 + 300_000);
        lock(&db, &first).unwrap();
        assert_eq!(elevated(&db, &first), 0);
        assert_eq!(unlock(&db, T0, "no such session", 5).unwrap(), 0);
    }

    #[test]
    fn unlock_only_for_an_admin_with_two_step() {
        let db = open_in_memory();
        let mallard = user(&db, "mallard");
        let session = pane(&db, &mallard);
        assert_eq!(unlock(&db, T0, &session, 480).unwrap(), 0);
        two_step(&db, &mallard);
        assert_eq!(unlock(&db, T0, &session, 480).unwrap(), 0);
        assert_eq!(elevated(&db, &session), 0);
        accounts::set_role(&db, "mallard", Role::Admin).unwrap();
        assert_eq!(unlock(&db, T0, &session, 480).unwrap(), T0 + 28_800_000);

        // An admin whose two-step row is lost (never through the server).
        lock(&db, &session).unwrap();
        db::lock(&db).execute("DELETE FROM user_totp", []).unwrap();
        assert_eq!(unlock(&db, T0, &session, 5).unwrap(), 0);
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
        for actor in [m, "nope"] {
            assert_eq!(sign_out(&db, actor, t), Err(AdminError::NotAdmin));
            assert_eq!(
                set_role(&db, actor, t, Role::Admin),
                Err(AdminError::NotAdmin)
            );
            assert_eq!(reset_password(&db, actor, t), Err(AdminError::NotAdmin));
            assert_eq!(reset_two_step(&db, actor, t), Err(AdminError::NotAdmin));
            assert_eq!(
                delete_account(&db, actor, t, "teal"),
                Err(AdminError::NotAdmin)
            );
            // Before anything else, also for a target that does not exist
            // and for the actor's own account.
            assert_eq!(
                delete_account(&db, actor, "nope", ""),
                Err(AdminError::NotAdmin)
            );
            assert_eq!(
                set_role(&db, actor, actor, Role::Admin),
                Err(AdminError::NotAdmin)
            );
        }
        assert_eq!(role(&db, &teal), Role::User);
        assert!(twostep::is_enabled(&db, &teal.id).unwrap());
        assert!(accounts::verify_login(&db, "teal", PW).is_ok());
        assert_eq!(role(&db, &duck), Role::Admin);
    }

    #[test]
    fn checks_come_in_a_fixed_order() {
        let db = open_in_memory();
        let duck = admin(&db, "duck");
        let mallard = user(&db, "mallard");
        let (d, m) = (duck.id.as_str(), mallard.id.as_str());
        // Unknown target before anything about the request itself.
        assert_eq!(
            delete_account(&db, d, "nope", "nope"),
            Err(AdminError::NotFound)
        );
        assert_eq!(
            set_role(&db, d, "nope", Role::Admin),
            Err(AdminError::NotFound)
        );
        // The actor's own account before the confirmation and the two-step rule.
        assert_eq!(
            delete_account(&db, d, d, "wrong"),
            Err(AdminError::Yourself)
        );
        assert_eq!(delete_account(&db, d, d, "duck"), Err(AdminError::Yourself));
        assert_eq!(set_role(&db, d, d, Role::User), Err(AdminError::Yourself));
        assert_eq!(reset_password(&db, d, d), Err(AdminError::Yourself));
        assert_eq!(reset_two_step(&db, d, d), Err(AdminError::Yourself));
        assert_eq!(
            delete_account(&db, d, m, "duck"),
            Err(AdminError::ConfirmMismatch)
        );
        assert_eq!(
            set_role(&db, d, m, Role::Admin),
            Err(AdminError::NeedsTwoStep)
        );
        // Signing out is the one thing an admin may do to their own account.
        let session = pane(&db, &duck);
        unlock(&db, T0, &session, 5).unwrap();
        assert_eq!(sign_out(&db, d, d), Ok(1));
        assert_eq!(sign_out(&db, d, m), Ok(0));
        assert_eq!(role(&db, &duck), Role::Admin);
        assert!(twostep::is_enabled(&db, &duck.id).unwrap());
        assert!(accounts::verify_login(&db, "duck", PW).is_ok());
        assert_eq!(accounts::list_users(&db).len(), 2);
    }

    #[test]
    fn demoted_admin_cannot_strike_back() {
        let db = open_in_memory();
        let duck = admin(&db, "duck");
        let teal = admin(&db, "teal");
        let teal_session = pane(&db, &teal);
        unlock(&db, T0, &teal_session, 480).unwrap();
        set_role(&db, &duck.id, &teal.id, Role::User).unwrap();
        assert_eq!(elevated(&db, &teal_session), 0);
        assert_eq!(
            set_role(&db, &teal.id, &duck.id, Role::User),
            Err(AdminError::NotAdmin)
        );
        assert_eq!(
            reset_two_step(&db, &teal.id, &duck.id),
            Err(AdminError::NotAdmin)
        );
        assert_eq!(
            delete_account(&db, &teal.id, &duck.id, "duck"),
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

        let listed = accounts(&db).unwrap();
        let names: Vec<_> = listed.iter().map(|a| a.username.as_str()).collect();
        assert_eq!(names, ["duck", "mallard", "teal"]);
        assert_eq!((listed[0].role, listed[0].totp_enabled), ("admin", true));
        assert_eq!((listed[1].role, listed[1].totp_enabled), ("user", false));
        assert_eq!(listed[1].created_at, T0);

        // A new password signs the target out and keeps its two-step setup.
        let session = pane(&db, &teal);
        let new_pw = reset_password(&db, d, &teal.id).unwrap();
        assert_eq!(new_pw.len(), 20);
        assert!(accounts::verify_login(&db, "teal", &new_pw).is_ok());
        assert!(accounts::verify_login(&db, "teal", PW).is_err());
        assert_eq!(unlock(&db, T0, &session, 5).unwrap(), 0);
        assert!(twostep::is_enabled(&db, &teal.id).unwrap());
        assert_eq!(role(&db, &teal), Role::Admin);

        let removed = reset_two_step(&db, d, &teal.id).unwrap();
        assert!(removed.had_two_step && removed.demoted);
        assert_eq!(role(&db, &teal), Role::User);
        let removed = reset_two_step(&db, d, &mallard.id).unwrap();
        assert!(!removed.had_two_step && !removed.demoted);

        delete_account(&db, d, &mallard.id, " MALLARD\t").unwrap();
        assert_eq!(accounts(&db).unwrap().len(), 2);
        assert_eq!(
            delete_account(&db, d, &mallard.id, "mallard"),
            Err(AdminError::NotFound)
        );
    }
}

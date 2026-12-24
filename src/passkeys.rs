//! Passkeys: adding one to an account, signing in with one, and unlocking the
//! account actions of the Management page with one. `webauthn-rs`
//! does all the checking of what a browser sends; this keeps the passkeys and
//! what was started but not finished yet. Time is Unix milliseconds, passed
//! in by the caller.

use crate::accounts::{self, User, VerifiedLogin};
use crate::admin::{self, AdminError};
use crate::db::{Db, lock};
use crate::tokens;
use anyhow::Context;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, ffi, params};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use webauthn_rs::prelude::{
    CreationChallengeResponse, CredentialID, DiscoverableAuthentication, Passkey,
    PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse, Url, Uuid, Webauthn, WebauthnBuilder, WebauthnError,
};
use webauthn_rs_proto::ResidentKeyRequirement;

/// How long a link to add a passkey works, and how long the browser has to
/// answer once a sign-in or registration was started.
pub const CEREMONY_TTL_MS: i64 = 10 * 60_000;
/// How long a link to unlock the account actions works.
pub const UNLOCK_TTL_MS: i64 = 5 * 60_000;
/// Passkeys one account can have.
pub const MAX_PER_ACCOUNT: usize = 20;
/// Sign-ins that can be open at the same time, and separately links and what
/// was started with them: anyone can start a sign-in, and that must not keep
/// people from adding a passkey or unlocking.
pub const MAX_PENDING: usize = 4096;
/// Characters kept of a passkey's name.
const MAX_NAME: usize = 40;

#[derive(Debug, PartialEq)]
pub enum PasskeyError {
    /// The link or the ceremony is unknown, used, too old, or no longer valid
    /// because the account's password was replaced or its two-step
    /// verification was turned on or off.
    Expired,
    /// `MAX_PENDING` is reached for this kind of step.
    Busy,
    LimitReached,
    /// What the browser sent did not pass. Log only the text of this error.
    Rejected(WebauthnError),
    /// No such passkey (any more).
    Unknown,
    /// The passkey is already stored, for this account or another one.
    AlreadyAdded,
    /// Since the link to unlock was made, the pane session was locked or
    /// ended, or its account is no longer an admin with two-step verification.
    NoLongerOpen,
    Internal,
}

/// A passkey as its owner sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PasskeyRow {
    pub id: String,
    pub name: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    /// It is copied between devices or into a password manager's account.
    pub synced: bool,
}

/// The sign-in OrcaSlicer is waiting for.
#[derive(Debug)]
pub struct OrcaSignIn {
    pub challenge: String,
    pub state: String,
    /// OrcaSlicer's loopback listener that receives the code.
    pub loopback: Url,
}

/// A finished sign-in and the code to hand to OrcaSlicer.
pub struct SignedIn {
    pub username: String,
    pub code: String,
    pub orca: OrcaSignIn,
}

/// The code is left out.
impl std::fmt::Debug for SignedIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedIn")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

/// Who a link to add a passkey was made for.
#[derive(Clone)]
struct Ticket {
    user_id: String,
    /// The password hash that was checked before the link was made. The link
    /// is only good while it is still the account's: a reset or a password
    /// change voids it.
    password_hash: String,
    /// When two-step verification had been turned on at that check, if it
    /// was on. The link is only good while this has not changed either:
    /// turned on since, the link was made without the code, and its passkey
    /// must not count as one that was added with it (see `unlocking`).
    two_step_since: Option<i64>,
}

/// The account of a link to add a passkey (its id, password hash and
/// `two_step_since`), while the link is still good.
const TICKET_HOLDS: &str = "id = ?1 AND password_hash = ?2
     AND (SELECT enabled_at FROM user_totp WHERE user_id = users.id AND confirmed = 1) IS ?3";

/// What a link to unlock was made for. All of it is settled when the link is
/// made; the browser that opens the link has no say in it.
#[derive(Clone)]
pub struct UnlockRequest {
    pub user_id: String,
    /// The pane session that is to be unlocked, always one of `user_id`.
    pub token_hash: String,
    /// What `admin::unlock_epoch` gave for it when the link was asked for.
    pub epoch: i64,
    /// One of `admin::UNLOCK_MINUTES`.
    pub minutes: i64,
}

/// A started unlock, for the page that asks to confirm it.
pub struct UnlockStarted {
    pub ceremony: String,
    pub username: String,
    pub minutes: i64,
    pub options: RequestChallengeResponse,
}

/// A stored passkey as it was when an unlock with it was started.
struct Stored {
    id: String,
    credential: String,
    passkey: Passkey,
}

enum Step {
    Ticket(Ticket),
    UnlockTicket(UnlockRequest),
    Add {
        /// The key of the ticket it was started with.
        ticket: String,
        state: Box<PasskeyRegistration>,
    },
    Unlock {
        /// The key of the ticket it was started with.
        ticket: String,
        state: Box<PasskeyAuthentication>,
        /// The account's passkeys that may unlock, the ones `state` accepts.
        stored: Vec<Stored>,
    },
    SignIn {
        state: Box<DiscoverableAuthentication>,
        orca: OrcaSignIn,
    },
}

impl Step {
    fn is_sign_in(&self) -> bool {
        matches!(self, Step::SignIn { .. })
    }

    fn ttl_ms(&self) -> i64 {
        match self {
            Step::UnlockTicket(_) | Step::Unlock { .. } => UNLOCK_TTL_MS,
            _ => CEREMONY_TTL_MS,
        }
    }

    /// Whether `newer` takes the place of this ticket: one link to add a
    /// passkey per account, one link to unlock per pane session.
    fn replaced_by(&self, newer: &Step) -> bool {
        match (self, newer) {
            (Step::Ticket(old), Step::Ticket(new)) => old.user_id == new.user_id,
            (Step::UnlockTicket(old), Step::UnlockTicket(new)) => old.token_hash == new.token_hash,
            _ => false,
        }
    }
}

struct Pending {
    expires_at: i64,
    step: Step,
}

pub struct Passkeys {
    webauthn: Webauthn,
    origin: String,
    /// By the SHA-256 of the token that was given out. When both are needed,
    /// this is locked before the database.
    pending: Mutex<HashMap<String, Pending>>,
}

fn internal(e: impl std::fmt::Display) -> PasskeyError {
    tracing::error!("passkey store error: {e}");
    PasskeyError::Internal
}

impl Passkeys {
    /// `origin` is the address of this server in the browser. Passkeys are
    /// tied to its host name, and only pages at exactly this origin are
    /// accepted.
    pub fn new(origin: &Url) -> anyhow::Result<Passkeys> {
        let host = origin.domain().context("passkeys need a host name")?;
        let webauthn = WebauthnBuilder::new(host, origin)
            .and_then(|b| b.rp_name("LocalOrcaCloud").build())
            .context("setting up passkeys")?;
        Ok(Passkeys {
            webauthn,
            origin: origin.origin().ascii_serialization(),
            pending: Mutex::default(),
        })
    }

    /// The only origin passkeys work at, without a trailing slash.
    pub fn origin(&self) -> String {
        self.origin.clone()
    }

    fn pending(&self) -> MutexGuard<'_, HashMap<String, Pending>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps `step` until it is used or expires, and returns its token. A
    /// ticket replaces the earlier one of its account (to add a passkey) or
    /// pane session (to unlock), and what is started with a ticket replaces
    /// what was started with it before. So one account or pane session never
    /// takes more than two of the places it shares with the others.
    fn keep(&self, now_ms: i64, step: Step) -> Result<String, PasskeyError> {
        let mut pending = self.pending();
        pending.retain(|_, p| p.expires_at > now_ms);
        match &step {
            Step::Ticket(_) | Step::UnlockTicket(_) => {
                let old = pending
                    .iter()
                    .find(|(_, p)| p.step.replaced_by(&step))
                    .map(|(key, _)| key.clone());
                if let Some(old) = old {
                    pending.remove(&old);
                    drop_started(&mut pending, &old);
                }
            }
            // The ticket may have been replaced since it was looked up.
            Step::Add { ticket, .. } => {
                live_ticket(&pending, now_ms, ticket)?;
                drop_started(&mut pending, ticket);
            }
            Step::Unlock { ticket, .. } => {
                live_unlock(&pending, now_ms, ticket)?;
                drop_started(&mut pending, ticket);
            }
            Step::SignIn { .. } => {}
        }
        let sign_in = step.is_sign_in();
        let open = pending
            .values()
            .filter(|p| p.step.is_sign_in() == sign_in)
            .count();
        if open >= MAX_PENDING {
            return Err(PasskeyError::Busy);
        }
        let token = tokens::random_token();
        let expires_at = now_ms + step.ttl_ms();
        pending.insert(tokens::sha256_hex(&token), Pending { expires_at, step });
        Ok(token)
    }

    /// Takes a started ceremony out, so that it can be tried once.
    fn take(&self, now_ms: i64, ceremony: &str) -> Result<Step, PasskeyError> {
        self.pending()
            .remove(&tokens::sha256_hex(ceremony))
            .filter(|p| p.expires_at > now_ms)
            .map(|p| p.step)
            .ok_or(PasskeyError::Expired)
    }

    /// A token for the link that adds a passkey to the account of `login`,
    /// whose password was checked a moment ago. The ticket keeps the hash that
    /// check was made against and the state of two-step verification then: a
    /// change of either voids it, and here already gives `Expired` instead of
    /// a dead link. The account's earlier link stops working.
    pub fn issue_ticket(
        &self,
        db: &Db,
        now_ms: i64,
        login: &VerifiedLogin,
    ) -> Result<String, PasskeyError> {
        let owner = Ticket {
            user_id: login.user.id.clone(),
            password_hash: login.password_hash().to_string(),
            two_step_since: login.two_step_since(),
        };
        let current: bool = lock(db)
            .query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM users WHERE {TICKET_HOLDS})"),
                params![owner.user_id, owner.password_hash, owner.two_step_since],
                |r| r.get(0),
            )
            .map_err(internal)?;
        if !current {
            return Err(PasskeyError::Expired);
        }
        self.keep(now_ms, Step::Ticket(owner))
    }

    /// Starts adding a passkey: the ceremony's token, the account's username,
    /// and the options for the browser. The ticket stays usable, so a
    /// cancelled prompt can be tried again; only the registration started last
    /// can be finished.
    pub fn begin_add(
        &self,
        db: &Db,
        now_ms: i64,
        ticket: &str,
    ) -> Result<(String, String, CreationChallengeResponse), PasskeyError> {
        let key = tokens::sha256_hex(ticket);
        let owner = live_ticket(&self.pending(), now_ms, &key)?;
        let (username, display_name, existing) = {
            let conn = lock(db);
            let (username, display_name): (String, String) = conn
                .query_row(
                    &format!("SELECT username, display_name FROM users WHERE {TICKET_HOLDS}"),
                    params![owner.user_id, owner.password_hash, owner.two_step_since],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(internal)?
                .ok_or(PasskeyError::Expired)?;
            let existing = conn
                .prepare("SELECT cred_id FROM passkeys WHERE user_id = ?1")
                .and_then(|mut st| {
                    st.query_map([&owner.user_id], |r| r.get(0))?
                        .collect::<rusqlite::Result<Vec<CredentialID>>>()
                })
                .map_err(internal)?;
            (username, display_name, existing)
        };
        // `finish_add` decides; this keeps the browser from making a passkey
        // that could not be stored.
        if existing.len() >= MAX_PER_ACCOUNT {
            return Err(PasskeyError::LimitReached);
        }
        let uuid = Uuid::parse_str(&owner.user_id).map_err(internal)?;
        let (mut options, state) = self
            .webauthn
            .start_passkey_registration(uuid, &username, &display_name, Some(existing))
            .map_err(internal)?;
        // Signing in asks for no username, so the passkey has to be one the
        // browser can find by itself. The library asks for the opposite; it
        // is a hint to the browser that is not checked afterwards.
        let selection = options
            .public_key
            .authenticator_selection
            .get_or_insert_default();
        selection.resident_key = Some(ResidentKeyRequirement::Required);
        selection.require_resident_key = true;
        let state = Box::new(state);
        let ceremony = self.keep(now_ms, Step::Add { ticket: key, state })?;
        Ok((ceremony, username, options))
    }

    /// Checks the browser's answer, stores the passkey and returns the
    /// account's username. The ticket is used up when this succeeds.
    pub fn finish_add(
        &self,
        db: &Db,
        now_ms: i64,
        ticket: &str,
        ceremony: &str,
        name: &str,
        cred: &RegisterPublicKeyCredential,
    ) -> Result<String, PasskeyError> {
        let key = tokens::sha256_hex(ticket);
        let state = match self.take(now_ms, ceremony)? {
            Step::Add { ticket, state } if ticket == key => state,
            _ => return Err(PasskeyError::Expired),
        };
        let passkey = match self.webauthn.finish_passkey_registration(cred, &state) {
            Ok(passkey) => passkey,
            Err(e) => {
                // The library reports a passkey the account already has as
                // something else. Only this account's own passkeys are told
                // apart: another account's must not be revealed.
                let owner = live_ticket(&self.pending(), now_ms, &key).ok();
                return Err(match owner {
                    Some(owner) if has_credential(db, &owner.user_id, &cred.raw_id)? => {
                        PasskeyError::AlreadyAdded
                    }
                    _ => PasskeyError::Rejected(e),
                });
            }
        };
        // Held until the passkey is stored: two registrations started from
        // one ticket cannot both use it.
        let mut pending = self.pending();
        let owner = live_ticket(&pending, now_ms, &key)?;
        let username = store_new(db, now_ms, &owner, &clean_name(name), &passkey)?;
        pending.remove(&key);
        Ok(username)
    }

    /// Starts a sign-in: the ceremony's token and the options for the browser.
    pub fn begin_sign_in(
        &self,
        now_ms: i64,
        orca: OrcaSignIn,
    ) -> Result<(String, RequestChallengeResponse), PasskeyError> {
        let (mut options, state) = self
            .webauthn
            .start_discoverable_authentication()
            .map_err(internal)?;
        // A button starts it, not the autofill of a username field.
        options.mediation = None;
        let state = Box::new(state);
        let ceremony = self.keep(now_ms, Step::SignIn { state, orca })?;
        Ok((ceremony, options))
    }

    /// Checks the browser's answer and issues the code for OrcaSlicer.
    pub fn finish_sign_in(
        &self,
        db: &Db,
        now_ms: i64,
        ceremony: &str,
        cred: &PublicKeyCredential,
    ) -> Result<SignedIn, PasskeyError> {
        let Step::SignIn { state, orca } = self.take(now_ms, ceremony)? else {
            return Err(PasskeyError::Expired);
        };
        let (user, cred_id) = self
            .webauthn
            .identify_discoverable_authentication(cred)
            .map_err(PasskeyError::Rejected)?;
        let (id, stored): (String, String) = lock(db)
            .query_row(
                "SELECT id, credential FROM passkeys WHERE cred_id = ?1 AND user_id = ?2",
                params![cred_id, user.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(internal)?
            .ok_or(PasskeyError::Unknown)?;
        let mut passkey = read_stored(&id, &stored)?;
        let result = self
            .webauthn
            .finish_discoverable_authentication_v2(cred, *state, &passkey)
            .map_err(PasskeyError::Rejected)?;
        passkey.update_credential(&result);
        let updated = serde_json::to_string(&passkey).map_err(internal)?;
        let (username, code) = store_use(db, now_ms, &id, &stored, &updated, &orca.challenge)?;
        Ok(SignedIn {
            username,
            code,
            orca,
        })
    }

    /// A token for the link that unlocks what `request` says. The earlier
    /// link of the same pane session stops working.
    pub fn issue_unlock_ticket(
        &self,
        now_ms: i64,
        request: UnlockRequest,
    ) -> Result<String, PasskeyError> {
        self.keep(now_ms, Step::UnlockTicket(request))
    }

    /// The account a link to unlock was made for, while the link works.
    pub fn unlocker(&self, db: &Db, now_ms: i64, ticket: &str) -> Option<User> {
        let key = tokens::sha256_hex(ticket);
        let request = live_unlock(&self.pending(), now_ms, &key).ok()?;
        accounts::find_by_id(db, &request.user_id).ok()
    }

    /// Starts an unlock. Only the account's own passkeys that may unlock are
    /// asked for (see `unlocking`). The ticket stays usable, so a cancelled
    /// prompt can be tried again; only the unlock started last can be
    /// finished.
    pub fn begin_unlock(
        &self,
        db: &Db,
        now_ms: i64,
        ticket: &str,
    ) -> Result<UnlockStarted, PasskeyError> {
        let key = tokens::sha256_hex(ticket);
        let request = live_unlock(&self.pending(), now_ms, &key)?;
        let (username, stored) = {
            let conn = lock(db);
            // `finish_unlock` decides; this tells before the browser asks.
            let owner = Some(request.user_id.as_str());
            admin::check_unlock(&conn, now_ms, owner, &request.token_hash, request.epoch)
                .map_err(not_open)?;
            let username: String = conn
                .query_row(
                    "SELECT username FROM users WHERE id = ?1",
                    [&request.user_id],
                    |r| r.get(0),
                )
                .map_err(internal)?;
            let rows = unlocking(&conn, &request.user_id).map_err(internal)?;
            (username, rows)
        };
        let stored = stored
            .into_iter()
            .map(|(id, credential)| {
                let passkey = read_stored(&id, &credential)?;
                Ok(Stored {
                    id,
                    credential,
                    passkey,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        // With an empty list the browser would offer any passkey.
        if stored.is_empty() {
            return Err(PasskeyError::Unknown);
        }
        let passkeys: Vec<Passkey> = stored.iter().map(|s| s.passkey.clone()).collect();
        let (options, state) = self
            .webauthn
            .start_passkey_authentication(&passkeys)
            .map_err(internal)?;
        let step = Step::Unlock {
            ticket: key,
            state: Box::new(state),
            stored,
        };
        Ok(UnlockStarted {
            ceremony: self.keep(now_ms, step)?,
            username,
            minutes: request.minutes,
            options,
        })
    }

    /// Checks the browser's answer and unlocks the pane session the ticket was
    /// made for. The ticket is used up when this succeeds.
    pub fn finish_unlock(
        &self,
        db: &Db,
        now_ms: i64,
        ticket: &str,
        ceremony: &str,
        cred: &PublicKeyCredential,
    ) -> Result<(), PasskeyError> {
        let key = tokens::sha256_hex(ticket);
        let (state, stored) = match self.take(now_ms, ceremony)? {
            Step::Unlock {
                ticket,
                state,
                stored,
            } if ticket == key => (state, stored),
            _ => return Err(PasskeyError::Expired),
        };
        let result = self
            .webauthn
            .finish_passkey_authentication(cred, &state)
            .map_err(|e| match e {
                WebauthnError::CredentialNotFound => PasskeyError::Unknown,
                e => PasskeyError::Rejected(e),
            })?;
        let mut used = stored
            .into_iter()
            .find(|s| s.passkey.cred_id() == result.cred_id())
            .ok_or(PasskeyError::Unknown)?;
        used.passkey.update_credential(&result);
        // Held until the unlock is written: the ticket cannot be replaced or
        // used a second time meanwhile.
        let mut pending = self.pending();
        let request = live_unlock(&pending, now_ms, &key)?;
        store_unlock(db, now_ms, &request, &used)?;
        pending.remove(&key);
        Ok(())
    }
}

/// Forgets what was started with the ticket `key`.
fn drop_started(pending: &mut HashMap<String, Pending>, key: &str) {
    pending.retain(|_, p| match &p.step {
        Step::Add { ticket, .. } | Step::Unlock { ticket, .. } => ticket != key,
        _ => true,
    });
}

fn live_ticket(
    pending: &HashMap<String, Pending>,
    now_ms: i64,
    key: &str,
) -> Result<Ticket, PasskeyError> {
    match pending.get(key) {
        Some(Pending {
            expires_at,
            step: Step::Ticket(t),
        }) if *expires_at > now_ms => Ok(t.clone()),
        _ => Err(PasskeyError::Expired),
    }
}

/// Like `live_ticket`, for a link to unlock.
fn live_unlock(
    pending: &HashMap<String, Pending>,
    now_ms: i64,
    key: &str,
) -> Result<UnlockRequest, PasskeyError> {
    match pending.get(key) {
        Some(Pending {
            expires_at,
            step: Step::UnlockTicket(request),
        }) if *expires_at > now_ms => Ok(request.clone()),
        _ => Err(PasskeyError::Expired),
    }
}

/// Why the rules of an unlock refused it.
fn not_open(e: AdminError) -> PasskeyError {
    match e {
        AdminError::NotAdmin | AdminError::Locked => PasskeyError::NoLongerOpen,
        _ => PasskeyError::Internal,
    }
}

fn read_stored(id: &str, credential: &str) -> Result<Passkey, PasskeyError> {
    serde_json::from_str(credential).map_err(|_| {
        tracing::error!("cannot read the stored passkey {id}");
        PasskeyError::Internal
    })
}

/// Whether the account has the passkey with this credential id.
fn has_credential(db: &Db, user_id: &str, cred_id: &[u8]) -> Result<bool, PasskeyError> {
    lock(db)
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM passkeys WHERE user_id = ?1 AND cred_id = ?2)",
            params![user_id, cred_id],
            |r| r.get(0),
        )
        .map_err(internal)
}

/// The last step of `finish_add`; returns the username. The passkey is stored
/// only while the ticket holds (`TICKET_HOLDS`), in the same statement: a
/// reset removes the account's passkeys, and one that was being added at that
/// moment must not come after it.
fn store_new(
    db: &Db,
    now_ms: i64,
    owner: &Ticket,
    name: &str,
    passkey: &Passkey,
) -> Result<String, PasskeyError> {
    let credential = serde_json::to_string(passkey).map_err(internal)?;
    let mut conn = lock(db);
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(internal)?;
    let count: usize = tx
        .query_row(
            "SELECT count(*) FROM passkeys WHERE user_id = ?1",
            [&owner.user_id],
            |r| r.get(0),
        )
        .map_err(internal)?;
    if count >= MAX_PER_ACCOUNT {
        return Err(PasskeyError::LimitReached);
    }
    let stored = tx
        .execute(
            &format!(
                "INSERT INTO passkeys(id, user_id, cred_id, name, credential, created_at)
                 SELECT ?4, id, ?5, ?6, ?7, ?8 FROM users WHERE {TICKET_HOLDS}"
            ),
            params![
                owner.user_id,
                owner.password_hash,
                owner.two_step_since,
                Uuid::new_v4().to_string(),
                passkey.cred_id(),
                name,
                credential,
                now_ms
            ],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(f, _)
                if f.extended_code == ffi::SQLITE_CONSTRAINT_UNIQUE =>
            {
                PasskeyError::AlreadyAdded
            }
            e => internal(e),
        })?;
    if stored == 0 {
        return Err(PasskeyError::Expired);
    }
    let username = tx
        .query_row(
            "SELECT username FROM users WHERE id = ?1",
            [&owner.user_id],
            |r| r.get(0),
        )
        .map_err(internal)?;
    tx.commit().map_err(internal)?;
    Ok(username)
}

/// The last step of `finish_sign_in`: writes the passkey back and issues the
/// auth code, returned with the account's username. Both happen only while
/// the stored passkey is still `checked`, the one the answer was checked
/// against. It is not when the passkey or its account was removed meanwhile,
/// or when another sign-in moved its counter on.
fn store_use(
    db: &Db,
    now_ms: i64,
    id: &str,
    checked: &str,
    updated: &str,
    code_challenge: &str,
) -> Result<(String, String), PasskeyError> {
    let mut conn = lock(db);
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(internal)?;
    let changed = tx
        .execute(
            "UPDATE passkeys SET credential = ?3, last_used_at = ?4
             WHERE id = ?1 AND credential = ?2",
            params![id, checked, updated, now_ms],
        )
        .map_err(internal)?;
    if changed == 0 {
        return Err(PasskeyError::Unknown);
    }
    let (user_id, username): (String, String) = tx
        .query_row(
            "SELECT u.id, u.username FROM passkeys p JOIN users u ON u.id = p.user_id
             WHERE p.id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(internal)?;
    let code = tokens::insert_auth_code(&tx, now_ms, &user_id, code_challenge)
        .map_err(|_| PasskeyError::Internal)?;
    tx.commit().map_err(internal)?;
    Ok((username, code))
}

/// The last step of `finish_unlock`: unlocks the pane session and writes the
/// used passkey back, both or neither. The passkey must still be one of the
/// account's that may unlock, and as it was when the unlock was started. It is
/// not when it was removed meanwhile, or when another use moved its counter on.
fn store_unlock(
    db: &Db,
    now_ms: i64,
    request: &UnlockRequest,
    used: &Stored,
) -> Result<(), PasskeyError> {
    let updated = serde_json::to_string(&used.passkey).map_err(internal)?;
    let mut conn = lock(db);
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(internal)?;
    let UnlockRequest {
        user_id,
        token_hash,
        epoch,
        minutes,
    } = request;
    // First, so that a reset, which also removes the passkeys, is told as
    // what it is.
    admin::unlock_in(&tx, now_ms, Some(user_id), token_hash, *epoch, *minutes).map_err(not_open)?;
    let still_good = unlocking(&tx, user_id)
        .map_err(internal)?
        .iter()
        .any(|(id, credential)| *id == used.id && *credential == used.credential);
    if !still_good {
        return Err(PasskeyError::Unknown);
    }
    tx.execute(
        "UPDATE passkeys SET credential = ?2, last_used_at = ?3 WHERE id = ?1",
        params![used.id, updated, now_ms],
    )
    .map_err(internal)?;
    tx.commit().map_err(internal)
}

/// A name as it is stored: one short line, never blank.
fn clean_name(name: &str) -> String {
    let name: String = name.chars().filter(|c| !c.is_control()).collect();
    let name: String = name.trim().chars().take(MAX_NAME).collect();
    match name.trim_end() {
        "" => "Passkey".to_string(),
        n => n.to_string(),
    }
}

/// The account's passkeys, oldest first.
pub fn list(db: &Db, user_id: &str) -> rusqlite::Result<Vec<PasskeyRow>> {
    let conn = lock(db);
    let mut stmt = conn.prepare(
        "SELECT id, name, created_at, last_used_at, credential FROM passkeys
         WHERE user_id = ?1 ORDER BY created_at, rowid",
    )?;
    let rows = stmt.query_map([user_id], |r| {
        Ok(PasskeyRow {
            id: r.get(0)?,
            name: r.get(1)?,
            created_at: r.get(2)?,
            last_used_at: r.get(3)?,
            synced: is_synced(&r.get::<_, String>(4)?),
        })
    })?;
    rows.collect()
}

/// The account's passkeys that may unlock the account actions, as id and
/// stored credential: the one place that decides it. Before two-step
/// verification was turned on, the password alone was enough to add a
/// passkey, so only those added since then count.
fn unlocking(conn: &Connection, user_id: &str) -> rusqlite::Result<Vec<(String, String)>> {
    conn.prepare(
        "SELECT p.id, p.credential FROM passkeys p
         JOIN user_totp t ON t.user_id = p.user_id AND t.confirmed = 1
         WHERE p.user_id = ?1 AND p.created_at >= t.enabled_at",
    )?
    .query_map([user_id], |r| Ok((r.get(0)?, r.get(1)?)))?
    .collect()
}

/// Whether the account has a passkey that may unlock the account actions.
pub fn can_unlock(db: &Db, user_id: &str) -> rusqlite::Result<bool> {
    Ok(!unlocking(&lock(db), user_id)?.is_empty())
}

/// The library has no way to ask a `Passkey` for this, but stores it.
fn is_synced(credential: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(credential)
        .ok()
        .and_then(|v| v.pointer("/cred/backup_state")?.as_bool())
        .unwrap_or(false)
}

/// Removes one of the account's passkeys. `Ok(false)` when it has none with
/// this id.
pub fn remove(db: &Db, user_id: &str, id: &str) -> rusqlite::Result<bool> {
    let removed = lock(db).execute(
        "DELETE FROM passkeys WHERE id = ?1 AND user_id = ?2",
        [id, user_id],
    )?;
    Ok(removed > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts;
    use crate::db::open_in_memory;

    /// An account with one passkey `k` whose stored credential is `old`.
    fn with_passkey() -> (Db, String) {
        let db = open_in_memory();
        let uid = accounts::create_user(&db, 1, "duck", "Duck", "correct horse")
            .unwrap()
            .id;
        lock(&db)
            .execute(
                "INSERT INTO passkeys(id, user_id, cred_id, name, credential, created_at)
                 VALUES ('k', ?1, x'01', 'Key', 'old', 1)",
                [&uid],
            )
            .unwrap();
        (db, uid)
    }

    fn codes(db: &Db) -> i64 {
        lock(db)
            .query_row("SELECT count(*) FROM auth_codes", [], |r| r.get(0))
            .unwrap()
    }

    /// The answer was checked, and then the passkey went away or changed
    /// before the code was issued.
    #[test]
    fn no_code_when_the_passkey_changed_after_the_check() {
        let (db, uid) = with_passkey();
        assert!(remove(&db, &uid, "k").unwrap());
        assert_eq!(
            store_use(&db, 5, "k", "old", "new", "c"),
            Err(PasskeyError::Unknown)
        );
        assert_eq!(codes(&db), 0);

        let (db, _) = with_passkey();
        accounts::reset_password(&db, "duck").unwrap();
        assert_eq!(
            store_use(&db, 5, "k", "old", "new", "c"),
            Err(PasskeyError::Unknown)
        );
        assert_eq!(codes(&db), 0);

        let (db, uid) = with_passkey();
        let (username, _) = store_use(&db, 5, "k", "old", "new", "c").unwrap();
        assert_eq!(username, "duck");
        // A second sign-in checked against the same state.
        assert_eq!(
            store_use(&db, 6, "k", "old", "newer", "c"),
            Err(PasskeyError::Unknown)
        );
        assert_eq!(codes(&db), 1);
        assert_eq!(list(&db, &uid).unwrap()[0].last_used_at, Some(5));
    }

    fn server() -> Passkeys {
        Passkeys::new(&Url::parse("https://orca.example.org").unwrap()).unwrap()
    }

    /// The step a link for the account `user_id` is waiting in.
    fn ticket(user_id: &str) -> Step {
        Step::Ticket(Ticket {
            user_id: user_id.to_string(),
            password_hash: "hash".into(),
            two_step_since: None,
        })
    }

    #[test]
    fn open_links_do_not_block_sign_ins() {
        let (pk, db) = (server(), open_in_memory());
        accounts::create_user(&db, 1, "duck", "Duck", "correct horse").unwrap();
        let login = accounts::verify_login(&db, "duck", "correct horse").unwrap();
        // Links and registrations share their places.
        let link = pk.issue_ticket(&db, 1, &login).unwrap();
        pk.begin_add(&db, 1, &link).unwrap();
        for n in 2..MAX_PENDING {
            pk.keep(1, ticket(&n.to_string())).unwrap();
        }
        assert_eq!(pk.keep(1, ticket("teal")), Err(PasskeyError::Busy));
        // Starting again takes the place of the one before.
        pk.begin_add(&db, 1, &link).unwrap();
        let orca = OrcaSignIn {
            challenge: "c".into(),
            state: "s".into(),
            loopback: Url::parse("http://127.0.0.1:1/").unwrap(),
        };
        pk.begin_sign_in(1, orca).unwrap();
        // Expired ones make room.
        pk.keep(1 + CEREMONY_TTL_MS, ticket("teal")).unwrap();
    }

    #[test]
    fn one_account_holds_two_places_at_most() {
        let (pk, db) = (server(), open_in_memory());
        accounts::create_user(&db, 1, "duck", "Duck", "correct horse").unwrap();
        let login = accounts::verify_login(&db, "duck", "correct horse").unwrap();
        for _ in 0..3 {
            let link = pk.issue_ticket(&db, 1, &login).unwrap();
            assert_eq!(pk.pending().len(), 1);
            for _ in 0..3 {
                pk.begin_add(&db, 1, &link).unwrap();
                assert_eq!(pk.pending().len(), 2);
            }
        }
    }

    /// A newer link was made while a registration with the old one was being
    /// started.
    #[test]
    fn no_registration_is_kept_for_a_dropped_link() {
        let pk = server();
        let old = pk.keep(1, ticket("duck")).unwrap();
        pk.keep(1, ticket("duck")).unwrap();
        let (_, state) = pk
            .webauthn
            .start_passkey_registration(Uuid::new_v4(), "duck", "Duck", None)
            .unwrap();
        let add = Step::Add {
            ticket: tokens::sha256_hex(&old),
            state: Box::new(state),
        };
        assert_eq!(pk.keep(1, add), Err(PasskeyError::Expired));
        assert_eq!(pk.pending().len(), 1);
    }

    #[test]
    fn debug_output_leaves_the_code_out() {
        let done = SignedIn {
            username: "duck".into(),
            code: "s3cret-code".into(),
            orca: OrcaSignIn {
                challenge: "c".into(),
                state: "s".into(),
                loopback: Url::parse("http://127.0.0.1:1/").unwrap(),
            },
        };
        assert!(!format!("{done:?}").contains("s3cret-code"));
    }
}

//! Passkeys without HTTP: a software authenticator in place of the browser.

mod common;

use common::soft_key::{SoftKey, replay, said_from};
use common::{CHALLENGE, NOW_MS, VERIFIER};
use localorcacloud::accounts::{self, AccountError, Role, VerifiedLogin};
use localorcacloud::db::{self, Db, lock};
use localorcacloud::passkeys::{
    self, CEREMONY_TTL_MS, MAX_PENDING, MAX_PER_ACCOUNT, OrcaSignIn, PasskeyError, Passkeys,
    SignedIn, UNLOCK_TTL_MS, UnlockRequest,
};
use localorcacloud::{admin, tokens, totp, twostep, web};
use webauthn_rs::prelude::{
    PublicKeyCredential, RegisterPublicKeyCredential, Url, Uuid, WebauthnError,
};

const ORIGIN: &str = "https://orca.example.org";
const PW: &str = "correct horse battery";

fn server() -> (Passkeys, Db) {
    let pk = Passkeys::new(&Url::parse(ORIGIN).unwrap()).unwrap();
    (pk, db::open_in_memory())
}

fn account(db: &Db, name: &str) -> String {
    accounts::create_user(db, NOW_MS, name, "", PW).unwrap().id
}

/// The account with its password just checked.
fn login(db: &Db, uid: &str) -> VerifiedLogin {
    accounts::verify_login_by_id(db, uid, PW).unwrap()
}

fn orca() -> OrcaSignIn {
    OrcaSignIn {
        challenge: CHALLENGE.into(),
        state: "orca-state".into(),
        loopback: Url::parse("http://127.0.0.1:41172/callback").unwrap(),
    }
}

/// Adds the passkey of a new key to the account.
async fn add(pk: &Passkeys, db: &Db, uid: &str) -> SoftKey {
    add_with(pk, db, uid, SoftKey::new()).await
}

async fn add_with(pk: &Passkeys, db: &Db, uid: &str, key: SoftKey) -> SoftKey {
    add_at(pk, db, NOW_MS, uid, key).await
}

async fn add_at(pk: &Passkeys, db: &Db, now: i64, uid: &str, mut key: SoftKey) -> SoftKey {
    let ticket = pk.issue_ticket(db, now, &login(db, uid)).unwrap();
    let (ceremony, _, options) = pk.begin_add(db, now, &ticket).unwrap();
    let made = key.create(ORIGIN, &options).await;
    pk.finish_add(db, now, &ticket, &ceremony, "Key", &made)
        .unwrap();
    key
}

async fn sign_in(
    pk: &Passkeys,
    db: &Db,
    now: i64,
    key: &mut SoftKey,
) -> Result<SignedIn, PasskeyError> {
    let (ceremony, options) = pk.begin_sign_in(now, orca()).unwrap();
    let answer = key.get(ORIGIN, &options).await;
    pk.finish_sign_in(db, now, &ceremony, &answer)
}

fn codes(db: &Db) -> i64 {
    lock(db)
        .query_row("SELECT count(*) FROM auth_codes", [], |r| r.get(0))
        .unwrap()
}

fn count(db: &Db, uid: &str) -> usize {
    passkeys::list(db, uid).unwrap().len()
}

#[tokio::test]
async fn add_then_sign_in() {
    let (pk, db) = server();
    assert_eq!(pk.origin(), ORIGIN);
    let uid = account(&db, "duck");
    let ticket = pk.issue_ticket(&db, NOW_MS, &login(&db, &uid)).unwrap();
    let (ceremony, username, options) = pk.begin_add(&db, NOW_MS, &ticket).unwrap();
    assert_eq!(username, "duck");
    let mut key = SoftKey::new();
    let made = key.create(ORIGIN, &options).await;
    pk.finish_add(&db, NOW_MS, &ticket, &ceremony, "Laptop", &made)
        .unwrap();

    let rows = passkeys::list(&db, &uid).unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(
        (row.name.as_str(), row.created_at, row.last_used_at),
        ("Laptop", NOW_MS, None)
    );

    let later = NOW_MS + 5000;
    let done = sign_in(&pk, &db, later, &mut key).await.unwrap();
    assert_eq!(done.username, "duck");
    assert_eq!(done.orca.state, "orca-state");
    assert_eq!(done.orca.loopback, orca().loopback);
    assert_eq!(
        tokens::redeem_auth_code(&db, later, &done.code, VERIFIER),
        Ok(uid.clone())
    );
    assert_eq!(
        passkeys::list(&db, &uid).unwrap()[0].last_used_at,
        Some(later)
    );
    // And again: the stored passkey is still good.
    sign_in(&pk, &db, later, &mut key).await.unwrap();
}

#[tokio::test]
async fn options_ask_for_a_verified_discoverable_passkey() {
    let (pk, db) = server();
    let uid = account(&db, "duck");
    let key = add(&pk, &db, &uid).await;
    let ticket = pk.issue_ticket(&db, NOW_MS, &login(&db, &uid)).unwrap();
    let (_, _, options) = pk.begin_add(&db, NOW_MS, &ticket).unwrap();
    let user_id = Uuid::parse_str(&uid).unwrap().as_bytes().to_vec();
    assert_eq!(options.public_key.user.id, user_id);
    let excluded = options.public_key.exclude_credentials.as_ref().unwrap();
    assert_eq!(excluded.len(), 1);
    assert_eq!(
        excluded[0].id,
        key.passkey.as_ref().unwrap().credential_id.to_vec()
    );
    let v = serde_json::to_value(&options).unwrap();
    let v = &v["publicKey"];
    assert_eq!(v["rp"]["id"], "orca.example.org");
    assert_eq!(v["rp"]["name"], "LocalOrcaCloud");
    let selection = &v["authenticatorSelection"];
    assert_eq!(selection["residentKey"], "required");
    assert_eq!(selection["requireResidentKey"], true);
    assert_eq!(selection["userVerification"], "required");
    assert!(v["attestation"].is_null() || v["attestation"] == "none");

    let (_, options) = pk.begin_sign_in(NOW_MS, orca()).unwrap();
    let v = serde_json::to_value(&options).unwrap();
    assert!(v.get("mediation").is_none());
    assert_eq!(v["publicKey"]["rpId"], "orca.example.org");
    assert_eq!(v["publicKey"]["userVerification"], "required");
    assert_eq!(v["publicKey"]["allowCredentials"], serde_json::json!([]));
}

#[tokio::test]
async fn ceremony_works_once() {
    let (pk, db) = server();
    let uid = account(&db, "duck");
    let ticket = pk.issue_ticket(&db, NOW_MS, &login(&db, &uid)).unwrap();
    let (ceremony, _, options) = pk.begin_add(&db, NOW_MS, &ticket).unwrap();
    let mut key = SoftKey::new();
    let made = key.create(ORIGIN, &options).await;
    // An answer to something else uses the ceremony up.
    let teal = account(&db, "teal");
    let teals = pk.issue_ticket(&db, NOW_MS, &login(&db, &teal)).unwrap();
    let (_, _, other) = pk.begin_add(&db, NOW_MS, &teals).unwrap();
    let wrong = replay(&made, &other);
    assert_eq!(
        pk.finish_add(&db, NOW_MS, &ticket, &ceremony, "Key", &wrong),
        Err(PasskeyError::Rejected(WebauthnError::MismatchedChallenge))
    );
    assert_eq!(
        pk.finish_add(&db, NOW_MS, &ticket, &ceremony, "Key", &made),
        Err(PasskeyError::Expired)
    );
    // The ticket is still good for another try, until one succeeds.
    let (ceremony, _, options) = pk.begin_add(&db, NOW_MS, &ticket).unwrap();
    let made = key.create(ORIGIN, &options).await;
    pk.finish_add(&db, NOW_MS, &ticket, &ceremony, "Key", &made)
        .unwrap();
    assert!(matches!(
        pk.begin_add(&db, NOW_MS, &ticket),
        Err(PasskeyError::Expired)
    ));
    assert_eq!(
        pk.finish_add(&db, NOW_MS, &ticket, &ceremony, "Key", &made),
        Err(PasskeyError::Expired)
    );
    assert_eq!(count(&db, &uid), 1);

    let (ceremony, options) = pk.begin_sign_in(NOW_MS, orca()).unwrap();
    let answer = key.get(ORIGIN, &options).await;
    pk.finish_sign_in(&db, NOW_MS, &ceremony, &answer).unwrap();
    assert!(matches!(
        pk.finish_sign_in(&db, NOW_MS, &ceremony, &answer),
        Err(PasskeyError::Expired)
    ));
    assert_eq!(codes(&db), 1);
}

/// So two registrations started from one ticket cannot both succeed.
#[tokio::test]
async fn starting_again_drops_the_registration_before() {
    let (pk, db) = server();
    let uid = account(&db, "duck");
    let ticket = pk.issue_ticket(&db, NOW_MS, &login(&db, &uid)).unwrap();
    let (first, _, first_options) = pk.begin_add(&db, NOW_MS, &ticket).unwrap();
    let (second, _, second_options) = pk.begin_add(&db, NOW_MS, &ticket).unwrap();
    let made = SoftKey::new().create(ORIGIN, &first_options).await;
    assert_eq!(
        pk.finish_add(&db, NOW_MS, &ticket, &first, "Key", &made),
        Err(PasskeyError::Expired)
    );
    let made = SoftKey::new().create(ORIGIN, &second_options).await;
    pk.finish_add(&db, NOW_MS, &ticket, &second, "Key", &made)
        .unwrap();
    assert_eq!(count(&db, &uid), 1);
}

#[tokio::test]
async fn only_the_newest_link_of_an_account_works() {
    let (pk, db) = server();
    let duck = account(&db, "duck");
    let teal = account(&db, "teal");
    let teals = pk.issue_ticket(&db, NOW_MS, &login(&db, &teal)).unwrap();
    let old = pk.issue_ticket(&db, NOW_MS, &login(&db, &duck)).unwrap();
    let (ceremony, _, options) = pk.begin_add(&db, NOW_MS, &old).unwrap();
    let new = pk.issue_ticket(&db, NOW_MS, &login(&db, &duck)).unwrap();
    let made = SoftKey::new().create(ORIGIN, &options).await;
    assert_eq!(
        pk.finish_add(&db, NOW_MS, &old, &ceremony, "Key", &made),
        Err(PasskeyError::Expired)
    );
    assert!(matches!(
        pk.begin_add(&db, NOW_MS, &old),
        Err(PasskeyError::Expired)
    ));
    pk.begin_add(&db, NOW_MS, &new).unwrap();
    // Another account's link is left alone.
    pk.begin_add(&db, NOW_MS, &teals).unwrap();
}

#[tokio::test]
async fn a_ceremony_belongs_to_its_ticket() {
    let (pk, db) = server();
    let duck = account(&db, "duck");
    let teal = account(&db, "teal");
    let duck_ticket = pk.issue_ticket(&db, NOW_MS, &login(&db, &duck)).unwrap();
    let teal_ticket = pk.issue_ticket(&db, NOW_MS, &login(&db, &teal)).unwrap();
    let (ceremony, _, options) = pk.begin_add(&db, NOW_MS, &teal_ticket).unwrap();
    let made = SoftKey::new().create(ORIGIN, &options).await;
    assert_eq!(
        pk.finish_add(&db, NOW_MS, &duck_ticket, &ceremony, "Key", &made),
        Err(PasskeyError::Expired)
    );
    assert_eq!((count(&db, &duck), count(&db, &teal)), (0, 0));
}

#[tokio::test]
async fn ceremony_expires() {
    let (pk, db) = server();
    let uid = account(&db, "duck");
    let mut key = add(&pk, &db, &uid).await;
    let (ceremony, options) = pk.begin_sign_in(NOW_MS, orca()).unwrap();
    let answer = key.get(ORIGIN, &options).await;
    assert!(matches!(
        pk.finish_sign_in(&db, NOW_MS + CEREMONY_TTL_MS, &ceremony, &answer),
        Err(PasskeyError::Expired)
    ));
    let (ceremony, options) = pk.begin_sign_in(NOW_MS, orca()).unwrap();
    let answer = key.get(ORIGIN, &options).await;
    pk.finish_sign_in(&db, NOW_MS + CEREMONY_TTL_MS - 1, &ceremony, &answer)
        .unwrap();
}

#[tokio::test]
async fn ticket_expires() {
    let (pk, db) = server();
    let uid = account(&db, "duck");
    let ticket = pk.issue_ticket(&db, NOW_MS, &login(&db, &uid)).unwrap();
    let late = NOW_MS + CEREMONY_TTL_MS;
    // Started just in time, finished too late.
    let (ceremony, _, options) = pk.begin_add(&db, late - 1, &ticket).unwrap();
    let made = SoftKey::new().create(ORIGIN, &options).await;
    assert_eq!(
        pk.finish_add(&db, late, &ticket, &ceremony, "Key", &made),
        Err(PasskeyError::Expired)
    );
    assert!(matches!(
        pk.begin_add(&db, late, &ticket),
        Err(PasskeyError::Expired)
    ));
    assert!(matches!(
        pk.begin_add(&db, NOW_MS, "made up"),
        Err(PasskeyError::Expired)
    ));
    assert_eq!(count(&db, &uid), 0);
}

/// Starts adding a passkey, runs `change`, and finishes. Nothing may be stored.
async fn change_during_registration(change: impl FnOnce(&Db, &str)) {
    let (pk, db) = server();
    let uid = account(&db, "duck");
    let ticket = pk.issue_ticket(&db, NOW_MS, &login(&db, &uid)).unwrap();
    let (ceremony, _, options) = pk.begin_add(&db, NOW_MS, &ticket).unwrap();
    let made = SoftKey::new().create(ORIGIN, &options).await;
    change(&db, &uid);
    assert_eq!(
        pk.finish_add(&db, NOW_MS, &ticket, &ceremony, "Key", &made),
        Err(PasskeyError::Expired)
    );
    // The link itself is dead too.
    assert!(matches!(
        pk.begin_add(&db, NOW_MS, &ticket),
        Err(PasskeyError::Expired)
    ));
    assert_eq!(count(&db, &uid), 0);
}

#[tokio::test]
async fn reset_voids_a_started_registration() {
    change_during_registration(|db, _| {
        accounts::reset_password(db, "duck").unwrap();
    })
    .await;
}

#[tokio::test]
async fn password_change_voids_a_started_registration() {
    change_during_registration(|db, uid| {
        accounts::change_password(db, uid, PW, "another long password").unwrap();
    })
    .await;
}

/// The old password was checked, and then a reset came before the link was
/// made. The link must not take over the new password's hash.
#[test]
fn reset_after_the_password_check_gives_no_link() {
    let (pk, db) = server();
    let uid = account(&db, "duck");
    let checked = login(&db, &uid);
    pk.issue_ticket(&db, NOW_MS, &checked).unwrap();
    accounts::reset_password(&db, "duck").unwrap();
    assert_eq!(
        pk.issue_ticket(&db, NOW_MS, &checked),
        Err(PasskeyError::Expired)
    );
    assert_eq!(count(&db, &uid), 0);
}

#[test]
fn verify_login_by_id_checks_the_password() {
    let (_, db) = server();
    let uid = account(&db, "duck");
    assert_eq!(login(&db, &uid).user.username, "duck");
    assert!(matches!(
        accounts::verify_login_by_id(&db, &uid, "wrong password"),
        Err(AccountError::BadCredentials)
    ));
    assert!(matches!(
        accounts::verify_login_by_id(&db, "nobody", PW),
        Err(AccountError::NotFound)
    ));
}

#[tokio::test]
async fn removed_passkey_cannot_finish() {
    for delete_account in [false, true] {
        let (pk, db) = server();
        let uid = account(&db, "duck");
        let mut key = add(&pk, &db, &uid).await;
        let (ceremony, options) = pk.begin_sign_in(NOW_MS, orca()).unwrap();
        let answer = key.get(ORIGIN, &options).await;
        if delete_account {
            accounts::delete_user(&db, "duck").unwrap();
        } else {
            let id = passkeys::list(&db, &uid).unwrap()[0].id.clone();
            let other = account(&db, "teal");
            assert!(!passkeys::remove(&db, &other, &id).unwrap());
            assert_eq!(count(&db, &uid), 1);
            assert!(passkeys::remove(&db, &uid, &id).unwrap());
            assert!(!passkeys::remove(&db, &uid, &id).unwrap());
        }
        assert!(matches!(
            pk.finish_sign_in(&db, NOW_MS, &ceremony, &answer),
            Err(PasskeyError::Unknown)
        ));
        assert_eq!(codes(&db), 0);
    }
}

#[tokio::test]
async fn reset_removes_passkeys_and_change_keeps_them() {
    let (pk, db) = server();
    let uid = account(&db, "duck");
    let teal = account(&db, "teal");
    let mut key = add(&pk, &db, &uid).await;
    add(&pk, &db, &teal).await;
    accounts::change_password(&db, &uid, PW, "another long password").unwrap();
    assert_eq!(count(&db, &uid), 1);
    sign_in(&pk, &db, NOW_MS, &mut key).await.unwrap();
    accounts::reset_password(&db, "duck").unwrap();
    assert_eq!((count(&db, &uid), count(&db, &teal)), (0, 1));
    assert!(matches!(
        sign_in(&pk, &db, NOW_MS, &mut key).await,
        Err(PasskeyError::Unknown)
    ));
}

#[tokio::test]
async fn deleting_the_account_removes_them() {
    let (pk, db) = server();
    let uid = account(&db, "duck");
    add(&pk, &db, &uid).await;
    let checked = login(&db, &uid);
    accounts::delete_user(&db, "duck").unwrap();
    let left: i64 = lock(&db)
        .query_row("SELECT count(*) FROM passkeys", [], |r| r.get(0))
        .unwrap();
    assert_eq!(left, 0);
    assert_eq!(
        pk.issue_ticket(&db, NOW_MS, &checked),
        Err(PasskeyError::Expired)
    );
}

#[tokio::test]
async fn passkey_of_another_account_is_not_usable() {
    let (pk, db) = server();
    let duck = account(&db, "duck");
    let teal = account(&db, "teal");
    add(&pk, &db, &duck).await;
    let mut teals = add(&pk, &db, &teal).await;
    let (ceremony, options) = pk.begin_sign_in(NOW_MS, orca()).unwrap();
    let mut answer = teals.get(ORIGIN, &options).await;
    // The signature does not cover the user handle, so it can be swapped.
    let duck_handle = Uuid::parse_str(&duck).unwrap().as_bytes().to_vec();
    answer.response.user_handle = Some(duck_handle);
    assert!(matches!(
        pk.finish_sign_in(&db, NOW_MS, &ceremony, &answer),
        Err(PasskeyError::Unknown)
    ));
    let (ceremony, options) = pk.begin_sign_in(NOW_MS, orca()).unwrap();
    let mut answer = teals.get(ORIGIN, &options).await;
    answer.response.user_handle = None;
    assert!(matches!(
        pk.finish_sign_in(&db, NOW_MS, &ceremony, &answer),
        Err(PasskeyError::Rejected(WebauthnError::InvalidUserUniqueId))
    ));
    assert_eq!(codes(&db), 0);
}

#[tokio::test]
async fn same_passkey_twice_is_refused() {
    let (pk, db) = server();
    let duck = account(&db, "duck");
    let teal = account(&db, "teal");
    let ducks = pk.issue_ticket(&db, NOW_MS, &login(&db, &duck)).unwrap();
    let teals = pk.issue_ticket(&db, NOW_MS, &login(&db, &teal)).unwrap();
    let (ceremony, _, options) = pk.begin_add(&db, NOW_MS, &ducks).unwrap();
    let made = SoftKey::new().create(ORIGIN, &options).await;
    pk.finish_add(&db, NOW_MS, &ducks, &ceremony, "Key", &made)
        .unwrap();
    // For another account.
    let (ceremony, _, options) = pk.begin_add(&db, NOW_MS, &teals).unwrap();
    let again = replay(&made, &options);
    assert_eq!(
        pk.finish_add(&db, NOW_MS, &teals, &ceremony, "Key", &again),
        Err(PasskeyError::AlreadyAdded)
    );
    // For the same account, the library refuses it as excluded; the answer is
    // still that it was added.
    let ducks = pk.issue_ticket(&db, NOW_MS, &login(&db, &duck)).unwrap();
    let (ceremony, _, options) = pk.begin_add(&db, NOW_MS, &ducks).unwrap();
    let again = replay(&made, &options);
    assert_eq!(
        pk.finish_add(&db, NOW_MS, &ducks, &ceremony, "Key", &again),
        Err(PasskeyError::AlreadyAdded)
    );
    assert_eq!((count(&db, &duck), count(&db, &teal)), (1, 0));
}

#[tokio::test]
async fn failed_answer_does_not_reveal_a_passkey_of_another_account() {
    let (pk, db) = server();
    let duck = account(&db, "duck");
    let teal = account(&db, "teal");
    let ducks = pk.issue_ticket(&db, NOW_MS, &login(&db, &duck)).unwrap();
    let (ceremony, _, options) = pk.begin_add(&db, NOW_MS, &ducks).unwrap();
    let made = SoftKey::new().create(ORIGIN, &options).await;
    pk.finish_add(&db, NOW_MS, &ducks, &ceremony, "Key", &made)
        .unwrap();
    // The answer is not replayed for the new challenge, so it fails.
    let teals = pk.issue_ticket(&db, NOW_MS, &login(&db, &teal)).unwrap();
    let (ceremony, _, _) = pk.begin_add(&db, NOW_MS, &teals).unwrap();
    assert_eq!(
        pk.finish_add(&db, NOW_MS, &teals, &ceremony, "Key", &made),
        Err(PasskeyError::Rejected(WebauthnError::MismatchedChallenge))
    );
    assert_eq!((count(&db, &duck), count(&db, &teal)), (1, 0));
}

#[tokio::test]
async fn limit_per_account() {
    let (pk, db) = server();
    let uid = account(&db, "duck");
    let store = |n: usize| {
        lock(&db)
            .execute(
                "INSERT INTO passkeys(id, user_id, cred_id, name, credential, created_at)
                 VALUES (?1, ?2, ?3, 'Key', '{}', 1)",
                (format!("k{n}"), &uid, vec![n as u8]),
            )
            .unwrap();
    };
    for n in 1..MAX_PER_ACCOUNT {
        store(n);
    }
    let ticket = pk.issue_ticket(&db, NOW_MS, &login(&db, &uid)).unwrap();
    let (ceremony, _, options) = pk.begin_add(&db, NOW_MS, &ticket).unwrap();
    let made = SoftKey::new().create(ORIGIN, &options).await;
    // Another one takes the last place meanwhile.
    store(MAX_PER_ACCOUNT);
    assert_eq!(
        pk.finish_add(&db, NOW_MS, &ticket, &ceremony, "Key", &made),
        Err(PasskeyError::LimitReached)
    );
    assert!(matches!(
        pk.begin_add(&db, NOW_MS, &ticket),
        Err(PasskeyError::LimitReached)
    ));
    assert_eq!(count(&db, &uid), MAX_PER_ACCOUNT);
    // Other accounts have their own places, and removing one makes room.
    let teal = account(&db, "teal");
    add(&pk, &db, &teal).await;
    assert!(passkeys::remove(&db, &uid, "k1").unwrap());
    let (ceremony, _, options) = pk.begin_add(&db, NOW_MS, &ticket).unwrap();
    let made = SoftKey::new().create(ORIGIN, &options).await;
    pk.finish_add(&db, NOW_MS, &ticket, &ceremony, "Key", &made)
        .unwrap();
}

#[tokio::test]
async fn unverified_user_is_refused() {
    let (pk, db) = server();
    let uid = account(&db, "duck");
    let ticket = pk.issue_ticket(&db, NOW_MS, &login(&db, &uid)).unwrap();
    let (ceremony, _, options) = pk.begin_add(&db, NOW_MS, &ticket).unwrap();
    let mut no_pin = SoftKey::new();
    no_pin.verifies = false;
    let made = no_pin.create(ORIGIN, &options).await;
    assert_eq!(
        pk.finish_add(&db, NOW_MS, &ticket, &ceremony, "Key", &made),
        Err(PasskeyError::Rejected(WebauthnError::UserNotVerified))
    );
    assert_eq!(count(&db, &uid), 0);

    let mut key = add(&pk, &db, &uid).await;
    key.verifies = false;
    assert!(matches!(
        sign_in(&pk, &db, NOW_MS, &mut key).await,
        Err(PasskeyError::Rejected(WebauthnError::UserNotVerified))
    ));
    assert_eq!(codes(&db), 0);
}

/// Pages a browser would let use this server's passkeys, because they are
/// below its name or on another port of it, are still not this server.
#[tokio::test]
async fn wrong_origin_is_refused_by_the_library() {
    let (pk, db) = server();
    let uid = account(&db, "duck");
    let mut key = add(&pk, &db, &uid).await;
    for origin in [
        "https://evil.orca.example.org",
        "https://orca.example.org:8443",
    ] {
        let ticket = pk.issue_ticket(&db, NOW_MS, &login(&db, &uid)).unwrap();
        let (ceremony, _, options) = pk.begin_add(&db, NOW_MS, &ticket).unwrap();
        let made = SoftKey::new().create(origin, &options).await;
        assert_eq!(
            pk.finish_add(&db, NOW_MS, &ticket, &ceremony, "Key", &made),
            Err(PasskeyError::Rejected(WebauthnError::InvalidRPOrigin)),
            "{origin}"
        );
        let (ceremony, options) = pk.begin_sign_in(NOW_MS, orca()).unwrap();
        let answer = key.get(origin, &options).await;
        assert!(
            matches!(
                pk.finish_sign_in(&db, NOW_MS, &ceremony, &answer),
                Err(PasskeyError::Rejected(WebauthnError::InvalidRPOrigin))
            ),
            "{origin}"
        );
    }
    // A browser never lets an unrelated site get this far; the server does not
    // rely on that.
    let evil = "https://evil.example.net";
    let ticket = pk.issue_ticket(&db, NOW_MS, &login(&db, &uid)).unwrap();
    let (ceremony, _, options) = pk.begin_add(&db, NOW_MS, &ticket).unwrap();
    let mut made = SoftKey::new().create(ORIGIN, &options).await;
    said_from(&mut made.response.client_data_json, evil);
    assert_eq!(
        pk.finish_add(&db, NOW_MS, &ticket, &ceremony, "Key", &made),
        Err(PasskeyError::Rejected(WebauthnError::InvalidRPOrigin))
    );
    let (ceremony, options) = pk.begin_sign_in(NOW_MS, orca()).unwrap();
    let mut answer = key.get(ORIGIN, &options).await;
    said_from(&mut answer.response.client_data_json, evil);
    assert!(matches!(
        pk.finish_sign_in(&db, NOW_MS, &ceremony, &answer),
        Err(PasskeyError::Rejected(WebauthnError::InvalidRPOrigin))
    ));
    assert_eq!((count(&db, &uid), codes(&db)), (1, 0));
}

#[tokio::test]
async fn forged_signature_is_refused() {
    let (pk, db) = server();
    let uid = account(&db, "duck");
    let mut key = add(&pk, &db, &uid).await;
    let mut stranger = add(&pk, &db, &account(&db, "teal")).await;
    let (ceremony, options) = pk.begin_sign_in(NOW_MS, orca()).unwrap();
    let mut answer = key.get(ORIGIN, &options).await;
    answer.response.signature = stranger.get(ORIGIN, &options).await.response.signature;
    assert!(matches!(
        pk.finish_sign_in(&db, NOW_MS, &ceremony, &answer),
        Err(PasskeyError::Rejected(WebauthnError::AuthenticationFailure))
    ));
    assert_eq!(codes(&db), 0);
}

#[tokio::test]
async fn lower_counter_is_refused() {
    let (pk, db) = server();
    let uid = account(&db, "duck");
    let mut counting = SoftKey::new();
    counting.counts = true;
    let mut key = add_with(&pk, &db, &uid, counting).await;
    let copy = key.passkey.clone();
    sign_in(&pk, &db, NOW_MS, &mut key).await.unwrap();
    sign_in(&pk, &db, NOW_MS, &mut key).await.unwrap();
    // A copy made before those sign-ins still counts from where it was.
    let mut cloned = SoftKey::new();
    cloned.passkey = copy;
    assert!(matches!(
        sign_in(&pk, &db, NOW_MS, &mut cloned).await,
        Err(PasskeyError::Rejected(
            WebauthnError::CredentialPossibleCompromise
        ))
    ));
    assert_eq!(codes(&db), 2);
    sign_in(&pk, &db, NOW_MS, &mut key).await.unwrap();
}

#[tokio::test]
async fn names_are_cleaned() {
    let (pk, db) = server();
    let uid = account(&db, "duck");
    let long = "ü".repeat(50);
    let cases = [
        ("  YubiKey 5 ", "YubiKey 5".to_string()),
        ("a\r\n\tb\u{7f}c", "abc".to_string()),
        ("", "Passkey".to_string()),
        (" \n ", "Passkey".to_string()),
        (&long, "ü".repeat(40)),
    ];
    for (n, (given, _)) in cases.iter().enumerate() {
        let now = NOW_MS + n as i64;
        let ticket = pk.issue_ticket(&db, now, &login(&db, &uid)).unwrap();
        let (ceremony, _, options) = pk.begin_add(&db, now, &ticket).unwrap();
        let made = SoftKey::new().create(ORIGIN, &options).await;
        pk.finish_add(&db, now, &ticket, &ceremony, given, &made)
            .unwrap();
    }
    // Oldest first.
    let stored: Vec<String> = passkeys::list(&db, &uid)
        .unwrap()
        .into_iter()
        .map(|r| r.name)
        .collect();
    let expected: Vec<String> = cases.into_iter().map(|(_, e)| e).collect();
    assert_eq!(stored, expected);
}

/// The same new passkey, saying that it stays on its device.
fn device_bound(made: &RegisterPublicKeyCredential) -> RegisterPublicKeyCredential {
    use sha2::{Digest, Sha256};
    const BACKUP_FLAGS: u8 = 0b0001_1000;
    let mut made = made.clone();
    let data = &mut made.response.attestation_object;
    let rp = Sha256::digest(b"orca.example.org");
    let at = data.windows(32).position(|w| w == &rp[..]).unwrap();
    data[at + 32] &= !BACKUP_FLAGS;
    made
}

#[tokio::test]
async fn list_says_which_passkeys_are_synced() {
    let (pk, db) = server();
    let uid = account(&db, "duck");
    add(&pk, &db, &uid).await;
    let ticket = pk.issue_ticket(&db, NOW_MS, &login(&db, &uid)).unwrap();
    let (ceremony, _, options) = pk.begin_add(&db, NOW_MS, &ticket).unwrap();
    let made = device_bound(&SoftKey::new().create(ORIGIN, &options).await);
    pk.finish_add(&db, NOW_MS, &ticket, &ceremony, "Key", &made)
        .unwrap();
    let synced: Vec<bool> = passkeys::list(&db, &uid)
        .unwrap()
        .iter()
        .map(|r| r.synced)
        .collect();
    assert_eq!(synced, [true, false]);
}

/// Anyone can start a sign-in, so those must not take the places of links and
/// registrations.
#[test]
fn open_sign_ins_do_not_block_adding() {
    let (pk, db) = server();
    let uid = account(&db, "duck");
    for _ in 0..MAX_PENDING {
        pk.begin_sign_in(NOW_MS, orca()).unwrap();
    }
    assert!(matches!(
        pk.begin_sign_in(NOW_MS, orca()),
        Err(PasskeyError::Busy)
    ));
    let ticket = pk.issue_ticket(&db, NOW_MS, &login(&db, &uid)).unwrap();
    pk.begin_add(&db, NOW_MS, &ticket).unwrap();
    // Expired ones make room.
    pk.begin_sign_in(NOW_MS + CEREMONY_TTL_MS, orca()).unwrap();
}

// Unlocking the account actions of a pane session.

fn two_step(db: &Db, uid: &str) {
    two_step_at(db, NOW_MS, uid);
}

fn two_step_at(db: &Db, now: i64, uid: &str) {
    let setup = twostep::begin_setup(db, &common::TEST_KEY, now, uid, "duck").unwrap();
    let secret = data_encoding::BASE32_NOPAD
        .decode(setup.secret.as_bytes())
        .unwrap();
    let code = totp::code_at(&secret, totp::step_at(now));
    twostep::confirm_setup(db, &common::TEST_KEY, now, uid, &code).unwrap();
}

/// An admin with two-step verification.
fn admin_account(db: &Db, name: &str) -> String {
    let uid = account(db, name);
    two_step(db, &uid);
    accounts::set_role(db, name, Role::Admin).unwrap();
    uid
}

/// Opens a pane session; returns its token hash.
fn pane(db: &Db, uid: &str) -> String {
    let handoff = web::issue_handoff(db, NOW_MS, uid, "desk").unwrap();
    let cookie = web::redeem_handoff(db, NOW_MS, &handoff).unwrap().unwrap();
    web::session(db, NOW_MS, &cookie)
        .unwrap()
        .unwrap()
        .token_hash
}

/// The ticket of a link that unlocks the pane session `session`.
fn unlock_link(pk: &Passkeys, db: &Db, uid: &str, session: &str, minutes: i64) -> String {
    let request = UnlockRequest {
        user_id: uid.into(),
        token_hash: session.into(),
        epoch: admin::unlock_epoch(db, session).unwrap(),
        minutes,
    };
    pk.issue_unlock_ticket(NOW_MS, request).unwrap()
}

/// Opens the link and answers with `key`; returns the ceremony and the answer.
async fn answer_unlock(
    pk: &Passkeys,
    db: &Db,
    now: i64,
    ticket: &str,
    key: &mut SoftKey,
) -> (String, PublicKeyCredential) {
    let mut started = pk.begin_unlock(db, now, ticket).unwrap();
    // A key that ignores which passkeys the server asked for.
    started.options.public_key.allow_credentials.clear();
    let answer = key.get(ORIGIN, &started.options).await;
    (started.ceremony, answer)
}

async fn unlock_with(
    pk: &Passkeys,
    db: &Db,
    now: i64,
    ticket: &str,
    key: &mut SoftKey,
) -> Result<(), PasskeyError> {
    let (ceremony, answer) = answer_unlock(pk, db, now, ticket, key).await;
    pk.finish_unlock(db, now, ticket, &ceremony, &answer)
}

fn elevated(db: &Db, session: &str) -> i64 {
    lock(db)
        .query_row(
            "SELECT elevated_until FROM web_sessions WHERE token_hash = ?1",
            [session],
            |r| r.get(0),
        )
        .unwrap()
}

/// What is stored of all passkeys and pane sessions.
fn stored(db: &Db) -> Vec<String> {
    let conn = lock(db);
    let mut stmt = conn
        .prepare(
            "SELECT id || credential || ifnull(last_used_at, '-') FROM passkeys
             UNION ALL
             SELECT token_hash || elevated_until || ' ' || unlock_epoch FROM web_sessions",
        )
        .unwrap();
    let rows = stmt.query_map([], |r| r.get(0)).unwrap();
    rows.map(Result::unwrap).collect()
}

/// An admin `duck` with a passkey that counts and one pane session.
async fn admin_with_key() -> (Passkeys, Db, String, String, SoftKey) {
    let (pk, db) = server();
    let uid = admin_account(&db, "duck");
    let mut key = SoftKey::new();
    key.counts = true;
    let key = add_with(&pk, &db, &uid, key).await;
    let session = pane(&db, &uid);
    (pk, db, uid, session, key)
}

#[tokio::test]
async fn unlocks_only_that_session_for_the_chosen_minutes() {
    let (pk, db, uid, session, mut key) = admin_with_key().await;
    let other = pane(&db, &uid);
    let teal = admin_account(&db, "teal");
    let teals = pane(&db, &teal);
    for (n, minutes) in admin::UNLOCK_MINUTES.into_iter().enumerate() {
        let now = NOW_MS + n as i64;
        let ticket = unlock_link(&pk, &db, &uid, &session, minutes);
        let (ceremony, answer) = answer_unlock(&pk, &db, now, &ticket, &mut key).await;
        pk.finish_unlock(&db, now, &ticket, &ceremony, &answer)
            .unwrap();
        assert_eq!(elevated(&db, &session), now + minutes * 60_000);
        assert_eq!(
            passkeys::list(&db, &uid).unwrap()[0].last_used_at,
            Some(now)
        );
    }
    assert_eq!((elevated(&db, &other), elevated(&db, &teals)), (0, 0));
    assert_eq!(codes(&db), 0);
}

#[tokio::test]
async fn unlock_options_name_the_accounts_passkeys() {
    let (pk, db, uid, session, key) = admin_with_key().await;
    let teal = account(&db, "teal");
    add(&pk, &db, &teal).await;
    let ticket = unlock_link(&pk, &db, &uid, &session, 480);
    let started = pk.begin_unlock(&db, NOW_MS, &ticket).unwrap();
    assert_eq!((started.username.as_str(), started.minutes), ("duck", 480));
    assert_eq!(pk.unlocker(&db, NOW_MS, &ticket).unwrap().username, "duck");
    assert!(pk.unlocker(&db, NOW_MS, "made up").is_none());
    let v = serde_json::to_value(&started.options).unwrap();
    assert!(v.get("mediation").is_none());
    let v = &v["publicKey"];
    assert_eq!(v["rpId"], "orca.example.org");
    assert_eq!(v["userVerification"], "required");
    let allowed = started.options.public_key.allow_credentials;
    assert_eq!(allowed.len(), 1);
    assert_eq!(
        allowed[0].id,
        key.passkey.as_ref().unwrap().credential_id.to_vec()
    );
}

/// The credential ids the browser is told to accept.
fn offered(pk: &Passkeys, db: &Db, now: i64, ticket: &str) -> Vec<Vec<u8>> {
    let started = pk.begin_unlock(db, now, ticket).unwrap();
    let allowed = started.options.public_key.allow_credentials;
    allowed.into_iter().map(|c| c.id.to_vec()).collect()
}

fn id_of(key: &SoftKey) -> Vec<u8> {
    key.passkey.as_ref().unwrap().credential_id.to_vec()
}

/// Adding it took only the password, so it must not stand in for the code.
#[tokio::test]
async fn passkey_from_before_two_step_signs_in_but_does_not_unlock() {
    let (pk, db) = server();
    let uid = account(&db, "duck");
    let mut old = add(&pk, &db, &uid).await;
    assert!(!passkeys::can_unlock(&db, &uid).unwrap());
    let on = NOW_MS + 1;
    two_step_at(&db, on, &uid);
    accounts::set_role(&db, "duck", Role::Admin).unwrap();
    let session = pane(&db, &uid);
    let ticket = unlock_link(&pk, &db, &uid, &session, 5);
    assert!(!passkeys::can_unlock(&db, &uid).unwrap());
    assert_eq!(
        pk.begin_unlock(&db, on, &ticket).err(),
        Some(PasskeyError::Unknown)
    );
    sign_in(&pk, &db, on, &mut old).await.unwrap();

    // With a newer one as well, only that one is offered and accepted.
    let mut new = add_at(&pk, &db, on, &uid, SoftKey::new()).await;
    assert!(passkeys::can_unlock(&db, &uid).unwrap());
    assert_eq!(offered(&pk, &db, on, &ticket), [id_of(&new)]);
    assert_eq!(
        unlock_with(&pk, &db, on, &ticket, &mut old).await,
        Err(PasskeyError::Unknown)
    );
    assert_eq!(elevated(&db, &session), 0);
    unlock_with(&pk, &db, on, &ticket, &mut new).await.unwrap();
    assert_eq!(elevated(&db, &session), on + 5 * 60_000);
    sign_in(&pk, &db, on, &mut old).await.unwrap();
}

#[tokio::test]
async fn two_step_set_up_again_leaves_older_passkeys_out() {
    let (pk, db, uid, session, mut key) = admin_with_key().await;
    assert!(passkeys::can_unlock(&db, &uid).unwrap());
    twostep::remove(&lock(&db), &uid).unwrap();
    assert!(!passkeys::can_unlock(&db, &uid).unwrap());
    let again = NOW_MS + 60_000;
    // Started is not turned on.
    twostep::begin_setup(&db, &common::TEST_KEY, NOW_MS, &uid, "duck").unwrap();
    assert!(!passkeys::can_unlock(&db, &uid).unwrap());
    two_step_at(&db, again, &uid);
    accounts::set_role(&db, "duck", Role::Admin).unwrap();
    assert!(!passkeys::can_unlock(&db, &uid).unwrap());
    let ticket = unlock_link(&pk, &db, &uid, &session, 5);
    assert_eq!(
        pk.begin_unlock(&db, again, &ticket).err(),
        Some(PasskeyError::Unknown)
    );
    sign_in(&pk, &db, again, &mut key).await.unwrap();
}

/// Never through the server: when two-step was turned on is not known.
#[tokio::test]
async fn unknown_start_of_two_step_unlocks_nothing() {
    let (_, db, uid, _, _) = admin_with_key().await;
    lock(&db)
        .execute("UPDATE user_totp SET enabled_at = NULL", [])
        .unwrap();
    assert!(!passkeys::can_unlock(&db, &uid).unwrap());
}

#[tokio::test]
async fn age_of_the_passkey_is_checked_again_at_the_end() {
    let (pk, db, uid, session, mut key) = admin_with_key().await;
    let ticket = unlock_link(&pk, &db, &uid, &session, 5);
    let (ceremony, answer) = answer_unlock(&pk, &db, NOW_MS, &ticket, &mut key).await;
    lock(&db)
        .execute("UPDATE passkeys SET created_at = created_at - 1", [])
        .unwrap();
    let before = stored(&db);
    assert_eq!(
        pk.finish_unlock(&db, NOW_MS, &ticket, &ceremony, &answer),
        Err(PasskeyError::Unknown)
    );
    assert_eq!(stored(&db), before);
}

/// Otherwise a link that took only the password would add a passkey that
/// counts as one added with the code.
#[tokio::test]
async fn link_to_add_is_void_once_two_step_is_turned_on() {
    let (pk, db) = server();
    let uid = account(&db, "duck");
    let checked = login(&db, &uid);
    let ticket = pk.issue_ticket(&db, NOW_MS, &checked).unwrap();
    let (ceremony, _, options) = pk.begin_add(&db, NOW_MS, &ticket).unwrap();
    let made = SoftKey::new().create(ORIGIN, &options).await;
    two_step_at(&db, NOW_MS + 1, &uid);
    let later = NOW_MS + 2;
    assert_eq!(
        pk.finish_add(&db, later, &ticket, &ceremony, "Key", &made),
        Err(PasskeyError::Expired)
    );
    assert_eq!(
        pk.begin_add(&db, later, &ticket).err(),
        Some(PasskeyError::Expired)
    );
    // The password was checked before, the link is asked for after.
    assert_eq!(
        pk.issue_ticket(&db, later, &checked),
        Err(PasskeyError::Expired)
    );
    assert_eq!(count(&db, &uid), 0);
}

/// Never through the server, which makes links only for the asker's session.
#[tokio::test]
async fn passkey_unlocks_only_a_session_of_its_account() {
    let (pk, db, uid, _, _) = admin_with_key().await;
    let teal = admin_account(&db, "teal");
    let teals = pane(&db, &teal);
    let ticket = unlock_link(&pk, &db, &uid, &teals, 5);
    assert_eq!(
        pk.begin_unlock(&db, NOW_MS, &ticket).err(),
        Some(PasskeyError::NoLongerOpen)
    );
    change_during_unlock(|db, _, session| {
        let teal = admin_account(db, "teal");
        lock(db)
            .execute(
                "UPDATE web_sessions SET user_id = ?1 WHERE token_hash = ?2",
                [teal.as_str(), session],
            )
            .unwrap();
    })
    .await;
}

/// Makes a link and answers it, runs `change`, and finishes: nothing may be
/// unlocked or written. The link itself is dead too.
async fn change_during_unlock(change: impl FnOnce(&Db, &str, &str)) {
    let (pk, db, uid, session, mut key) = admin_with_key().await;
    let ticket = unlock_link(&pk, &db, &uid, &session, 480);
    let (ceremony, answer) = answer_unlock(&pk, &db, NOW_MS, &ticket, &mut key).await;
    change(&db, &uid, &session);
    let before = stored(&db);
    assert_eq!(
        pk.finish_unlock(&db, NOW_MS, &ticket, &ceremony, &answer),
        Err(PasskeyError::NoLongerOpen)
    );
    assert_eq!(
        pk.begin_unlock(&db, NOW_MS, &ticket).err(),
        Some(PasskeyError::NoLongerOpen)
    );
    assert_eq!(stored(&db), before);
}

#[tokio::test]
async fn lock_after_the_link_wins() {
    change_during_unlock(|db, _, session| admin::lock(db, session).unwrap()).await;
}

#[tokio::test]
async fn unlock_is_dead_after_sign_out() {
    let gone = |db: &Db, _: &str, session: &str| {
        lock(db)
            .execute("DELETE FROM web_sessions WHERE token_hash = ?1", [session])
            .unwrap();
    };
    change_during_unlock(gone).await;
    change_during_unlock(|db, uid, _| {
        admin::sign_out(db, uid, uid).unwrap();
    })
    .await;
}

#[tokio::test]
async fn unlock_is_dead_after_the_session_ran_out() {
    change_during_unlock(|db, _, session| {
        lock(db)
            .execute(
                "UPDATE web_sessions SET expires_at = ?1 WHERE token_hash = ?2",
                (NOW_MS - 1, session),
            )
            .unwrap();
    })
    .await;
}

#[tokio::test]
async fn unlock_is_dead_after_a_reset() {
    change_during_unlock(|db, _, _| {
        accounts::reset_password(db, "duck").unwrap();
    })
    .await;
}

/// Also when the account is an admin again by the time the link is used.
#[tokio::test]
async fn unlock_is_dead_after_demotion() {
    change_during_unlock(|db, _, _| {
        accounts::set_role(db, "duck", Role::User).unwrap();
    })
    .await;
    change_during_unlock(|db, _, _| {
        accounts::set_role(db, "duck", Role::User).unwrap();
        accounts::set_role(db, "duck", Role::Admin).unwrap();
    })
    .await;
}

#[tokio::test]
async fn unlock_is_dead_after_two_step_was_removed() {
    change_during_unlock(|db, uid, _| {
        twostep::remove(&lock(db), uid).unwrap();
    })
    .await;
    change_during_unlock(|db, uid, _| {
        twostep::remove(&lock(db), uid).unwrap();
        two_step(db, uid);
        accounts::set_role(db, "duck", Role::Admin).unwrap();
    })
    .await;
    // The row is lost and the role stays (never through the server).
    change_during_unlock(|db, _, _| {
        lock(db).execute("DELETE FROM user_totp", []).unwrap();
    })
    .await;
}

/// Not even when that account is an admin with an unlock link of its own.
#[tokio::test]
async fn passkey_of_another_account_does_not_unlock() {
    let (pk, db, uid, session, mut key) = admin_with_key().await;
    let teal = admin_account(&db, "teal");
    let mut teals = add(&pk, &db, &teal).await;
    let teal_session = pane(&db, &teal);
    let ducks = unlock_link(&pk, &db, &uid, &session, 5);
    let teals_link = unlock_link(&pk, &db, &teal, &teal_session, 5);
    let before = stored(&db);
    let (ceremony, mut answer) = answer_unlock(&pk, &db, NOW_MS, &ducks, &mut teals).await;
    // The signature does not cover the user handle, so it can be swapped.
    answer.response.user_handle = Some(Uuid::parse_str(&uid).unwrap().as_bytes().to_vec());
    assert_eq!(
        pk.finish_unlock(&db, NOW_MS, &ducks, &ceremony, &answer),
        Err(PasskeyError::Unknown)
    );
    // Teal's own ceremony does not go with duck's link.
    let (ceremony, answer) = answer_unlock(&pk, &db, NOW_MS, &teals_link, &mut teals).await;
    assert_eq!(
        pk.finish_unlock(&db, NOW_MS, &ducks, &ceremony, &answer),
        Err(PasskeyError::Expired)
    );
    assert_eq!(stored(&db), before);
    // The failed tries did not use the link up.
    unlock_with(&pk, &db, NOW_MS, &ducks, &mut key)
        .await
        .unwrap();
}

/// Neither kind of link, nor a sign-in, can be used for something else.
#[tokio::test]
async fn unlock_links_and_other_steps_do_not_mix() {
    let (pk, db, uid, session, mut key) = admin_with_key().await;
    let add_link = pk.issue_ticket(&db, NOW_MS, &login(&db, &uid)).unwrap();
    let ticket = unlock_link(&pk, &db, &uid, &session, 5);
    let expired = Some(PasskeyError::Expired);
    assert_eq!(pk.begin_unlock(&db, NOW_MS, &add_link).err(), expired);
    assert_eq!(pk.begin_add(&db, NOW_MS, &ticket).err(), expired);
    let (ceremony, options) = pk.begin_sign_in(NOW_MS, orca()).unwrap();
    let answer = key.get(ORIGIN, &options).await;
    assert_eq!(
        pk.finish_unlock(&db, NOW_MS, &ticket, &ceremony, &answer),
        Err(PasskeyError::Expired)
    );
    let (ceremony, answer) = answer_unlock(&pk, &db, NOW_MS, &ticket, &mut key).await;
    assert_eq!(
        pk.finish_sign_in(&db, NOW_MS, &ceremony, &answer).err(),
        Some(PasskeyError::Expired)
    );
    assert_eq!((elevated(&db, &session), codes(&db)), (0, 0));
    // Making an unlock link left the link to add a passkey alone.
    pk.begin_add(&db, NOW_MS, &add_link).unwrap();
}

#[tokio::test]
async fn unlock_link_works_once() {
    let (pk, db, uid, session, mut key) = admin_with_key().await;
    let ticket = unlock_link(&pk, &db, &uid, &session, 5);
    let (first, _) = answer_unlock(&pk, &db, NOW_MS, &ticket, &mut key).await;
    // Starting again drops what was started before.
    let (second, answer) = answer_unlock(&pk, &db, NOW_MS, &ticket, &mut key).await;
    let expired = Err(PasskeyError::Expired);
    assert_eq!(
        pk.finish_unlock(&db, NOW_MS, &ticket, &first, &answer),
        expired
    );
    pk.finish_unlock(&db, NOW_MS, &ticket, &second, &answer)
        .unwrap();
    lock(&db)
        .execute("UPDATE web_sessions SET elevated_until = 0", [])
        .unwrap();
    assert_eq!(
        pk.finish_unlock(&db, NOW_MS, &ticket, &second, &answer),
        expired
    );
    assert_eq!(
        pk.begin_unlock(&db, NOW_MS, &ticket).err(),
        Some(PasskeyError::Expired)
    );
    assert_eq!(elevated(&db, &session), 0);
}

#[tokio::test]
async fn unlock_ceremony_is_tried_once() {
    let (pk, db, uid, session, mut key) = admin_with_key().await;
    let ticket = unlock_link(&pk, &db, &uid, &session, 5);
    let (ceremony, answer) = answer_unlock(&pk, &db, NOW_MS, &ticket, &mut key).await;
    let mut wrong = answer.clone();
    said_from(
        &mut wrong.response.client_data_json,
        "https://evil.example.net",
    );
    assert_eq!(
        pk.finish_unlock(&db, NOW_MS, &ticket, &ceremony, &wrong),
        Err(PasskeyError::Rejected(WebauthnError::InvalidRPOrigin))
    );
    assert_eq!(
        pk.finish_unlock(&db, NOW_MS, &ticket, &ceremony, &answer),
        Err(PasskeyError::Expired)
    );
    assert_eq!(elevated(&db, &session), 0);
}

#[tokio::test]
async fn unlock_link_expires_after_five_minutes() {
    let (pk, db, uid, session, mut key) = admin_with_key().await;
    assert_eq!(UNLOCK_TTL_MS, 5 * 60_000);
    let late = NOW_MS + UNLOCK_TTL_MS;
    let ticket = unlock_link(&pk, &db, &uid, &session, 5);
    // Started just in time, finished too late.
    let (ceremony, answer) = answer_unlock(&pk, &db, late - 1, &ticket, &mut key).await;
    assert!(pk.unlocker(&db, late, &ticket).is_none());
    assert_eq!(
        pk.finish_unlock(&db, late, &ticket, &ceremony, &answer),
        Err(PasskeyError::Expired)
    );
    assert_eq!(
        pk.begin_unlock(&db, late, &ticket).err(),
        Some(PasskeyError::Expired)
    );
    assert_eq!(elevated(&db, &session), 0);
    let ticket = unlock_link(&pk, &db, &uid, &session, 5);
    unlock_with(&pk, &db, late - 1, &ticket, &mut key)
        .await
        .unwrap();
}

#[tokio::test]
async fn newer_unlock_link_replaces_the_older() {
    let (pk, db, uid, session, mut key) = admin_with_key().await;
    let other = pane(&db, &uid);
    let others = unlock_link(&pk, &db, &uid, &other, 5);
    let old = unlock_link(&pk, &db, &uid, &session, 480);
    let (ceremony, answer) = answer_unlock(&pk, &db, NOW_MS, &old, &mut key).await;
    let new = unlock_link(&pk, &db, &uid, &session, 5);
    assert_eq!(
        pk.finish_unlock(&db, NOW_MS, &old, &ceremony, &answer),
        Err(PasskeyError::Expired)
    );
    assert_eq!(
        pk.begin_unlock(&db, NOW_MS, &old).err(),
        Some(PasskeyError::Expired)
    );
    unlock_with(&pk, &db, NOW_MS, &new, &mut key).await.unwrap();
    assert_eq!(elevated(&db, &session), NOW_MS + 5 * 60_000);
    // The link of another pane session is left alone.
    unlock_with(&pk, &db, NOW_MS, &others, &mut key)
        .await
        .unwrap();
}

#[tokio::test]
async fn removed_passkey_cannot_unlock() {
    let (pk, db, uid, session, mut key) = admin_with_key().await;
    let ticket = unlock_link(&pk, &db, &uid, &session, 5);
    let (ceremony, answer) = answer_unlock(&pk, &db, NOW_MS, &ticket, &mut key).await;
    let id = passkeys::list(&db, &uid).unwrap()[0].id.clone();
    assert!(passkeys::remove(&db, &uid, &id).unwrap());
    let before = stored(&db);
    assert_eq!(
        pk.finish_unlock(&db, NOW_MS, &ticket, &ceremony, &answer),
        Err(PasskeyError::Unknown)
    );
    // An empty list of passkeys would let the browser offer any.
    assert_eq!(
        pk.begin_unlock(&db, NOW_MS, &ticket).err(),
        Some(PasskeyError::Unknown)
    );
    assert_eq!(stored(&db), before);
    assert_eq!(elevated(&db, &session), 0);
}

#[tokio::test]
async fn failed_unlock_changes_nothing() {
    let (pk, db, uid, session, mut key) = admin_with_key().await;
    let ticket = unlock_link(&pk, &db, &uid, &session, 5);
    let before = stored(&db);
    // Not verified by PIN or fingerprint.
    key.verifies = false;
    assert_eq!(
        unlock_with(&pk, &db, NOW_MS, &ticket, &mut key).await,
        Err(PasskeyError::Rejected(WebauthnError::UserNotVerified))
    );
    key.verifies = true;
    // Signed for something else.
    let (ceremony, mut answer) = answer_unlock(&pk, &db, NOW_MS, &ticket, &mut key).await;
    let (_, options) = pk.begin_sign_in(NOW_MS, orca()).unwrap();
    answer.response.signature = key.get(ORIGIN, &options).await.response.signature;
    assert_eq!(
        pk.finish_unlock(&db, NOW_MS, &ticket, &ceremony, &answer),
        Err(PasskeyError::Rejected(WebauthnError::AuthenticationFailure))
    );
    // The stored passkey moved on while the browser was asking.
    let (ceremony, answer) = answer_unlock(&pk, &db, NOW_MS, &ticket, &mut key).await;
    lock(&db)
        .execute("UPDATE passkeys SET credential = credential || ' '", [])
        .unwrap();
    let moved = stored(&db);
    assert_eq!(
        pk.finish_unlock(&db, NOW_MS, &ticket, &ceremony, &answer),
        Err(PasskeyError::Unknown)
    );
    assert_eq!(stored(&db), moved);
    lock(&db)
        .execute("UPDATE passkeys SET credential = trim(credential)", [])
        .unwrap();
    assert_eq!(stored(&db), before);
    unlock_with(&pk, &db, NOW_MS, &ticket, &mut key)
        .await
        .unwrap();
}

#[tokio::test]
async fn lower_counter_does_not_unlock() {
    let (pk, db, uid, session, mut key) = admin_with_key().await;
    let mut cloned = SoftKey::new();
    cloned.passkey = key.passkey.clone();
    for _ in 0..2 {
        let ticket = unlock_link(&pk, &db, &uid, &session, 5);
        unlock_with(&pk, &db, NOW_MS, &ticket, &mut key)
            .await
            .unwrap();
    }
    admin::lock(&db, &session).unwrap();
    let ticket = unlock_link(&pk, &db, &uid, &session, 5);
    assert_eq!(
        unlock_with(&pk, &db, NOW_MS, &ticket, &mut cloned).await,
        Err(PasskeyError::Rejected(
            WebauthnError::CredentialPossibleCompromise
        ))
    );
    assert_eq!(elevated(&db, &session), 0);
}

/// Anyone can start a sign-in, so those must not take the places of unlocks.
#[tokio::test]
async fn open_sign_ins_do_not_block_unlocking() {
    let (pk, db, uid, session, mut key) = admin_with_key().await;
    for _ in 0..MAX_PENDING {
        pk.begin_sign_in(NOW_MS, orca()).unwrap();
    }
    let ticket = unlock_link(&pk, &db, &uid, &session, 5);
    unlock_with(&pk, &db, NOW_MS, &ticket, &mut key)
        .await
        .unwrap();
}

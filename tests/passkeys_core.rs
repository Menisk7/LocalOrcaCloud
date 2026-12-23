//! Passkeys without HTTP: a software authenticator in place of the browser.

mod common;

use common::soft_key::{SoftKey, replay, said_from};
use common::{CHALLENGE, NOW_MS, VERIFIER};
use localorcacloud::accounts::{self, AccountError, VerifiedLogin};
use localorcacloud::db::{self, Db, lock};
use localorcacloud::passkeys::{
    self, CEREMONY_TTL_MS, MAX_PENDING, MAX_PER_ACCOUNT, OrcaSignIn, PasskeyError, Passkeys,
    SignedIn,
};
use localorcacloud::tokens;
use webauthn_rs::prelude::{RegisterPublicKeyCredential, Url, Uuid, WebauthnError};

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

async fn add_with(pk: &Passkeys, db: &Db, uid: &str, mut key: SoftKey) -> SoftKey {
    let ticket = pk.issue_ticket(db, NOW_MS, &login(db, uid)).unwrap();
    let (ceremony, _, options) = pk.begin_add(db, NOW_MS, &ticket).unwrap();
    let made = key.create(ORIGIN, &options).await;
    pk.finish_add(db, NOW_MS, &ticket, &ceremony, "Key", &made)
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

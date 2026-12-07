//! The account commands of the binary (`localorcacloud admin ...`), run
//! against a data directory the way `docker compose exec` runs them. Accounts
//! and two-step verification are prepared through the library, on the same
//! database file.

use localorcacloud::{
    accounts::{self, Role, User},
    db::{self, Db},
    totp, twostep,
};
use std::path::Path;
use std::process::Command;

const PW: &str = "correct horse battery";
const KEY: totp::MfaKey = [7; 32];
const NOW_MS: i64 = 1_700_000_000_000;

fn open(data: &Path) -> Db {
    db::open(&data.join("localorcacloud.db")).unwrap()
}

fn create(data: &Path, username: &str, display_name: &str) -> User {
    accounts::create_user(&open(data), NOW_MS, username, display_name, PW).unwrap()
}

/// Starts a two-step setup for `user` and returns the secret; the setup is
/// pending until `confirm` is called with it.
fn begin_two_step(data: &Path, user: &User) -> Vec<u8> {
    let setup = twostep::begin_setup(&open(data), &KEY, NOW_MS, &user.id, &user.username).unwrap();
    data_encoding::BASE32_NOPAD
        .decode(setup.secret.as_bytes())
        .unwrap()
}

fn enable_two_step(data: &Path, user: &User) {
    let secret = begin_two_step(data, user);
    let code = totp::code_at(&secret, totp::step_at(NOW_MS));
    twostep::confirm_setup(&open(data), &KEY, NOW_MS, &user.id, &code).unwrap();
}

fn role(data: &Path, user: &User) -> Role {
    accounts::find_by_id(&open(data), &user.id).unwrap().role
}

fn two_step_rows(data: &Path, user: &User) -> i64 {
    db::lock(&open(data))
        .query_row(
            "SELECT count(*) FROM user_totp WHERE user_id = ?1",
            [&user.id],
            |r| r.get(0),
        )
        .unwrap()
}

/// What one run of `localorcacloud admin <args>` left behind.
struct Run {
    ok: bool,
    stdout: String,
    stderr: String,
}

fn admin(data: &Path, args: &[&str]) -> Run {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_localorcacloud"));
    cmd.arg("admin").args(args).env("LOC_DATA", data);
    // Only the data directory matters here; keep the caller's settings out.
    for var in [
        "LOC_TLS",
        "LOC_PORT",
        "LOC_CA_PORT",
        "LOC_HOSTNAMES",
        "LOC_REGISTRATION",
    ] {
        cmd.env_remove(var);
    }
    let out = cmd.output().unwrap();
    Run {
        ok: out.status.success(),
        stdout: String::from_utf8(out.stdout).unwrap(),
        stderr: String::from_utf8(out.stderr).unwrap(),
    }
}

/// A run that must fail: nothing on stdout, a non-zero exit, and `message`
/// somewhere in what it wrote to stderr.
fn assert_refused(run: &Run, message: &str) {
    assert!(!run.ok, "expected a failure, got: {}", run.stdout);
    assert_eq!(run.stdout, "");
    assert!(run.stderr.contains(message), "{}", run.stderr);
}

/// A run that must succeed and print exactly `stdout`.
fn assert_printed(run: &Run, stdout: &str) {
    assert!(run.ok, "{}", run.stderr);
    assert_eq!(run.stdout, stdout);
}

#[test]
fn set_role_needs_two_step_then_works() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let duck = create(data, "duck", "Duck");

    // The first admin: refused until the account has two-step verification.
    let run = admin(data, &["set-role", "duck", "admin"]);
    assert_refused(&run, "duck has no two-step verification yet");
    assert_eq!(role(data, &duck), Role::User);
    // A setup that was started but never confirmed does not count.
    begin_two_step(data, &duck);
    let run = admin(data, &["set-role", "duck", "admin"]);
    assert_refused(&run, "duck has no two-step verification yet");
    assert_eq!(role(data, &duck), Role::User);

    enable_two_step(data, &duck);
    let run = admin(data, &["set-role", "duck", "admin"]);
    assert_printed(&run, "duck is now admin.\n");
    assert_eq!(role(data, &duck), Role::Admin);

    let run = admin(data, &["set-role", "duck", "boss"]);
    assert_refused(&run, "role must be admin or user");
    assert_eq!(role(data, &duck), Role::Admin);
    let run = admin(data, &["set-role", "ghost", "admin"]);
    assert_refused(&run, "no such user");

    let run = admin(data, &["set-role", "duck", "user"]);
    assert_printed(&run, "duck is now user.\n");
    assert_eq!(role(data, &duck), Role::User);
}

#[test]
fn disable_mfa_reports_what_happened() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let duck = create(data, "duck", "Duck");
    enable_two_step(data, &duck);
    accounts::set_role(&open(data), "duck", Role::Admin).unwrap();

    // An admin loses the role with it.
    let run = admin(data, &["disable-mfa", "duck"]);
    assert!(run.ok, "{}", run.stderr);
    assert!(
        run.stdout
            .contains("Two-step verification is off for duck."),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.contains("They are now a normal user."),
        "{}",
        run.stdout
    );
    assert_eq!(role(data, &duck), Role::User);
    assert_eq!(two_step_rows(data, &duck), 0);

    let run = admin(data, &["disable-mfa", "duck"]);
    assert_printed(&run, "duck had no two-step verification.\n");

    // A normal user keeps being one, and the command does not claim otherwise.
    let mallard = create(data, "mallard", "Mallard");
    enable_two_step(data, &mallard);
    let run = admin(data, &["disable-mfa", "mallard"]);
    assert_printed(&run, "Two-step verification is off for mallard.\n");
    assert_eq!(two_step_rows(data, &mallard), 0);

    // A setup that was started but never confirmed: two-step verification
    // was never on, so that is what the command says. The setup is removed.
    let teal = create(data, "teal", "Teal");
    begin_two_step(data, &teal);
    assert_eq!(two_step_rows(data, &teal), 1);
    let run = admin(data, &["disable-mfa", "teal"]);
    assert_printed(&run, "teal had no two-step verification.\n");
    assert_eq!(two_step_rows(data, &teal), 0);

    let run = admin(data, &["disable-mfa", "ghost"]);
    assert_refused(&run, "no such user");
}

#[test]
fn list_users_prints_role_and_two_step() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let run = admin(data, &["list-users"]);
    assert_printed(&run, "");

    let duck = create(data, "duck", "Duck");
    enable_two_step(data, &duck);
    accounts::set_role(&open(data), "duck", Role::Admin).unwrap();
    let mallard = create(data, "mallard", "Mallard");

    let run = admin(data, &["list-users"]);
    assert!(run.ok, "{}", run.stderr);
    let lines: Vec<Vec<&str>> = run
        .stdout
        .lines()
        .map(|line| line.split('\t').collect())
        .collect();
    assert_eq!(
        lines,
        [
            vec!["duck", "Duck", duck.id.as_str(), "admin", "two-step on"],
            vec![
                "mallard",
                "Mallard",
                mallard.id.as_str(),
                "user",
                "two-step off"
            ],
        ]
    );
    assert!(run.stdout.contains("\tadmin\ttwo-step on\n"));
    assert!(run.stdout.ends_with("\tuser\ttwo-step off\n"));
}

# LocalOrcaCloud Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A single Rust binary in a Docker container that OrcaSlicer 2.5.x can sign in to and sync presets with, replacing Orca Cloud on a LAN.

**Architecture:** One axum server (lib crate + thin bin) over one SQLite file. Modules split by responsibility: config, db, accounts, tokens (JWT/PKCE/refresh), sync store, HTTP routes (auth, login page, sync, stubs), TLS (own CA via rcgen). Integration tests drive the `Router` in-process with the exact requests the slicer sends.

**Tech Stack:** Rust 1.99 (edition 2024), axum 0.8, tokio, axum-server (rustls, TLS 1.2+1.3), rusqlite (feature `bundled`), argon2, jsonwebtoken, rcgen, sha2, base64, uuid, serde/serde_json, clap, tracing. Dev: tower `ServiceExt::oneshot`, http-body-util, tempfile.

**Spec:** `docs/superpowers/specs/2026-12-05-localorcacloud-design.md` (read it; the request/response shapes there are the contract). Source of truth for client behaviour: `SoftFever/OrcaSlicer` `src/slic3r/Utils/OrcaCloudServiceAgent.cpp` (cloned at `/root/repos/OrcaSlicer`).

## Global Constraints

- Every response shape and status listed in the spec's Auth, Sync and Remaining-endpoints sections is exact; field names are case-sensitive.
- `updated_time`, `created_time`, cursors: integer Unix **seconds**, strictly increasing per user (`max(now_ms / 1000, last_for_user + 1)`), always < 2^31 (the slicer parses them as 32-bit `int`). Internal clock stays ms; only sync versions are seconds.
- `original_updated_time` arrives as a JSON **string**; accept string or number.
- Profiles keyed by `(user_id, id)`; no query may touch another user's rows.
- `content` stored and returned verbatim (JSON object); reject non-object with 400.
- Push/force-push body limit 1 048 576 bytes → 413 above it.
- Passwords: Argon2id. Refresh tokens and auth codes: stored only as SHA-256 hex. DB, CA key, server key files mode `0600`.
- Access JWT: HS256, claims `sub` (user UUID), `exp`, `iat`, `sid` (session id); lifetime 3600 s. Secret: 32 random bytes, created on first start, stored in `meta`.
- Auth code TTL 300 s, single use, `code_challenge_method` must be `S256`. Refresh reuse grace window 10 s.
- Username: 3–32 chars `[a-z0-9_.-]`, compared case-insensitively, stored lower-case. Password ≥ 10 chars.
- Env: `LOC_HOSTNAMES`, `LOC_TLS` (`internal`|`off`, default `internal`), `LOC_PORT` (default 8443 when TLS, 8080 when off), `LOC_CA_PORT` (default 8080, TLS mode only), `LOC_REGISTRATION` (`open`|`closed`, default `open`), `LOC_DATA` (default `/data`), `RUST_LOG`.
- TLS: rustls must allow TLS 1.2 (Orca on Windows caps at 1.2).
- No outbound network calls; the login page has no external assets.
- Commits: author `Menisk7 <43732691+Menisk7@users.noreply.github.com>`, message ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. Two Orca instances on one account refreshing the same refresh token within seconds → both stay signed in (grace window), no forced logout. Test: Task 3 `refresh_reuse_within_grace_keeps_both_alive`.
2. Two accounts each with a preset named the same / same id → fully independent; B can neither read, overwrite, nor delete A's row. Test: Task 6 `accounts_are_isolated`.
3. Preset deleted on PC 1 → PC 2's cursor pull lists it in `deletes`, and a later full (no-cursor) pull does not resurrect it. Test: Task 6 `delete_propagates_and_never_resurrects`.
4. Signing in as `Duck` when the account is `duck`; signing up `DUCK` when `duck` exists → same account / taken. Test: Task 2 `username_is_case_insensitive`.
5. Container restart → existing sessions keep working (secret persisted) and the CA is not regenerated (no re-install on PCs). Tests: Task 3 `secret_survives_reopen`, Task 8 `ensure_certs_is_stable_across_runs`.

---

## File Structure

```
Cargo.toml
src/lib.rs            pub mod declarations only
src/main.rs           clap CLI: `serve` (default) and `admin …`; starts listeners
src/config.rs         Config::from_env
src/clock.rs          Clock type (injectable now_ms)
src/db.rs             open/open_in_memory, schema, pragmas, file perms
src/accounts.rs       users: create, verify, list, reset, delete
src/tokens.rs         JWT, auth codes (PKCE), sessions + refresh rotation
src/sync.rs           profile store: pull/push/delete (no HTTP)
src/app.rs            AppState, build_router, AuthUser extractor, error JSON
src/routes/auth.rs    /auth/v1/token, /auth/v1/logout
src/routes/login.rs   /orcaslicer-login page + its JSON API, rate limit
src/routes/sync.rs    /api/v1/sync/*, /api/v1/health
src/routes/stubs.rs   subscriptions/plugins/printers/handoff, cloud pane page, /api/v1 fallback
src/routes/mod.rs
src/assets/login.html self-contained page (include_str!)
src/assets/info.html  cloud pane / root info page
src/tls.rs            CA + server cert (rcgen), rustls config, fingerprint
tests/common/mod.rs   test_app(), json helpers, sign_in helper
tests/auth.rs  tests/login.rs  tests/sync.rs  tests/stubs.rs
Dockerfile  compose.yaml  .github/workflows/image.yml  README.md
```

---

### Task 1: Crate scaffold, config, clock, database

**Files:**
- Create: `Cargo.toml`, `src/lib.rs`, `src/main.rs` (stub `fn main(){}` for now), `src/config.rs`, `src/clock.rs`, `src/db.rs`, `.gitignore` (`/target`)

**Interfaces:**
- Produces:
  - `config::Config { data_dir: PathBuf, tls: TlsMode, port: u16, ca_port: u16, hostnames: Vec<String>, registration_open: bool }`, `enum TlsMode { Internal, Off }`, `Config::from_env() -> anyhow::Result<Config>`, `Config::from_map(&HashMap<String,String>) -> anyhow::Result<Config>` (from_env delegates).
  - `clock::Clock = Arc<dyn Fn() -> i64 + Send + Sync>` (Unix ms); `clock::system() -> Clock`; `clock::fixed(Arc<AtomicI64>) -> Clock` for tests.
  - `db::Db` = `Arc<Mutex<rusqlite::Connection>>`; `db::open(path: &Path) -> anyhow::Result<Db>`; `db::open_in_memory() -> Db`.
  - Schema (created by `open*`, `PRAGMA user_version = 1`, WAL, `foreign_keys=ON`):
    - `users(id TEXT PK, username TEXT UNIQUE NOT NULL, display_name TEXT NOT NULL, password_hash TEXT NOT NULL, created_at INTEGER NOT NULL)`
    - `auth_codes(code_hash TEXT PK, user_id TEXT NOT NULL REFERENCES users ON DELETE CASCADE, code_challenge TEXT NOT NULL, expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0)`
    - `sessions(id TEXT PK, user_id TEXT NOT NULL REFERENCES users ON DELETE CASCADE, created_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0)`
    - `refresh_tokens(token_hash TEXT PK, session_id TEXT NOT NULL REFERENCES sessions ON DELETE CASCADE, issued_at INTEGER NOT NULL, used_at INTEGER)`
    - `profiles(user_id TEXT NOT NULL REFERENCES users ON DELETE CASCADE, id TEXT NOT NULL, name TEXT NOT NULL, content TEXT NOT NULL, created_time INTEGER NOT NULL, updated_time INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(user_id,id))` + index `(user_id, updated_time)`
    - `meta(key TEXT PK, value BLOB NOT NULL)`

- [ ] **Step 1: Write failing unit tests** (in-module `#[cfg(test)]`)

```rust
// config.rs
#[test] fn defaults_tls_internal() {
    let c = Config::from_map(&HashMap::new()).unwrap();
    assert_eq!((c.tls, c.port, c.ca_port, c.registration_open), (TlsMode::Internal, 8443, 8080, true));
    assert_eq!(c.data_dir, PathBuf::from("/data"));
}
#[test] fn tls_off_defaults_port_8080() { /* LOC_TLS=off → port 8080 */ }
#[test] fn hostnames_split_and_trimmed() { /* "orca.lan, 192.168.1.92" → ["orca.lan","192.168.1.92"] */ }
#[test] fn bad_values_rejected() { /* LOC_TLS=maybe, LOC_REGISTRATION=x, LOC_PORT=abc → Err */ }
// db.rs
#[test] fn open_creates_schema_and_0600_file() {
    let dir = tempfile::tempdir().unwrap(); let p = dir.path().join("loc.db");
    let db = open(&p).unwrap();
    let v: i64 = db.lock().unwrap().query_row("PRAGMA user_version",[],|r|r.get(0)).unwrap();
    assert_eq!(v, 1);
    assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
    drop(db); open(&p).unwrap(); // reopen is idempotent
}
```

Default `hostnames` when unset: `[gethostname(), "localhost"]`.

- [ ] **Step 2: Run** `cargo test --lib` — Expected: compile errors / FAIL.
- [ ] **Step 3: Implement** the three modules. Set file mode by creating the file with `OpenOptions` + `mode(0o600)` before `Connection::open`.
- [ ] **Step 4: Run** `cargo test --lib` — Expected: all pass. `cargo clippy -- -D warnings` clean.
- [ ] **Step 5: Commit** `feat: scaffold crate with config, clock and database schema`

---

### Task 2: Accounts

**Files:**
- Create: `src/accounts.rs`

**Interfaces:**
- Consumes: `db::Db`, `clock::Clock`.
- Produces:
  - `pub struct User { pub id: String, pub username: String, pub display_name: String }`
  - `pub enum AccountError { InvalidUsername, WeakPassword, UsernameTaken, BadCredentials, NotFound, Internal(anyhow::Error) }`
  - `create_user(db:&Db, now_ms:i64, username:&str, display_name:&str, password:&str) -> Result<User, AccountError>` (empty display_name → username; id = UUID v4)
  - `verify_login(db:&Db, username:&str, password:&str) -> Result<User, AccountError>` (unknown user still runs one Argon2 verify against a dummy hash, then `BadCredentials`)
  - `find_by_id(db:&Db, id:&str) -> Result<User, AccountError>`
  - `list_users(db:&Db) -> Vec<User>`
  - `reset_password(db:&Db, username:&str) -> Result<String, AccountError>` (returns new random 20-char alphanumeric password; also revokes all sessions)
  - `delete_user(db:&Db, username:&str) -> Result<(), AccountError>` (cascade removes profiles, sessions)
  - `revoke_sessions(db:&Db, username:&str) -> Result<usize, AccountError>`

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn create_and_login() { let u = create_user(&db,0,"duck","Duck","correct horse").unwrap();
    assert_eq!(verify_login(&db,"duck","correct horse").unwrap().id, u.id);
    assert!(matches!(verify_login(&db,"duck","wrong pass!!"), Err(AccountError::BadCredentials))); }
#[test] fn username_is_case_insensitive() { create_user(&db,0,"Duck","", "correct horse").unwrap();
    assert_eq!(verify_login(&db,"DUCK","correct horse").unwrap().username, "duck");
    assert!(matches!(create_user(&db,0,"dUcK","","correct horse"), Err(AccountError::UsernameTaken))); }
#[test] fn validation() { /* "ab", "has space", 33 chars → InvalidUsername; "short" → WeakPassword */ }
#[test] fn password_not_stored_plain() { /* password_hash starts with "$argon2id$" and != password */ }
#[test] fn reset_password_revokes_sessions_and_old_password() { /* insert a sessions row; after reset: revoked=1, old pw BadCredentials, new pw works */ }
#[test] fn delete_user_removes_profiles() { /* insert profiles row; delete_user; count = 0 */ }
```

- [ ] **Step 2: Run** `cargo test --lib accounts` — FAIL.
- [ ] **Step 3: Implement** with `argon2::Argon2::default()` (Argon2id) and `rand` OsRng salts.
- [ ] **Step 4: Run** `cargo test --lib accounts` — PASS.
- [ ] **Step 5: Commit** `feat: accounts with argon2id passwords`

---

### Task 3: Tokens (JWT, PKCE auth codes, refresh rotation)

**Files:**
- Create: `src/tokens.rs`

**Interfaces:**
- Consumes: `db::Db`, `accounts::{User, find_by_id}`.
- Produces:
  - `load_or_create_secret(db:&Db) -> Vec<u8>` (meta key `jwt_secret`)
  - `issue_auth_code(db:&Db, now_ms:i64, user_id:&str, code_challenge:&str) -> String` (32 random bytes, base64url, no padding)
  - `redeem_auth_code(db:&Db, now_ms:i64, code:&str, code_verifier:&str) -> Result<String /*user_id*/, TokenError>`
  - `#[derive(Serialize)] pub struct SessionResponse { access_token, token_type: "bearer", expires_in: 3600, expires_at /*unix s*/, refresh_token, user: SessionUser }`, `SessionUser { id, user_metadata: { username, display_name } }`
  - `start_session(db:&Db, secret:&[u8], now_ms:i64, user:&User) -> SessionResponse`
  - `refresh(db:&Db, secret:&[u8], now_ms:i64, refresh_token:&str) -> Result<SessionResponse, TokenError>`
  - `verify_access(db:&Db, secret:&[u8], now_ms:i64, jwt:&str) -> Result<String /*user_id*/, TokenError>` (rejects expired, bad signature, revoked session)
  - `logout(db:&Db, session_id:&str)`; `session_of(secret:&[u8], jwt:&str) -> Option<String>` (sid claim, ignores exp)
  - `pub enum TokenError { InvalidGrant, RefreshTokenNotFound, RefreshTokenAlreadyUsed, Unauthorized }` with `fn error_code(&self) -> &'static str` = `"invalid_grant" | "refresh_token_not_found" | "refresh_token_already_used" | "unauthorized"`

Refresh algorithm (decides what tests can't):
```
row = refresh_tokens[sha256(t)] joined to its session; none or session.revoked → RefreshTokenNotFound
if row.used_at is None: mark used_at=now; mint new token in same session → Ok
elif now - used_at <= 10_000: mint another new token in same session (old one stays used) → Ok
else: revoke session (all its tokens die) → RefreshTokenAlreadyUsed
```

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn pkce_code_round_trip() { // verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    // challenge = base64url(sha256(verifier)) = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    let code = issue_auth_code(&db, 0, &uid, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    assert_eq!(redeem_auth_code(&db, 1000, &code, VERIFIER).unwrap(), uid);
    assert!(matches!(redeem_auth_code(&db, 1000, &code, VERIFIER), Err(TokenError::InvalidGrant))); } // single use
#[test] fn code_rejects_wrong_verifier_and_expiry() { /* wrong verifier → InvalidGrant; redeem at 300_001 ms → InvalidGrant */ }
#[test] fn access_token_has_sub_and_exp() { let s = start_session(&db,&sec,1_000_000,&user);
    assert_eq!(verify_access(&db,&sec,1_000_000,&s.access_token).unwrap(), user.id);
    assert_eq!(s.expires_in, 3600); assert_eq!(s.expires_at, 1_000 + 3600);
    assert!(verify_access(&db,&sec,1_000_000 + 3_600_001,&s.access_token).is_err()); }
#[test] fn refresh_rotates() { /* r2 = refresh(r1) ok, r2 != r1, r3 = refresh(r2) ok */ }
#[test] fn refresh_reuse_within_grace_keeps_both_alive() { // two Orca instances
    let a = refresh(&db,&sec,10_000,&r1).unwrap(); let b = refresh(&db,&sec,15_000,&r1).unwrap();
    assert!(refresh(&db,&sec,16_000,&a.refresh_token).is_ok());
    assert!(refresh(&db,&sec,16_000,&b.refresh_token).is_ok()); }
#[test] fn refresh_reuse_after_grace_revokes_family() { /* refresh(r1)@0 → r2; refresh(r1)@10_001 → RefreshTokenAlreadyUsed; then refresh(r2) → RefreshTokenNotFound; old access token fails verify_access */ }
#[test] fn logout_revokes() { /* logout(sid); verify_access Err; refresh → RefreshTokenNotFound */ }
#[test] fn tokens_stored_hashed() { /* no row in refresh_tokens/auth_codes equals the plaintext */ }
#[test] fn secret_survives_reopen() { /* open file db, load_or_create_secret twice across reopen → equal, len 32 */ }
```

- [ ] **Step 2: Run** `cargo test --lib tokens` — FAIL.
- [ ] **Step 3: Implement** with `jsonwebtoken` (`Validation` leeway 0, `exp` checked against the injected `now_ms`, not system time — validate manually after decoding with `validate_exp=false`).
- [ ] **Step 4: Run** `cargo test --lib tokens` — PASS.
- [ ] **Step 5: Commit** `feat: JWT sessions, PKCE auth codes and rotating refresh tokens`

---

### Task 4: HTTP app, auth routes, bearer extractor, health

**Files:**
- Create: `src/app.rs`, `src/routes/mod.rs`, `src/routes/auth.rs`, `tests/common/mod.rs`, `tests/auth.rs`

**Interfaces:**
- Consumes: Tasks 1–3.
- Produces:
  - `pub struct AppState { pub db: Db, pub secret: Arc<Vec<u8>>, pub clock: Clock, pub registration_open: bool, pub login_limiter: Arc<routes::login::Limiter> }` (Clone). Limiter type is defined in Task 5; in this task add `Limiter::default()` as an empty struct in `routes/login.rs` so it compiles.
  - `app::build_router(state: AppState) -> axum::Router` — mounts every route module; later tasks add their `routes::<x>::router() -> Router<AppState>` into it.
  - `app::AuthUser { pub user_id: String, pub session_id: String }` implementing `FromRequestParts<AppState>`; missing/invalid Bearer → `401 {"status":"failed","message":"unauthorized"}`.
  - Routes: `POST /auth/v1/token?grant_type=pkce` body `{auth_code, code_verifier}`; `POST /auth/v1/token?grant_type=refresh_token` body `{refresh_token}`; any other grant → 400 `unsupported_grant_type`. Errors: `400 {"error":"invalid_grant","error_code":<TokenError::error_code>,"error_description":<text>}`. `POST /auth/v1/logout` (AuthUser) → 204. `GET /api/v1/health` → `200 {"status":"ok"}` (in `routes/sync.rs` router, created here).
  - `tests/common`: `test_app() -> (Router, AppState, Arc<AtomicI64>)` (in-memory db, fixed clock at 1_700_000_000_000), `call(&Router, Request) -> (StatusCode, HeaderMap, serde_json::Value)`, `sign_in(&Router, &AppState, username) -> SessionResponse-as-Value` (creates user via `accounts::create_user`, issues a code via `tokens::issue_auth_code`, then exchanges it over HTTP exactly like the slicer).

- [ ] **Step 1: Write failing tests** in `tests/auth.rs`

```rust
#[tokio::test] async fn pkce_exchange_matches_gotrue_shape() {
    // POST /auth/v1/token?grant_type=pkce, headers apikey: sb_publishable_x, Content-Type json
    // body {"auth_code":code,"code_verifier":VERIFIER}
    assert_eq!(status, 200);
    assert!(v["access_token"].is_string() && v["refresh_token"].is_string());
    assert_eq!(v["token_type"], "bearer"); assert_eq!(v["expires_in"], 3600);
    assert_eq!(v["user"]["id"], user.id); assert_eq!(v["user"]["user_metadata"]["username"], "duck");
    assert_eq!(v["user"]["user_metadata"]["display_name"], "Duck"); }
#[tokio::test] async fn refresh_error_has_error_code() { /* reused token after 11 s → 400, v["error_code"]=="refresh_token_already_used" */ }
#[tokio::test] async fn bearer_required() { /* POST /auth/v1/logout without Authorization → 401 {"status":"failed","message":"unauthorized"} */ }
#[tokio::test] async fn logout_then_access_token_rejected() { /* logout 204; POST /auth/v1/logout again with same token → 401 */ }
#[tokio::test] async fn health_needs_no_auth() { /* GET /api/v1/health → 200 {"status":"ok"} */ }
```

- [ ] **Step 2: Run** `cargo test --test auth` — FAIL.
- [ ] **Step 3: Implement.** `apikey` header is ignored. Map handler panics/internal errors to `500 {"status":"failed"}`; DB work via `tokio::task::spawn_blocking`.
- [ ] **Step 4: Run** `cargo test --test auth` — PASS.
- [ ] **Step 5: Commit** `feat: GoTrue-compatible token and logout endpoints`

---

### Task 5: Login page and its API

**Files:**
- Create: `src/routes/login.rs` (replace the Task 4 placeholder), `src/assets/login.html`, `tests/login.rs`

**Interfaces:**
- Consumes: `accounts::{create_user, verify_login}`, `tokens::issue_auth_code`, `AppState`.
- Produces:
  - `GET /orcaslicer-login` (any `lang` query) → `200 text/html` = `login.html`; headers `Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'`, `Cache-Control: no-store`.
  - `GET /orcaslicer-login/api/config` → `{"registration_open": bool}`
  - `POST /orcaslicer-login/api/signin` `{username, password, code_challenge, code_challenge_method, state}` → `200 {"code"}` | `401 {"error":"bad_credentials"}` | `400 {"error":"unsupported_challenge_method"}` (method ≠ `S256`) | `429 {"error":"too_many_attempts"}`
  - `POST /orcaslicer-login/api/signup` `{username, display_name, password, code_challenge, code_challenge_method, state}` → `200 {"code"}` | `403 {"error":"registration_closed"}` | `409 {"error":"username_taken"}` | `400 {"error":"invalid_username"|"weak_password"|"unsupported_challenge_method"}`
  - `routes::login::Limiter` — in-memory; key = client IP + lower-cased username; at most 10 failed sign-ins per rolling 60 s; success does not count; uses `AppState.clock`. Client IP from the socket (`ConnectInfo`); when absent (tests), key on username only.

Page behaviour (`login.html`, vanilla JS, no external assets, Orca-like teal `#009688`): on load `window.wx.postMessage(JSON.stringify({command:"get_login_cmd"}))`; listen `window.addEventListener("message", e => …)` for `data.action === "login_config"` and keep `pkce.code_challenge`, `pkce.state`. Two tabs: Sign in / Create account (hide Create when `registration_open` false). On success: `window.wx.postMessage(JSON.stringify({command:"user_login", data:{code, state}}))`. Never send or read `code_verifier`. If `window.wx` is missing (opened in a normal browser) show "Open this from OrcaSlicer's Login button."

- [ ] **Step 1: Write failing tests** in `tests/login.rs`

```rust
#[tokio::test] async fn page_is_self_contained() { // GET /orcaslicer-login?lang=en-US
    assert_eq!(status,200); assert!(!body.contains("http://") && !body.contains("https://"));
    assert!(body.contains("get_login_cmd") && body.contains("user_login")); }
#[tokio::test] async fn signup_code_exchanges_for_session() {
    // signup with challenge of VERIFIER → code; POST /auth/v1/token?grant_type=pkce → 200, user_metadata.username=="duck" }
#[tokio::test] async fn signin_wrong_password_401() {}
#[tokio::test] async fn registration_closed_blocks_signup_not_signin() { /* registration_open=false: signup 403 registration_closed; config → false; existing user signin 200 */ }
#[tokio::test] async fn plain_challenge_method_rejected() { /* "plain" → 400 */ }
#[tokio::test] async fn eleventh_failed_signin_is_429() { /* 10× wrong → 401 each; 11th → 429; advance clock 60_001 ms → 401 again */ }
```

- [ ] **Step 2: Run** `cargo test --test login` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test --test login` — PASS.
- [ ] **Step 5: Commit** `feat: in-app sign-in and create-account page`

---

### Task 6: Preset sync

**Files:**
- Create: `src/sync.rs`, `tests/sync.rs`; Modify: `src/routes/sync.rs`

**Interfaces:**
- Consumes: `Db`, `AuthUser`, `AppState.clock`.
- Produces (store, no HTTP):
  - `pub struct Profile { id, name, content: serde_json::Value, created_time: i64, updated_time: i64 }` (Serialize as the upsert item)
  - `pub enum Pull { NotModified, Changes { next_cursor: i64, upserts: Vec<Profile>, deletes: Vec<String> } }`
  - `pull(db:&Db, user_id:&str, cursor:Option<i64>) -> Pull` — rules in spec Sync section (no cursor: all live rows, `deletes` empty, `next_cursor` = max `updated_time` over all the user's rows incl. tombstones, 0 if none; cursor: rows with `updated_time > cursor`, `NotModified` if none).
  - `pub struct PushRequest { id: String, name: String, content: Value, original_updated_time: Option<i64> }` with a serde deserializer accepting string or number for `original_updated_time`.
  - `pub struct Conflict { code: i32, server_profile: Option<ServerProfile{id,name,updated_time}> }`
  - `push(db:&Db, now_ms:i64, user_id:&str, req:&PushRequest, force:bool) -> Result<i64, Conflict>` — returns new `updated_time`; conflict rules exactly as spec (-1 / -2 / -3).
  - `delete(db:&Db, now_ms:i64, user_id:&str, id:&str) -> bool` (true = live row tombstoned → 200; false → 204). Tombstoning bumps `updated_time` with the per-user version rule.
- Routes: `GET /api/v1/sync/pull`, `POST /api/v1/sync/push`, `POST /api/v1/sync/force-push`, `DELETE /api/v1/sync/delete?resource=profiles&id=`, all `AuthUser`. Push success → `200 {"updated_time": n}`; conflict → `409 {"code":c,"server_profile":…|null}`; `id` not a UUID or `content` not an object → `400 {"status":"failed"}`; body > 1 048 576 → 413 (`DefaultBodyLimit::max(1_048_576)` on these routes). Delete with `resource≠profiles` → 400. `304` has an empty body.

- [ ] **Step 1: Write failing tests** in `tests/sync.rs` (all via HTTP with a token from `common::sign_in`; ids are UUID strings; bodies built like `OrcaCloudServiceAgent::sync_push`)

```rust
#[tokio::test] async fn first_pull_is_empty() { /* GET pull no cursor → 200 {"next_cursor":0,"upserts":[],"deletes":[]} */ }
#[tokio::test] async fn create_then_pull_round_trips_content_verbatim() {
    // content = {"name":"PETG fast","type":"print","inherits":"Generic PETG","nozzle_temperature":["245"],"note":"ünïcode ✓"}
    // push (no original_updated_time) → 200, t1 = v["updated_time"] > 0
    // pull → upserts[0] == {id, name, content (deep-equal), updated_time:t1, created_time:t1}; next_cursor == t1 }
#[tokio::test] async fn cursor_pull_304_when_unchanged() { /* pull ?cursor=t1 → 304, empty body */ }
#[tokio::test] async fn update_with_string_original_time() { /* push {.., "original_updated_time": t1.to_string()} → 200 t2 > t1 */ }
#[tokio::test] async fn stale_update_is_409_minus_1() { /* push with original t1 after t2 exists → 409 code -1, server_profile.updated_time==t2, server_profile.id==id */ }
#[tokio::test] async fn duplicate_create_is_409_minus_2() { /* second create same id → 409 code -2, server_profile.id == id */ }
#[tokio::test] async fn create_over_tombstone_is_409_minus_3_and_force_push_revives() {
    /* delete → 200; create same id → 409 {"code":-3,"server_profile":null}; force-push → 200; pull shows it live */ }
#[tokio::test] async fn delete_propagates_and_never_resurrects() {
    /* PC2 cursor = t1; PC1 deletes → 200; PC2 pull ?cursor=t1 → deletes == [id], upserts empty;
       full pull → upserts excludes id; delete again → 204 */ }
#[tokio::test] async fn accounts_are_isolated() {
    /* duck and goose push the same id; each pull sees only its own content; goose delete of duck-only id → 204, duck still has it; goose update with duck's t → treated as goose's own row */ }
#[tokio::test] async fn updated_time_strictly_increases_with_frozen_clock() { /* clock fixed; three pushes → t1<t2<t3 */ }
#[tokio::test] async fn rejects_bad_input() { /* id "abc" → 400; content "str" → 400; body of 1_048_577 bytes → 413; delete resource=bundles → 400 */ }
#[tokio::test] async fn pull_requires_auth() { /* no bearer → 401 */ }
```

- [ ] **Step 2: Run** `cargo test --test sync` — FAIL.
- [ ] **Step 3: Implement.** Do each push/delete in one SQLite transaction (`BEGIN IMMEDIATE`) so version assignment and the conflict check are atomic.
- [ ] **Step 4: Run** `cargo test --test sync` — PASS.
- [ ] **Step 5: Commit** `feat: preset sync pull/push/force-push/delete`

---

### Task 7: Empty-account endpoints, cloud pane page, unknown-route logging

**Files:**
- Create: `src/routes/stubs.rs`, `src/assets/info.html`, `tests/stubs.rs`

**Interfaces:**
- Consumes: `AuthUser`, `AppState`.
- Produces: routes per the spec's "Remaining endpoints" table, all `AuthUser` except the HTML pages:
  - `GET /api/v1/subscriptions` → `200 {"data":[]}`, header `ETag: "loc-empty-v1"`; `If-None-Match: "loc-empty-v1"` → `304`.
  - `DELETE /api/v1/subscriptions/{id}` → 204.
  - `GET /api/v1/plugins/subscriptions` → `200 {"data":[]}`; `POST` same path → `200 {"data":[]}`; `DELETE /api/v1/plugins/subscriptions[/{id}]` → 204.
  - `GET /api/v1/plugins/mine` → `200 {"data":[],"next_offset":null}`.
  - `GET /api/v1/plugins/{uuid}/changelog`, `GET /api/v1/plugins/download…` → `404 {"status":"failed"}`.
  - `GET /api/v1/printers` → `200 {"data":[]}`.
  - `POST /api/v1/account/web-session-handoff` → `404 {"status":"failed"}` (verified: slicer stays silent on non-401).
  - `GET /`, `GET /auth/handoff`, `GET /app/{*rest}` → `200 text/html` `info.html` ("LocalOrcaCloud is running. Presets sync from inside OrcaSlicer; there is nothing else to show here.").
  - Fallback for `/api/v1/{*rest}` → `404 {"status":"failed"}` and `tracing::info!(method, path, "unhandled Orca Cloud route")`.

- [ ] **Step 1: Write failing tests** in `tests/stubs.rs`: one test per row asserting status and exact JSON; `subscriptions_etag_304`; `unknown_api_route_404_failed` (`GET /api/v1/something/new` with auth → 404 `{"status":"failed"}`); `stubs_require_auth` (`GET /api/v1/printers` no bearer → 401); `cloud_pane_pages_render` (`/auth/handoff?signout=1` → 200 html).
- [ ] **Step 2: Run** `cargo test --test stubs` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test` (all) — PASS.
- [ ] **Step 5: Commit** `feat: empty-account answers for bundles, plugins, printers and cloud pane`

---

### Task 8: TLS, server binary, admin CLI

**Files:**
- Create: `src/tls.rs`; Modify: `src/main.rs`

**Interfaces:**
- Consumes: `Config`, `build_router`, `accounts` admin functions, `tokens::load_or_create_secret`.
- Produces:
  - `tls::CertPaths { ca_cert: PathBuf, server_cert: PathBuf, server_key: PathBuf }`
  - `tls::ensure_certs(dir:&Path, hostnames:&[String]) -> anyhow::Result<CertPaths>` — files under `<data>/tls/`: `ca.crt`, `ca.key` (0600), `server.crt`, `server.key` (0600), `server.sans` (newline list). CA: CN `LocalOrcaCloud Local CA (<8 hex random>)`, `IsCa::Ca(BasicConstraints::Constrained(0))`, key usage cert-sign, 10 years. Server cert: SANs from hostnames (IP entries as IP SANs), EKU serverAuth, 825 days; re-issued from the same CA when the SAN list changes or < 30 days remain.
  - `tls::fingerprint_sha256(cert_pem:&str) -> String` (uppercase hex, colon-separated).
  - `tls::rustls_config(paths:&CertPaths) -> anyhow::Result<axum_server::tls_rustls::RustlsConfig>` with TLS 1.2 and 1.3 enabled.
  - CLI (clap): `localorcacloud` / `localorcacloud serve`; `localorcacloud admin list-users | reset-password <user> | delete-user <user> [--yes] | revoke-sessions <user>`; admin commands open `<LOC_DATA>/localorcacloud.db` directly.
  - Serve: TLS mode → main router on `0.0.0.0:LOC_PORT` (HTTPS) + CA router on `0.0.0.0:LOC_CA_PORT` (HTTP) serving `GET /ca.crt` (`application/x-x509-ca-cert`, `Content-Disposition: attachment; filename="LocalOrcaCloud-CA.crt"`) and `GET /` (short install help with the fingerprint). Log at startup: listen URLs, CA fingerprint, the three `OrcaSlicer.conf` lines with the first hostname. Off mode → main router over HTTP on LOC_PORT and a `WARN` that traffic is unencrypted unless behind a TLS proxy. Graceful shutdown on SIGTERM.

- [ ] **Step 1: Write failing tests** (`tls.rs` unit tests)

```rust
#[test] fn ensure_certs_is_stable_across_runs() { let a = ensure_certs(d,&["orca.lan".into()]).unwrap();
    let ca1 = fs::read(&a.ca_cert).unwrap(); ensure_certs(d,&["orca.lan".into()]).unwrap();
    assert_eq!(fs::read(&a.ca_cert).unwrap(), ca1); }
#[test] fn san_change_reissues_server_cert_same_ca() { /* add "192.168.1.92": server.crt bytes change, ca.crt unchanged, new cert has IP SAN 192.168.1.92 (parse with x509-parser dev-dep) */ }
#[test] fn keys_are_0600() {}
#[test] fn server_cert_chains_to_ca() { /* rustls WebPkiServerVerifier with ca as root accepts server cert for "orca.lan" */ }
```

Plus an integration smoke test `tests/serve.rs::https_health_with_tls12`: start serve on ephemeral ports in a tempdir, connect with a reqwest (rustls, `min_tls_version(1.2)`, `max_tls_version(1.2)`, root = generated CA) to `https://localhost:<port>/api/v1/health` → 200; `GET http://localhost:<ca_port>/ca.crt` body equals `ca.crt`. Expose `pub async fn serve(cfg: Config, ready: Option<oneshot::Sender<(u16,u16)>>)` from `lib.rs` (port 0 allowed) so the test can learn bound ports.

- [ ] **Step 2: Run** `cargo test tls && cargo test --test serve` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test` — PASS; then manual: `LOC_DATA=$(mktemp -d) LOC_HOSTNAMES=localhost LOC_PORT=18443 LOC_CA_PORT=18080 cargo run` and `curl --cacert <data>/tls/ca.crt https://localhost:18443/api/v1/health` → `{"status":"ok"}`; `cargo run -- admin list-users` with the same `LOC_DATA` → empty list, exit 0.
- [ ] **Step 5: Commit** `feat: built-in HTTPS with local CA, server and admin CLI`

---

### Task 9: Container, CI and README

**Files:**
- Create: `Dockerfile`, `compose.yaml`, `.dockerignore`, `.github/workflows/image.yml`, `README.md`

**Interfaces:**
- Consumes: the binary from Task 8.
- Produces:
  - `Dockerfile`: multi-stage; builder `rust:1.99-alpine` (musl static, `rusqlite` bundled) → runtime `gcr.io/distroless/static-debian12:nonroot`; `USER 65532`; `VOLUME /data`; `EXPOSE 8443 8080`; `HEALTHCHECK` is not possible on distroless without a shell — instead add `localorcacloud healthcheck` subcommand (plain TCP connect to LOC_PORT, exit 0/1) and use `HEALTHCHECK CMD ["/localorcacloud","healthcheck"]`.
  - `compose.yaml`: service `localorcacloud`, image `ghcr.io/menisk7/localorcacloud:latest`, ports `8443:8443`, `8080:8080`, volume `loc_data:/data`, env `LOC_HOSTNAMES`, `LOC_REGISTRATION=open`, `read_only: true`, `restart: unless-stopped`.
  - CI: on push to `main` and tags `v*`: `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, then buildx multi-arch `linux/amd64,linux/arm64` push to GHCR.
  - README sections: what it is / is not; quick start (compose); install the CA (Windows: double-click `.crt` → Install → Local Machine → "Trusted Root Certification Authorities"; Linux: copy to `/usr/local/share/ca-certificates/` + `update-ca-certificates`; macOS: Keychain Access → System → Always Trust, plus the `SSL_CERT_FILE` note if Task 10 finds it necessary); point OrcaSlicer at it — close Orca, edit `OrcaSlicer.conf` (Windows `%APPDATA%\OrcaSlicer\OrcaSlicer.conf`, macOS `~/Library/Application Support/OrcaSlicer/OrcaSlicer.conf`, Linux `~/.config/OrcaSlicer/OrcaSlicer.conf`), add inside the top-level JSON object `"orca_api_url": "https://orca.lan:8443"`, `"orca_auth_url": …`, `"orca_cloud_url": …` (same value); behind your own proxy (`LOC_TLS=off`, Caddy example); closing registration; admin commands; backup = copy the volume while stopped (or `sqlite3 .backup`); security notes (Argon2id, hashed tokens, plain-HTTP warning); "not affiliated with OrcaSlicer".
  - Licence file: **ask the owner before this task** (spec suggests AGPL-3.0).

- [ ] **Step 1: Write the test:** `tests/serve.rs::healthcheck_subcommand` — `healthcheck` against a running server exits 0, against a closed port exits 1.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement** subcommand + files. **Step 4: Run** `cargo test` — PASS; on a Docker host: `docker build -t localorcacloud:dev . && docker run --rm -d -p 18443:8443 -p 18080:8080 -e LOC_HOSTNAMES=localhost --name loc localorcacloud:dev && curl -s http://localhost:18080/ca.crt -o ca.crt && curl --cacert ca.crt https://localhost:18443/api/v1/health` → `{"status":"ok"}`; `docker inspect --format '{{.State.Health.Status}}' loc` → `healthy` after 30 s; image size < 30 MB.
- [ ] **Step 5: Commit** `build: container image, compose, CI and README`

---

### Task 10: End-to-end with real OrcaSlicer (owner's Windows PC)

Not code; the owner does the clicking, the implementer prepares and reads logs. Deploy on the owner's Docker host (memory: `.92`), owner applies any Proxmox firewall rule for ports 8443/8080.

- [ ] **Step 1:** Owner installs the CA and edits `OrcaSlicer.conf` per README; restarts Orca 2.5.x.
- [ ] **Step 2:** Login button → page shows → create account → Orca shows the account name. Expected server log: `POST /auth/v1/token grant_type=pkce 200`, then `GET /api/v1/sync/pull 200`.
- [ ] **Step 3:** Save a user filament preset → log shows `POST /api/v1/sync/push 200`. On a second Orca (or after deleting the local user folder and restarting) the preset appears.
- [ ] **Step 4:** Delete it on one Orca → `DELETE … 200`; it disappears on the other after restart.
- [ ] **Step 5:** Leave Orca open > 1 h → log shows a refresh `200`, no logout. Grep logs for `unhandled Orca Cloud route` — any hit becomes a follow-up task.
- [ ] **Step 6:** Record results (and the macOS `SSL_CERT_FILE` finding if anyone tests a Mac) in `docs/e2e-2026-12.md`; commit `docs: end-to-end results with OrcaSlicer`.

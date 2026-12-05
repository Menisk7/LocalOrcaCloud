# LocalOrcaCloud — Design

Date: 2026-12-05 · Status: draft for approval

## Intent and why

OrcaSlicer (2.5.x and current `main`) syncs a signed-in user's presets through
Orca Cloud (`api/auth/cloud.orcaslicer.com`). LocalOrcaCloud is a drop-in,
self-hosted replacement: one small Docker container that anyone can run in their
own homelab so that every OrcaSlicer signed in to it syncs printer, filament and
process presets — with nothing leaving the local network. It will be a public
repo for others to download and run; nobody hosts it for anyone else.

The owner's words: "sync everything that Orca Cloud syncs so it's 100% compliant
and true to the GitHub code of OrcaSlicer." Compliance is measured against what
the slicer sends and expects, read from `SoftFever/OrcaSlicer`
`src/slic3r/Utils/OrcaCloudServiceAgent.cpp` (identical in v2.5.2, v2.5.3 and
`main` @ 27414f9d) and `tests/slic3rutils/test_orca_cloud_agent.cpp`.

## Goals

- Separate accounts: anyone with access to the instance can create an account;
  each account's presets are private to it.
- Login from inside OrcaSlicer's own Login dialog; after that, sync just works
  (pull on start, push on save, delete, conflict prompts).
- Every endpoint the slicer calls answers in the exact shape the slicer parses,
  so it never logs errors or shows failure notices.
- One container, one data volume, one single-file database, secure by design.
- Secure connection from PCs over the LAN (see Transport security).

## Non-goals

- No website. The only HTML served is the sign-in / create-account page shown
  inside Orca's Login dialog.
- Bundles, plugins, cloud printers and the cloud account pane have content only
  on orcaslicer.com's (closed) website. LocalOrcaCloud answers those endpoints
  as Orca Cloud does for an account with nothing subscribed/published/bound.
- No DNS rewrite, no email, no password-reset mails, no OAuth providers.
- No changes to OrcaSlicer.

## Anti-goals (failure even if it "works")

- Any data or request leaving the LAN (no telemetry, no external fonts/CDNs on
  the login page, no update checks).
- Storing passwords or tokens in a form that lets someone with a copy of the DB
  log in.
- One account seeing or overwriting another's presets (including via the
  deterministic preset ids — see Sync).
- A server answer that makes Orca drop or duplicate local presets.

## Constraints

- Rust. Single static binary in a minimal image; multi-arch (amd64, arm64).
- Single-file SQLite database on the data volume (WAL mode).
- Must accept TLS 1.2 (Orca on Windows caps curl at `CURL_SSLVERSION_MAX_TLSv1_2`).
- Each pull answer is a single page: the slicer reads `next_cursor` once and
  never loops, so a pull returns all changes since the cursor.
- Per-preset push body ≤ 1 MiB (client enforces; server rejects larger with 413).

## Approaches considered

1. **Single Rust binary + SQLite, own GoTrue-compatible auth (chosen by the owner).**
   One container, one file to back up; we implement only the auth subset Orca uses.
2. Real Supabase GoTrue + Postgres + a sync service. Auth is byte-identical, but
   three containers and heavy setup, and the login page and sync are still ours.
3. Python/FastAPI + SQLite (matches the owner's OrcaWeb). Rejected by the owner
   in favour of Rust.

Owner also chose **"secure by design"** over SQLCipher full-file encryption.

## How clients are pointed at it

No DNS tricks. OrcaSlicer reads three overrides from `OrcaSlicer.conf`
(`configure_urls`): `orca_api_url`, `orca_auth_url`, `orca_cloud_url` — all set
to the instance base URL, e.g. `https://orca.lan:8443`. Optional `orca_pub_key`
is unnecessary (we ignore the `apikey` header). These keys are not in Orca's
Preferences UI; the README documents the conf file path per OS and the edit
(Orca closed while editing). The plugin resolver and cloud pane follow
`orca_cloud_url` too.

## Transport security (LAN)

Findings from the source: the cloud agent calls `Http::tls_verify(true)` with
`CURLSSLOPT_NATIVE_CA` (OS trust store on Windows), and the Login dialog is a
system WebView (WebView2 / WebKitGTK / WKWebView), which uses the OS trust store.
So HTTPS works only with a certificate the PC trusts — no "accept anyway".

Decision (builder's default, owner asked me to decide):

- **Default: built-in HTTPS with a per-instance local CA.** On first start the
  server generates a private CA (key never leaves the volume) and a server
  certificate signed by it, with SANs from `LOC_HOSTNAMES` (comma list of DNS
  names/IPs; default: container hostname + `localhost`). The CA certificate
  (public part only) is downloadable at `GET /ca.crt` over plain HTTP on a
  separate port, plus a fingerprint printed in the logs to compare. Each PC
  installs it once (README: Windows "Trusted Root Certification Authorities",
  Linux `update-ca-certificates`/`trust anchor`, macOS Keychain).
  Changing `LOC_HOSTNAMES` re-issues the server cert from the same CA (no
  re-install).
- **Option: behind the user's own reverse proxy** (Caddy/NPM/Traefik with a real
  certificate). `LOC_TLS=off` makes the container speak HTTP only; README shows
  a proxy example. Recommended if they already have a domain/cert.
- **Plain HTTP without a proxy** is possible (`LOC_TLS=off`) but the README and
  startup log warn that tokens and presets then cross the LAN unencrypted.

Known risk for the builder to verify early: macOS Orca builds statically link
OpenSSL and may read a fixed CA bundle rather than the Keychain; if so the
README documents `SSL_CERT_FILE` for macOS. Windows and Linux are expected to
work with the OS store.

## Auth (GoTrue-compatible subset)

Login flow as the slicer drives it (`WebUserLoginDialog.cpp`, agent):

1. Orca opens `{cloud}/orcaslicer-login?lang=xx` in the Login dialog.
2. Page JS sends `window.wx.postMessage(JSON.stringify({command:"get_login_cmd"}))`;
   Orca replies via `window.postMessage(cfg)` where `cfg` =
   `{action:"login_config", backend_url, apikey, pkce:{code_challenge,
   code_challenge_method:"S256", state, redirect_uri, code_verifier, loopback_port}}`.
3. User signs in or creates an account on the page; the page POSTs
   `{username, password, code_challenge, state}` to our server
   (same origin) and receives a one-time `code`.
4. Page sends `wx.postMessage({command:"user_login", data:{code, state}})`.
5. Orca POSTs `{auth_url}/auth/v1/token?grant_type=pkce` body
   `{"auth_code","code_verifier"}`; server checks
   `BASE64URL(SHA256(verifier)) == stored challenge`, single use, ≤ 5 min.
6. Response (GoTrue shape, parsed by `set_user_session`):
   `{access_token, token_type:"bearer", expires_in, expires_at, refresh_token,
   user:{id, user_metadata:{username, display_name}}}`.

The page never sees tokens (code flow, not the "direct token" flow). The page
uses no external assets and must not use the page's own `code_verifier`.

- `POST /auth/v1/token?grant_type=refresh_token` body `{refresh_token}` →
  same response shape; **rotates** the refresh token. Reuse of an already-rotated
  token within a 10 s grace window mints another successor in the same session (tokens are stored hashed, so the existing successor cannot be returned); after that,
  `400 {"error_code":"refresh_token_already_used"}` and the whole token family
  is revoked (GoTrue behaviour; the slicer's logging relies on `error_code`).
  Invalid/expired: `400 {"error_code":"refresh_token_not_found"}`.
- `POST /auth/v1/logout` (Bearer) body `{refresh_token?}` → revoke the session; 204.
- Access token: JWT HS256, `sub` = user id (UUID), `exp` (slicer decodes it and
  refreshes 15 min before expiry), lifetime 1 h. Signing secret generated on
  first start, stored in the DB.
- Every `/api/v1/*` route except health requires `Authorization: Bearer`;
  invalid/expired → 401 (slicer then refreshes and retries once).
- `apikey` header accepted and ignored.

Accounts: username (unique, case-insensitive, 3–32 chars `[a-z0-9_.-]`),
display name, password (min 10 chars). Argon2id hashes. Refresh tokens stored
only as SHA-256 hashes. Registration controlled by `LOC_REGISTRATION=open|closed`
(default `open`; README advises closing once the household has signed up).
Login rate limit per IP+username (e.g. 10/min) to slow guessing.

Admin, via `docker exec localorcacloud localorcacloud admin …`:
`list-users`, `reset-password <user>` (prints a new random password),
`delete-user <user>` (removes presets and sessions), `revoke-sessions <user>`.

## Sync (the core)

Table keyed by **(user_id, id)** — the slicer derives preset ids
deterministically from `user_id + "/" + name`, and two accounts must never collide
or learn of each other's presets.

Stored per profile: `id` (UUID string), `name`, `content` (JSON object stored
verbatim — never interpreted beyond being an object), `created_time`,
`updated_time`, `deleted` flag (tombstone), `seq`.

Time and cursor: `updated_time` = integer Unix **seconds**, strictly increasing per
user (max(now_s, last+1)) so it doubles as an optimistic-concurrency version and as
the pull cursor. Must stay < 2^31: the slicer reads these fields with
`json.value(key, 0)`, which nlohmann types as `int`, so millisecond values are
truncated (found in Task 6 review).

- `GET /api/v1/sync/pull[?cursor=N]` → `200 {next_cursor, upserts:[{id, name,
  content, updated_time, created_time}], deletes:[id…]}` for rows with
  `updated_time > N` (all rows when no cursor; deletes only when a cursor is
  given). `next_cursor` = max `updated_time` returned, or the request's cursor if
  nothing changed (never 0 when the user has any rows). `304` with no body when
  nothing changed since a given cursor. `410` only if a cursor is older than the
  retained tombstone horizon (we keep tombstones forever, so in practice never).
- `POST /api/v1/sync/push` body `{id, name, content, original_updated_time?}`
  (`original_updated_time` arrives as a **string**; accept string or number):
  - no `original_updated_time` (create): live row exists → `409 {code:-2,
    server_profile:{id,name,updated_time}}`; tombstone exists → `409 {code:-3,
    server_profile:null}`; else insert → `200 {updated_time}`.
  - with `original_updated_time`: tombstone → `409 {code:-3, server_profile:null}`;
    missing → insert (200); mismatch → `409 {code:-1, server_profile:{…}}`;
    match → update → `200 {updated_time}`.
- `POST /api/v1/sync/force-push` same body → upsert unconditionally, clearing any
  tombstone → `200 {updated_time}`.
- `DELETE /api/v1/sync/delete?resource=profiles&id=<uuid>` → live → tombstone,
  `200`; already tombstoned or never existed for this user → `204`. Other
  `resource` → `400`.
- Rename: the slicer pushes the new id and deletes the old one; no special case.
- `GET /api/v1/health` (no auth) → `200 {"status":"ok"}`.

## Remaining endpoints (empty-account answers)

| Endpoint | Answer |
|---|---|
| `GET /api/v1/subscriptions` | `200 {"data":[]}` with a strong `ETag`; `If-None-Match` match → `304` |
| `DELETE /api/v1/subscriptions/{id}` | `204` |
| `GET /api/v1/plugins/subscriptions?include=changelog` | `200 {"data":[]}` |
| `POST /api/v1/plugins/subscriptions`, `DELETE …` | `200 {"data":[]}` / `204` |
| `GET /api/v1/plugins/mine?limit&offset&include` | `200 {"data":[],"next_offset":null}` |
| `GET /api/v1/plugins/{uuid}/changelog`, `POST /api/v1/plugins/download?os&arch` | `404 {"status":"failed"}` |
| `GET /api/v1/printers` | `200 {"data":[]}` |
| `POST /api/v1/account/web-session-handoff` | `404` (no cloud pane) — verified: the slicer stays silent on any non-401 answer |
| `GET {cloud}/`, `/auth/handoff`, `/app/*` (cloud pane) | minimal static page: "LocalOrcaCloud is running; presets sync from inside OrcaSlicer" |

Unknown `/api/v1/*` routes, and known paths called with another method, → `404 {"status":"failed"}` and an info log line
naming the route, so future Orca versions' new calls are visible.

## Configuration (env)

`LOC_HOSTNAMES`, `LOC_TLS` (`internal`|`off`, default `internal`),
`LOC_PORT` (default 8443 TLS / 8080 plain), `LOC_CA_PORT` (default 8080, serves
only `/ca.crt` and a short help page), `LOC_REGISTRATION`, `LOC_DATA` (default
`/data`), `RUST_LOG`. Container runs as non-root, read-only root FS, DB file
`0600`.

## Testing approach

Contract tests replay exactly the requests the slicer makes (paths, bodies,
string-typed `original_updated_time`, headers) and assert the response shapes
the slicer parses — written from the source references above. Plus an
end-to-end check with a real OrcaSlicer 2.5.x on the owner's Windows PC before
release.

## Left to the builder

Crate choices (suggested: axum, tokio, rustls via axum-server, rusqlite bundled,
argon2, jsonwebtoken, rcgen), module layout, migration mechanism, login page
look (plain, self-contained, Orca-like colours), README wording, CI for
multi-arch images, licence (owner decides; AGPL-3.0 suggested).

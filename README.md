# LocalOrcaCloud

A self-hosted replacement for the cloud sync backend of
[OrcaSlicer](https://github.com/SoftFever/OrcaSlicer). Run one small container
on your own network, point OrcaSlicer at it, and your printer, filament and
process presets sync between your PCs without anything leaving your LAN.

Not affiliated with, endorsed by, or part of OrcaSlicer or Orca Cloud.

## What it is / is not

- **Is:** one static Rust binary, one SQLite
  file on one volume. Separate accounts, each account's presets private to it.
  Sign in from OrcaSlicer's own Login dialog; after that, pull on start, push
  on save, delete and conflict prompts work as with Orca Cloud.
- **Is not:** a website, a mail server or an OAuth provider. The only HTML it
  serves is the sign-in / create-account page shown inside Orca's Login dialog.
  There is no password reset by e-mail (use `admin reset-password`). Bundles,
  plugins and cloud printers are answered as "nothing subscribed / published /
  bound" and are not stored. It makes no outbound network calls.

**OrcaSlicer versions:** the target is OrcaSlicer 2.5.x. The cloud client code
is identical in 2.5.2, 2.5.3 and `main` (as of December 2026). Unknown API
calls from future versions are answered with `404` and logged, so they are
visible in `docker logs`.

## Quick start

1. Edit `LOC_HOSTNAMES` in `compose.yaml`: every DNS name or IP your PCs will
   use to reach the server, comma separated (for example `orca.lan,192.168.1.50`).
   The server certificate is issued for exactly these names.
2. Start it:

   ```sh
   docker compose up -d
   docker compose logs localorcacloud
   ```

3. In the log, note the line `CA SHA-256 fingerprint: ...`.

Ports: `8443` is the HTTPS API; `8080` is plain HTTP and serves only the CA
certificate and a short help page. Data lives in the `loc_data` volume
(`/data` in the container).

## Install the CA certificate on each PC

On first start the server creates a private certificate authority. OrcaSlicer
only trusts certificates that the operating system trusts, so every PC must
trust this CA once. (It stays the same across restarts and when you change
`LOC_HOSTNAMES`.)

1. Download `http://<server>:8080/ca.crt`.
2. **Compare its SHA-256 fingerprint with the one in the server log before
   trusting it** (for example `openssl x509 -in ca.crt -noout -fingerprint -sha256`).
   Only install it if they match.
3. Install it:
   - **Windows:** double-click the `.crt` file, Install Certificate, Local
     Machine, "Place all certificates in the following store", Browse, choose
     "Trusted Root Certification Authorities", Finish.
   - **Linux (Debian/Ubuntu):** copy it to `/usr/local/share/ca-certificates/LocalOrcaCloud-CA.crt`
     (the extension must be `.crt`) and run `sudo update-ca-certificates`.
   - **macOS:** open it in Keychain Access, add it to the **System** keychain,
     then open the certificate, Trust, "Always Trust".

   > macOS note: if OrcaSlicer still reports a certificate error, its build may
   > read a fixed CA bundle instead of the Keychain. Setting `SSL_CERT_FILE`
   > to a PEM file that contains the CA before launching Orca may help. This
   > has not been verified yet.

## Point OrcaSlicer at the server

These three settings are not in Orca's Preferences UI. Close OrcaSlicer, then
edit its config file:

| OS | File |
|---|---|
| Windows | `%APPDATA%\OrcaSlicer\OrcaSlicer.conf` |
| macOS | `~/Library/Application Support/OrcaSlicer/OrcaSlicer.conf` |
| Linux | `~/.config/OrcaSlicer/OrcaSlicer.conf` |

Add these inside the top-level JSON object (mind the commas), using one of the
names from `LOC_HOSTNAMES`:

```json
"orca_api_url": "https://orca.lan:8443",
"orca_auth_url": "https://orca.lan:8443",
"orca_cloud_url": "https://orca.lan:8443",
```

Start OrcaSlicer, open the Login dialog and create an account (or sign in).
Use the same account on every PC that should share presets.

## Behind your own reverse proxy

If you already have a domain and a real certificate, let the proxy do TLS and
run the container with `LOC_TLS=off`. It then serves plain HTTP on `LOC_PORT`
(default 8080) and no CA is needed.

```yaml
services:
  localorcacloud:
    image: ghcr.io/menisk7/localorcacloud:latest
    environment:
      LOC_TLS: "off"
    volumes:
      - loc_data:/data
    read_only: true
    restart: unless-stopped
volumes:
  loc_data:
```

Caddy:

```
orca.example.com {
    reverse_proxy localorcacloud:8080
}
```

Use `https://orca.example.com` for the three `orca_*_url` settings. Do not
publish port 8080 beyond the proxy: with `LOC_TLS=off` tokens and presets
cross the network unencrypted, and the server logs a warning saying so.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `LOC_HOSTNAMES` | container hostname, `localhost` | Names/IPs for the server certificate, comma separated |
| `LOC_TLS` | `internal` | `internal` (built-in HTTPS with local CA) or `off` (plain HTTP, for use behind a proxy) |
| `LOC_PORT` | `8443` (`8080` if `LOC_TLS=off`) | Main listener |
| `LOC_CA_PORT` | `8080` | Plain-HTTP CA download (TLS mode only) |
| `LOC_REGISTRATION` | `open` | `open` or `closed` |
| `LOC_DATA` | `/data` | Data directory |
| `RUST_LOG` | `info` | Log level |

### Closing registration

While `LOC_REGISTRATION=open`, anyone who can reach the server can create an
account. Create the accounts you need, then set `LOC_REGISTRATION=closed` and
recreate the container (`docker compose up -d`). Existing accounts can still
sign in. Sign-in failures are rate limited (10 per minute per IP and
username, 30 per minute per IP across usernames) and account creation is
limited to 10 attempts per IP per 10 minutes, but do not leave registration
open on a network you do not trust: anyone who reaches the server can still
create accounts slowly.

## Administration

Run inside the container:

```sh
docker compose exec localorcacloud /localorcacloud admin list-users
docker compose exec localorcacloud /localorcacloud admin reset-password <username>
docker compose exec localorcacloud /localorcacloud admin revoke-sessions <username>
docker compose exec localorcacloud /localorcacloud admin delete-user <username> --yes
```

`reset-password` prints a new random password and signs the user out
everywhere. `delete-user` removes the account and all its presets.

## Backup

Everything is in the volume: the database (`localorcacloud.db`), the signing
secret, and the CA under `tls/`. Stop the container and copy the volume:

```sh
docker compose stop
docker run --rm -v localorcacloud_loc_data:/data -v "$PWD":/backup alpine \
  tar czf /backup/loc-backup.tgz -C /data .
docker compose start
```

(The volume name is prefixed with your compose project name; check
`docker volume ls`.) Restoring the whole volume, CA included, means PCs do
not need to re-install the certificate. Alternatively, with the `sqlite3`
tool, `sqlite3 localorcacloud.db ".backup backup.db"` takes a consistent copy
of the database while it is running (it does not include the CA).

## Security notes

- Passwords are hashed with Argon2id. Refresh tokens and sign-in codes are
  stored only as SHA-256 hashes, so a copy of the database does not let anyone
  sign in.
- The database, CA key and server key files are mode `0600`; the container
  runs as a non-root user with a read-only root filesystem.
- Keep the CA key (in the volume) private: anyone who has it can impersonate
  your server to every PC that trusts the CA.
- Plain HTTP (`LOC_TLS=off` without a TLS-terminating proxy) sends tokens and
  presets in clear text. Use it only on a network you trust completely.
- Do not expose this server to the internet unless you have thought about it:
  rate limits are per client IP and in memory only (see above), so close
  registration first.
- At most four password hashes run at once, which bounds memory use under a
  burst of sign-in or sign-up requests (extra requests wait their turn).

## Building

```sh
cargo test
docker build -t localorcacloud:dev .
```

Images for `linux/amd64` and `linux/arm64` are published to
`ghcr.io/menisk7/localorcacloud` by the GitHub Actions workflow.

## Licence

TBD.

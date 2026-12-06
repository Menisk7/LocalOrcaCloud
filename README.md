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

**Build it yourself instead** (if you prefer not to pull the published image,
or it is not available to you): clone this repository and either build and
tag the image, then use `image: localorcacloud` in `compose.yaml`:

```sh
docker build -t localorcacloud .
```

or replace the `image:` line in `compose.yaml` with `build: .` and run
`docker compose up -d --build`.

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
     "Trusted Root Certification Authorities", Finish. Do **not** leave
     "Automatically select the certificate store" on: it files the CA under
     Intermediate, Edge lets you click past the warning, but OrcaSlicer's
     login window stays blank and the server logs `CertificateUnknown`.
     Simplest is an Administrator PowerShell (change the host):
     ```powershell
     Invoke-WebRequest http://orca.lan:8080/ca.crt -OutFile "$env:TEMP\loc-ca.crt"
     Import-Certificate -FilePath "$env:TEMP\loc-ca.crt" -CertStoreLocation Cert:\LocalMachine\Root
     ```
     Then fully quit OrcaSlicer (including `msedgewebview2` processes) before
     trying again.
   - **Linux (Debian/Ubuntu):** copy it to `/usr/local/share/ca-certificates/LocalOrcaCloud-CA.crt`
     (the extension must be `.crt`) and run `sudo update-ca-certificates`.
   - **Linux (Fedora/RHEL):** `sudo trust anchor --store ca.crt`.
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

Close OrcaSlicer completely first (it rewrites the file on exit). Add these
**inside the `"app": { ... }` section** — not at the top level, where Orca
ignores them — using one of the names from `LOC_HOSTNAMES`:

```json
"app": {
    "orca_api_url": "https://orca.lan:8443",
    "orca_auth_url": "https://orca.lan:8443",
    "orca_cloud_url": "https://orca.lan:8443",
    "orca_pub_key": "local",
    ...existing entries...
```

If the edit leaves invalid JSON, Orca silently restores `OrcaSlicer.conf.bak`
and your change disappears. On Windows you can let PowerShell do the edit
(Orca closed; change the URL):

```powershell
$p="$env:APPDATA\OrcaSlicer\OrcaSlicer.conf"; Copy-Item $p "$p.before-local.bak"
$u='https://orca.lan:8443'
$add="`"app`": {`n`t`"orca_api_url`": `"$u`",`n`t`"orca_auth_url`": `"$u`",`n`t`"orca_cloud_url`": `"$u`",`n`t`"orca_pub_key`": `"local`","
(Get-Content $p -Raw -Encoding UTF8) -replace '"app"\s*:\s*\{', $add | Set-Content $p -NoNewline -Encoding UTF8
```

The URLs must have **no trailing slash**: with one, Orca requests
`//api/v1/...` and every call fails with 404. `orca_pub_key` is optional;
the server ignores its value, but setting it silences Orca's
"apikey header MISSING" warning in its log.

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

The proxy must reach the container: either run it on the same Docker network
as `localorcacloud` (as the Caddy snippet assumes), or publish the port to
the host's loopback only and proxy to `127.0.0.1:8080`:

```yaml
    ports:
      - "127.0.0.1:8080:8080"
```

Use `https://orca.example.com` (no trailing slash) for the three
`orca_*_url` settings. Do not publish port 8080 beyond the proxy: with
`LOC_TLS=off` tokens and presets cross the network unencrypted, and the
server logs a warning saying so.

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

Everything is in the volume: the database (`localorcacloud.db`, which also
holds the token signing secret) and the CA under `tls/`. Stop the container
and copy the volume:

```sh
docker compose stop
docker run --rm -v localorcacloud_loc_data:/data -v "$PWD":/backup alpine \
  tar czf /backup/loc-backup.tgz -C /data .
docker compose start
```

(The volume name is prefixed with your compose project name; check
`docker volume ls`.) Restoring the whole volume, CA included, means PCs do
not need to re-install the certificate. Alternatively, `sqlite3` can take a
consistent copy of the database while the server runs (it does not include
the CA). The image has no shell or `sqlite3`, so run it **on the host**
against the volume's directory (`docker volume inspect` shows it), for
example `sudo sqlite3 /var/lib/docker/volumes/localorcacloud_loc_data/_data/localorcacloud.db ".backup backup.db"`.

If you use a bind mount instead of the named volume, the directory must be
owned by the container user before the first start:
`sudo chown 65532:65532 ./data`.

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

**Maintainer note:** GHCR creates the package as private on the first CI
push. After the first successful run, set the package's visibility to
**Public** (GitHub, Packages, `localorcacloud`, Package settings, Change
visibility), otherwise `docker compose pull` fails for everyone else.

## Licence

TBD.

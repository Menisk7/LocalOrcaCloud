# LocalOrcaCloud

A self-hosted replacement for **Orca Cloud**. Run one small Docker container
on your own server and every OrcaSlicer signed in to it syncs its printer,
filament and process presets — nothing leaves your network.

And in the spirit of RAM-apocalypse, the server uses about 1.3MB when running :)

- Separate accounts for everyone in your household
- Same sign-in window and preset sync as Orca Cloud, inside OrcaSlicer itself
- An OrcaCloud tab that lists, shows, downloads and deletes your synced profiles
- Admin and user roles, with a management page for admins inside OrcaSlicer
- [GitHub plugins](docs/plugins.md) for OrcaSlicer, added once and synced to every PC, with update notices
- Optional [two-step verification](docs/two-step-verification.md) with any authenticator app (Support for passkeys planned for the future)
- One container, one small database file, HTTPS with its own certificate

Works with OrcaSlicer 2.5 and newer. Not affiliated with OrcaSlicer or Orca Cloud.

### The OrcaCloud tab in OrcaSlicer

![OrcaCloud tab, light mode](docs/images/cloud-profiles-light.png)

![OrcaCloud tab, dark mode](docs/images/cloud-profiles-dark.png)

### The sign-in window in OrcaSlicer

| Light | Dark |
|---|---|
| ![Sign in, light](docs/images/sign-in-light.png) | ![Sign in, dark](docs/images/sign-in-dark.png) |

### Signed in

OrcaSlicer shows your LocalOrcaCloud account like any Orca Cloud account:

![Signed in to LocalOrcaCloud in OrcaSlicer](docs/images/in-orcaslicer.png)

### GitHub plugins

Add OrcaSlicer plugins from GitHub repositories to your account once, and
they show up in OrcaSlicer's Plugins window on every PC, with update
notices. How-to: **[GitHub plugins](docs/plugins.md)**.

### Admins and two-step verification

Admins get a **Management** page in the OrcaCloud tab, and anyone can add a
6-digit code from an authenticator app to their sign-in. Screenshots and
how-to: **[Admins and two-step verification](docs/two-step-verification.md)**.

![Management page, dark mode](docs/images/management-dark.png)

---

## 1. Run the server

You need a machine with Docker (a NAS, a mini PC, a Raspberry Pi 4/5 …).
Pick one of the two ways to get it.

**Ready-made image** (quickest, nothing to build):

```sh
mkdir localorcacloud && cd localorcacloud
curl -fLO https://raw.githubusercontent.com/Menisk7/LocalOrcaCloud/main/deploy/compose.yaml
```

**Build it yourself:**

```sh
git clone https://github.com/Menisk7/LocalOrcaCloud.git
cd LocalOrcaCloud
```

Either way, open `compose.yaml` and set `LOC_HOSTNAMES` to the IP address
(and/or name) your PCs will use to reach this server, e.g. `"192.168.1.50"`.
Then:

```sh
docker compose up -d
docker compose logs localorcacloud
```

The log prints three things you need below: the **CA fingerprint**, the
certificate download link, and the three lines for `OrcaSlicer.conf`.

In the steps below, replace `SERVER` with your server's IP or name.

## 2. Trust the server's certificate (once per PC)

The server makes its own certificate authority (CA). Each PC has to trust it
once, otherwise OrcaSlicer's login window stays blank.

This CA can only vouch for servers on your own network (names like `nas.lan`,
addresses like `192.168.x.x`) and for the names in `LOC_HOSTNAMES` on the
server's first start. It can never vouch for other websites.

Download it from `http://SERVER:8080/ca.crt` and check its fingerprint matches
the one in the server log before installing. The commands below print it on
their second line (Windows shows it without the colons); only run the rest if
it matches.

**Windows** — PowerShell **as Administrator**:
```powershell
Invoke-WebRequest http://SERVER:8080/ca.crt -OutFile "$env:TEMP\loc-ca.crt"
certutil -dump "$env:TEMP\loc-ca.crt" | Select-String "Cert Hash\(sha256\)"
Import-Certificate -FilePath "$env:TEMP\loc-ca.crt" -CertStoreLocation Cert:\LocalMachine\Root
```
> Don't double-click-install with "Automatically select the store": Windows puts
> it in the wrong place and OrcaSlicer won't trust it.

**macOS** — Terminal:
```sh
curl -o /tmp/loc-ca.crt http://SERVER:8080/ca.crt
openssl x509 -in /tmp/loc-ca.crt -noout -fingerprint -sha256
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain /tmp/loc-ca.crt
sudo cp -n /etc/ssl/cert.pem /etc/ssl/cert.pem.bak
(echo; cat /tmp/loc-ca.crt) | sudo tee -a /etc/ssl/cert.pem > /dev/null
```
> macOS needs both places. The login window uses the keychain (the `security`
> line). The rest of OrcaSlicer only reads `/etc/ssl/cert.pem` (the last two
> lines). Afterwards quit OrcaSlicer with Cmd+Q and start it again. A macOS
> update can replace that file: if the login window works but you are not
> signed in afterwards, run the last two lines again.

**Linux** — Terminal:
```sh
curl -o /tmp/LocalOrcaCloud-CA.crt http://SERVER:8080/ca.crt
openssl x509 -in /tmp/LocalOrcaCloud-CA.crt -noout -fingerprint -sha256
# Ubuntu / Debian / Mint:
sudo cp /tmp/LocalOrcaCloud-CA.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates
# Fedora / Arch / openSUSE:
sudo trust anchor --store /tmp/LocalOrcaCloud-CA.crt
```

## 3. Point OrcaSlicer at your server (once per PC)

**Close OrcaSlicer completely first** — it rewrites its settings when it exits.
These commands add the server address to the `"app"` section of `OrcaSlicer.conf`.

**Windows** — PowerShell:
```powershell
$p="$env:APPDATA\OrcaSlicer\OrcaSlicer.conf"; $u='https://SERVER:8443'
$t=(Get-Content $p -Raw -Encoding UTF8) -replace '(?m)^\s*"orca_(api|auth|cloud)_url": "[^"]*",\r?\n','' -replace '(?m)^\s*"orca_pub_key": "[^"]*",\r?\n',''
$add="`"app`": {`n`t`"orca_api_url`": `"$u`",`n`t`"orca_auth_url`": `"$u`",`n`t`"orca_cloud_url`": `"$u`",`n`t`"orca_pub_key`": `"local`","
$t -replace '"app"\s*:\s*\{', $add | Set-Content $p -NoNewline -Encoding UTF8
```

**macOS and Linux** — Terminal:
```sh
export U=https://SERVER:8443
for C in "$HOME/Library/Application Support/OrcaSlicer/OrcaSlicer.conf" "$HOME/.config/OrcaSlicer/OrcaSlicer.conf" "$HOME"/.var/app/*/config/OrcaSlicer/OrcaSlicer.conf; do
  [ -f "$C" ] || continue; echo "Editing $C"
  perl -0pi -e 's/^\s*"orca_(api|auth|cloud)_url": "[^"]*",\n//mg; s/^\s*"orca_pub_key": "[^"]*",\n//mg; s/"app"\s*:\s*\{/"app": {\n\t"orca_api_url": "$ENV{U}",\n\t"orca_auth_url": "$ENV{U}",\n\t"orca_cloud_url": "$ENV{U}",\n\t"orca_pub_key": "local",/' "$C"
done
```

**Linux with the Flathub version** — the sandbox doesn't see the system
certificates, so also run this once:
```sh
APP=$(flatpak list --app --columns=application | grep -i orca | head -1); D=~/.var/app/$APP/config
cat $(ls /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt 2>/dev/null | head -1) /tmp/LocalOrcaCloud-CA.crt > "$D/localorcacloud-bundle.pem"
flatpak override --user --env=SSL_CERT_FILE="$D/localorcacloud-bundle.pem" "$APP"
```

> Start OrcaSlicer once before step 3 if it has never run, so the file exists.

## 4. Sign in

Start OrcaSlicer, click **Login**, then **Create account** (or **Sign in**).
Use the same account on every PC that should share presets.

With [single sign-on](docs/single-sign-on.md) configured, the window also
offers **Sign in with …**, which signs in through your identity provider.

How syncing behaves (this is OrcaSlicer's own schedule, same as Orca Cloud):
changes are **uploaded within a minute**, and other PCs **download them when
OrcaSlicer starts** or you sign in again.

---

## Settings

| Variable | Default | What it does |
|---|---|---|
| `LOC_HOSTNAMES` | container name, `localhost` | Names/IPs in the certificate — must include what your PCs use |
| `LOC_REGISTRATION` | `open` | Starting value for sign-ups; the `close-signup` / `open-signup` commands below override it |
| `LOC_TLS` | `internal` | `off` = plain HTTP, only if a reverse proxy in front does HTTPS |
| `LOC_CLIENT_IP_SOURCE` | `ConnectInfo` | Where the client address for the sign-in limits comes from. Behind a reverse proxy set the header it sends: `RightmostXForwardedFor` for Caddy or nginx (they put the client's address in `X-Forwarded-For`). `XRealIp` only if the proxy sets `X-Real-IP` itself (nginx does, Caddy does not: with Caddy a client can forge it). Nginx Proxy Manager trusts an `X-Real-IP` sent by any client on a private network (10.x, 172.16–31.x, 192.168.x), so with it a device on your own network can forge its address whichever value you pick. If the header is missing the server logs a warning and uses the proxy's address, so all users share one limit. **Every header source can be forged by anyone who reaches the server without going through the proxy** (`LeftmostXForwardedFor` and `Forwarded` always can), so only use one when the server is reachable only via the proxy. Other values are listed in [axum-client-ip](https://docs.rs/axum-client-ip/1.3/axum_client_ip/enum.ClientIpSource.html) |
| `LOC_PLUGINS` | `on` | `off` turns the [GitHub plugins](docs/plugins.md) feature off (blank = default) |
| `LOC_PLUGIN_CHECK_INTERVAL` | `24h` | How often plugins are checked for new versions, e.g. `90m`, `12h`, `1d` (at least `15m`; blank = default) |
| `LOC_GITHUB_TOKEN` | none | GitHub token (no permissions needed) that raises GitHub's request limit for plugin checks, see [plugins](docs/plugins.md#settings) |
| `LOC_PORT` | `8443` (`8080` with `LOC_TLS=off`) | Main port |
| `LOC_CA_PORT` | `8080` | Port that serves `ca.crt` |
| `LOC_OIDC_*`, `LOC_PUBLIC_URL`, `LOC_PASSWORD_LOGIN` | off | Single sign-on through an OpenID Connect provider, see [docs/single-sign-on.md](docs/single-sign-on.md) |

## Admin commands

Run these in the folder with `compose.yaml`.

**Sign-ups** — once everyone in your household has an account, close them:

```sh
docker compose exec localorcacloud /localorcacloud admin close-signup
docker compose exec localorcacloud /localorcacloud admin open-signup
docker compose exec localorcacloud /localorcacloud admin signup-status
```

This takes effect immediately (no restart) and stays that way after restarts.
Existing accounts keep working; the "Create account" tab just disappears.

**Accounts:**

```sh
docker compose exec localorcacloud /localorcacloud admin list-users
docker compose exec localorcacloud /localorcacloud admin reset-password <username>
docker compose exec localorcacloud /localorcacloud admin delete-user <username> --yes
docker compose exec localorcacloud /localorcacloud admin revoke-sessions <username>
```

`list-users` shows, for every account, the username, display name, id, role,
and `two-step on` or `two-step off`. `reset-password` prints a new random
password. `delete-user` removes the account and all its presets.
`revoke-sessions` signs the person out everywhere.

**Roles and two-step verification:**

```sh
docker compose exec localorcacloud /localorcacloud admin set-role <username> admin
docker compose exec localorcacloud /localorcacloud admin set-role <username> user
docker compose exec localorcacloud /localorcacloud admin disable-mfa <username>
```

`set-role` makes an account an admin or a normal user. `disable-mfa` turns
two-step verification off for someone who lost their phone. Both are explained
in [Admins and two-step verification](docs/two-step-verification.md).

## Backup

Everything (accounts, presets, certificates) lives in the `loc_data` volume.
Stop the container and copy the volume. Treat backups as private: presets can
contain things like your printer's API key, and the volume holds the key of
the CA your PCs trust.

The file `mfa.key` in the volume is the key for everyone's two-step codes. Back
it up together with the database.

If `mfa.key` is lost, the server makes a new key on its own at the next start.
The new key does not fit the old codes: people who have two-step cannot sign
in at all until you run this for each of them (`admin list-users` shows who
has two-step on):

```sh
docker compose exec localorcacloud /localorcacloud admin disable-mfa <username>
```

After that they sign in with only their password and set two-step up again.
An admin becomes a normal user by this command. Once they have set two-step up
again, make them admin again with `admin set-role <username> admin` (see
[Roles](docs/two-step-verification.md#roles)).

## Updating

Updating keeps your accounts, presets and settings. The commands for both ways
of installing, and how to see which version you are running, are on their own
page: **[Updating](docs/updating.md)**.

## Troubleshooting

**Start here:** [debug mode](docs/debug-mode.md) makes the log say in plain
words which PC has a problem, why, and how to fix it. No restart needed:

```sh
docker exec localorcacloud /localorcacloud debug 1
docker logs -f --tail 20 localorcacloud
```

- **Login window is blank** → the PC doesn't trust the certificate (step 2), or
  OrcaSlicer was still running. `docker compose logs` shows
  `TLS handshake failed: ... UnknownCA` or `CertificateUnknown` with that PC's
  address in that case.
- **macOS: the login window works, but you are not signed in afterwards** → the
  last two lines of the macOS commands in step 2 are missing (or a macOS update
  undid them). Run them again, quit OrcaSlicer with Cmd+Q and start it.
- **The log shows `TLS handshake failed: tls handshake eof peer=127.0.0.1` every
  30 seconds** → that is the container's own health check, not a problem. Only
  lines with one of your PCs' addresses matter.
- **OrcaSlicer on Windows closes right after you sign out and sign in again** →
  a bug in OrcaSlicer itself (seen in 2.5.2), not in the server. Start it again
  and it works. To avoid it, open the OrcaCloud tab once before signing out.
- **Login shows the normal orcaslicer.com page** → step 3 didn't apply. Close
  OrcaSlicer fully and run it again; the addresses must have no trailing `/`.
- **Server won't start: "CA may not sign a certificate for …"** → you added a
  name to `LOC_HOSTNAMES` that is not on your own network and was not there on
  the first start. Use a name the CA covers (see step 2), or
  [make a new CA](#make-a-new-ca).
- **Log says "this CA was made by an older version"** → everything still works.
  That older CA has no limits, so if its key leaked it could vouch for any
  website to your PCs. To get a limited one, [make a new CA](#make-a-new-ca).

### Make a new CA

This throws away the server's CA and creates a fresh one. Accounts and presets
are kept. Every PC then has to repeat step 2.

```sh
docker compose down
docker run --rm -v localorcacloud_loc_data:/data alpine rm /data/tls/ca.crt /data/tls/ca.key
docker compose up -d
```

`docker volume ls` shows the volume name if yours is different.

Then on every PC: repeat step 2 (with the Flathub version also the three
Flathub lines in step 3), start OrcaSlicer and check it syncs. On macOS, run
this before step 2 so the old CA leaves `/etc/ssl/cert.pem`:

```sh
sudo cp /etc/ssl/cert.pem.bak /etc/ssl/cert.pem
```

Once a PC syncs with the new CA, remove the old one from it.

**Windows** — PowerShell **as Administrator** (keeps only the newest):
```powershell
$c = Get-ChildItem Cert:\ -Recurse | Where-Object Subject -like '*LocalOrcaCloud Local CA*' | Sort-Object NotBefore
$c | Where-Object Thumbprint -ne $c[-1].Thumbprint | Remove-Item
```

**macOS** — the name in brackets is in the old CA's line of `security find-certificate -a -c "LocalOrcaCloud" /Library/Keychains/System.keychain | grep labl`:
```sh
sudo security delete-certificate -c "LocalOrcaCloud Local CA (OLD-ID)" /Library/Keychains/System.keychain
```

**Linux** — nothing to do on Ubuntu / Debian / Mint: step 2 overwrote the old
file.

## Automatic image builds

`.github/workflows/image.yml` runs the tests and then builds and publishes
multi-arch images (amd64 and arm64) to `ghcr.io/menisk7/localorcacloud`. A
release tag such as `v0.2.0` is published as `0.2.0` and `0.2`; every push to
`main` is published as `latest`. In a fork it publishes to your own account.

All iam asking is give it a star if you like it so other people can see the repo <3

## License

[Apache-2.0](LICENSE) — free to use, change and share. Keep the
[NOTICE](NOTICE) file (credit to Menisk7) when you redistribute it.

# LocalOrcaCloud

A self-hosted replacement for **Orca Cloud**. Run one small Docker container
on your own server and every OrcaSlicer signed in to it syncs its printer,
filament and process presets — nothing leaves your network.

And in the spirit of RAM-apocalypse, the server uses about 1.3MB when running :)

- Separate accounts for everyone in your household
- Same sign-in window and preset sync as Orca Cloud, inside OrcaSlicer itself
- An OrcaCloud tab that lists, shows, downloads and deletes your synced profiles
- Admin and user roles, with a management page for admins inside OrcaSlicer
- Optional two-step verification with any authenticator app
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

### Admins and two-step verification

Admins get a **Management** page in the OrcaCloud tab: open or close sign-ups,
see who has an account, and make admins, reset passwords, reset two-step
verification, sign people out or delete accounts. Nobody's presets are ever
shown there.

![Management page, dark mode](docs/images/management-dark.png)

![Management page, light mode](docs/images/management-light.png)

Account actions stay locked until the admin enters their password and a
6-digit code, for as long as they choose. Anyone can add the same code to their
own sign-in under Settings.

| Unlock | Set up two-step | Sign in with a code |
|---|---|---|
| ![Unlock account actions](docs/images/unlock-dark.png) | ![Scan the code to set up two-step verification](docs/images/two-step-setup-dark.png) | ![Sign-in window asking for the 6-digit code](docs/images/sign-in-code-dark.png) |

How to make the first admin and what to do about a lost phone:
[Admin commands](#admin-commands) and [Two-step verification](#two-step-verification).

---

## 1. Run the server

You need a machine with Docker (a NAS, a mini PC, a Raspberry Pi 4/5 …).

```sh
git clone https://github.com/Menisk7/LocalOrcaCloud.git
cd LocalOrcaCloud
```

Open `compose.yaml` and set `LOC_HOSTNAMES` to the IP address (and/or name)
your PCs will use to reach this server, e.g. `"192.168.1.50"`. Then:

```sh
docker compose up -d --build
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
| `LOC_PORT` | `8443` (`8080` with `LOC_TLS=off`) | Main port |
| `LOC_CA_PORT` | `8080` | Port that serves `ca.crt` |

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

### Roles

Every account has a role: **admin** or **user**. New accounts are users.

Admins get a **Management** page in the OrcaCloud tab (the shield icon in the
left rail, above Settings). It shows whether sign-ups are open and lists all
accounts: name, username, role, and whether two-step is on. It never shows
anything about anyone's presets.

An admin who resets someone's password could sign in as that person, so only
make admins of people your household trusts. Admins cannot see other people's
presets in any other way.

**Making the first admin.** The first admin can only be made from the command
line, and an account can only be an admin while it has
[two-step verification](#two-step-verification) turned on. In this order:

1. Create the account in OrcaSlicer as usual.
2. In the OrcaCloud tab open **Settings** and turn on two-step verification.
3. Run:

```sh
docker compose exec localorcacloud /localorcacloud admin set-role <username> admin
```

If two-step is not on yet, the command says so and changes nothing.

To turn an admin back into a normal user:

```sh
docker compose exec localorcacloud /localorcacloud admin set-role <username> user
```

Once the first admin exists, admins can make other admins on the Management
page.

### The Management page

Account actions are locked at first. To unlock them, enter your password and a
6-digit code, and choose how long the unlock lasts: 5 minutes, 10 minutes,
15 minutes or 8 hours. Press **Lock now** to lock again at any time. The unlock
only applies to the OrcaCloud tab on that PC.

These need the unlock:

- Opening or closing sign-ups
- Making someone an admin, or a normal user
- Resetting a password. The new random password is shown once to the admin,
  and that person is signed out everywhere.
- Resetting someone's two-step verification
- Deleting an account. You type the username to confirm. The account and all
  its presets are removed.

**Sign out everywhere** for a user does not need the unlock.

You cannot do these actions to your own account on this page. Change your own
password and two-step in **Settings**.

### Lost phone

If someone loses their phone, an admin can press **Reset two-step** for that
person on the Management page. Or run:

```sh
docker compose exec localorcacloud /localorcacloud admin disable-mfa <username>
```

The Management page refuses actions on your own account. So for your own
account, or when you are the only admin, only this command works.

If that account was an admin, it becomes a normal user until it sets up
two-step again and is made admin again. There are no recovery codes.

## Two-step verification

Two-step verification asks for a 6-digit code from your phone, after your
password, every time you sign in. It is optional for normal users, and
required for admins.

It works with any authenticator app that supports standard 6-digit time-based
codes (TOTP).

**Turn it on:**

1. In OrcaSlicer open the OrcaCloud tab, then **Settings**.
2. Under **Two-step verification** press **Set up**.
3. Enter your password.
4. Scan the QR code with your authenticator app, or type the key into it.
5. Enter the 6-digit code the app shows.

From then on OrcaSlicer's sign-in asks for the code after the password.

**Turn it off** in the same place, with your password and a code. Admins cannot
turn it off while they are admins.

**Wrong codes.** After 5 wrong codes in a row, codes are refused for 15
minutes. Each code works only once.

**Codes are always refused?** Only the current and the previous code are
accepted, so both clocks have to be right: the phone's as much as the
server's. Check the date and time on the phone and on the machine that runs
Docker.

**Lost your phone?** See [Lost phone](#lost-phone) above.

The secrets behind your codes are stored encrypted on the server. The key is
the file `mfa.key` in the data volume, next to the database. See
[Backup](#backup).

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
[Roles](#roles)).

## Troubleshooting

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
multi-arch images (amd64 and arm64) to GitHub Packages, on every push to `main`
and on `v*` tags. In a fork it publishes to your own account.

All iam asking is give it a star if you like it so other people can see the repo <3

## License

[Apache-2.0](LICENSE) — free to use, change and share. Keep the
[NOTICE](NOTICE) file (credit to Menisk7) when you redistribute it.

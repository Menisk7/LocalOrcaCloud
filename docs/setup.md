# Setup guide

[← Back to the README](../README.md)

Four steps: run the server, then on each PC trust its certificate, point
OrcaSlicer at it and sign in.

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

With [single sign-on](single-sign-on.md) configured, the window also
offers **Sign in with …**, which signs in through your identity provider.

How syncing behaves (this is OrcaSlicer's own schedule, same as Orca Cloud):
changes are **uploaded within a minute**, and other PCs **download them when
OrcaSlicer starts** or you sign in again.

## Automatic image builds

`.github/workflows/image.yml` runs the tests and then builds and publishes
multi-arch images (amd64 and arm64) to `ghcr.io/menisk7/localorcacloud`. A
release tag such as `v0.4.0` is published as `0.4.0` and `0.4`; every push to
`main` is published as `latest`. In a fork it publishes to your own account.

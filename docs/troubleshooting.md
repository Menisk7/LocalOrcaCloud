# Troubleshooting

[← Back to the README](../README.md)

"Step 2" and "step 3" below are the steps of the [setup guide](setup.md).

**Start here:** [debug mode](debug-mode.md) makes the log say in plain
words which PC has a problem, why, and how to fix it. No restart needed:

```sh
docker exec localorcacloud /localorcacloud debug 1
docker logs -f --tail 20 localorcacloud
```

- **Login window is blank** → the PC doesn't trust the certificate ([step 2](setup.md#2-trust-the-servers-certificate-once-per-pc)), or
  OrcaSlicer was still running. `docker compose logs` shows
  `TLS handshake failed: ... UnknownCA` or `CertificateUnknown` with that PC's
  address in that case.
- **macOS: the login window works, but you are not signed in afterwards** → the
  last two lines of the macOS commands in step 2 are missing (or a macOS update
  undid them). Run them again, quit OrcaSlicer with Cmd+Q and start it.
- **OrcaSlicer on Windows closes right after you sign out and sign in again** →
  a bug in OrcaSlicer itself (seen in 2.5.2), not in the server. Start it again
  and it works. To avoid it, open the OrcaCloud tab once before signing out.
- **Login shows the normal orcaslicer.com page** → step 3 didn't apply. Close
  OrcaSlicer fully and run it again; the addresses must have no trailing `/`.
- **Server won't start: "CA may not sign a certificate for …"** → you added a
  name to `LOC_HOSTNAMES` that is not on your own network and was not there on
  the first start. Use a name the CA covers (see step 2), or
  [make a new CA](troubleshooting.md#make-a-new-ca).
- **Log says "this CA was made by an older version"** → everything still works.
  That older CA has no limits, so if its key leaked it could vouch for any
  website to your PCs. To get a limited one, [make a new CA](troubleshooting.md#make-a-new-ca).

## Make a new CA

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

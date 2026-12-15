# Debug mode

[← Back to the README](../README.md)

Debug mode makes the server say in plain words what each PC does, what went
wrong and how to fix it. Use it when something works on one PC and not on
another, or works only halfway.

## Switching it on

The server keeps running and nobody is signed out:

```sh
docker exec localorcacloud /localorcacloud debug 1
docker logs -f --tail 20 localorcacloud
```

The log then shows **THE SERVER IS NOW RUNNING IN DEBUG MODE**, followed by the
certificate the PCs must trust. Now repeat on the PC what goes wrong and watch
the log.

| Command | What the log shows |
|---|---|
| `debug 1` | **Problems**: what failed, on which PC, the likely cause and the fix |
| `debug 2` | Also every **step**: signing in, syncing and installing plugins |
| `debug 3` | Also **everything else**: each request with its details and how long it took |
| `debug off` | Debug mode off |
| `debug` | Only says which level is on |

Restarting the server switches debug mode off.

## Example

A PC whose OrcaSlicer does not trust the certificate, while its sign-in window
does:

```text
[192.0.2.30] opened the sign-in window
[192.0.2.30] PROBLEM: OrcaSlicer itself does not trust this server's certificate, although its sign-in window does. Signing in starts to work, but then syncing fails
[192.0.2.30]   Fix: OrcaSlicer reads another list of trusted certificates than the window. macOS: ca.crt must also be in /etc/ssl/cert.pem (a macOS update can undo that). ...
```

Each line starts with the PC's address, and the account once the server knows
it. A problem that keeps coming back is explained once and then only counted.

## What the server cannot see

- **Whether a PC has an old certificate or none.** Both look the same from the
  server. Compare the certificate on the PC with the name and SHA-256 in the
  log.
- **An IP address missing from `LOC_HOSTNAMES`.** PCs do not tell the server
  which address they used, only which name. If a PC trusts the right
  certificate and nothing from it shows up in the log, check `LOC_HOSTNAMES`.
- **Plugin downloads from GitHub.** OrcaSlicer fetches release files directly
  from GitHub. The log shows that the PC got the link, not whether the download
  worked.
- **Which PC it was, if they share one address**, for example behind a reverse
  proxy without `LOC_CLIENT_IP_SOURCE`.

## Privacy

Passwords, tokens and sign-in codes are never printed, at any level. Addresses
of PCs, usernames, names of presets and names of plugins are, so look through
the log before you post it somewhere.

# LocalOrcaCloud

**Your own Orca Cloud, on your own server.** OrcaSlicer syncs its printer,
filament and process presets to it, and nothing leaves your network.

And in the spirit of RAM-apocalypse, the server uses about 1.3MB when running :)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/cloud-profiles-dark.png">
  <img alt="The OrcaCloud tab in OrcaSlicer" src="docs/images/cloud-profiles-light.png">
</picture>

## What you get

- **Preset sync** with the same sign-in window as Orca Cloud, inside OrcaSlicer
- **An account for everyone** in your household, with admin and user roles
- **An OrcaCloud tab** to browse, download and delete your synced profiles
- **[GitHub plugins](docs/plugins.md)**: add once, show up on every PC, with update notices
- **[Two-step verification](docs/two-step-verification.md)** with any authenticator app
- **[Passkeys](docs/passkeys.md)**: sign in with a fingerprint, a PIN or a security key, if you turn them on
- **[Single sign-on](docs/single-sign-on.md)** through your own OpenID Connect provider
- **[Debug mode](docs/debug-mode.md)**: the log explains problems in plain words
- One small container, one database file, HTTPS with its own certificate

Works with OrcaSlicer 2.5 and newer. Not affiliated with OrcaSlicer or Orca Cloud.

## Quick start

1. **Run the server** on any machine with Docker:
   ```sh
   mkdir localorcacloud && cd localorcacloud
   curl -fLO https://raw.githubusercontent.com/Menisk7/LocalOrcaCloud/main/deploy/compose.yaml
   ```
   Set `LOC_HOSTNAMES` in `compose.yaml` to your server's IP, then run
   `docker compose up -d`.
2. **Trust its certificate** on each PC.
3. **Point OrcaSlicer at the server** on each PC.
4. **Sign in** in OrcaSlicer and create your account.

Steps 2 and 3 are one copy-paste each, for Windows, macOS and Linux:
**[Setup guide →](docs/setup.md)**

## Screenshots

<table>
  <tr>
    <td width="40%"><img alt="Sign-in window" src="docs/images/sign-in-dark.png"></td>
    <td><img alt="Management page for admins" src="docs/images/management-dark.png"></td>
  </tr>
  <tr>
    <td align="center">Sign-in window</td>
    <td align="center">Management page for admins</td>
  </tr>
</table>

## Documentation

| Guide | What's in it |
|---|---|
| 🚀 [Setup guide](docs/setup.md) | Install the server, trust the certificate, connect OrcaSlicer |
| ⚙️ [Settings](docs/settings.md) | Every `LOC_` setting, and running behind a reverse proxy |
| 👥 [Admin commands and backup](docs/admin.md) | Sign-ups, accounts, roles, backups |
| 🔐 [Admins and two-step verification](docs/two-step-verification.md) | Roles, the Management page, a lost phone |
| 🗝️ [Passkeys](docs/passkeys.md) | Sign in with a passkey: the name and HTTPS you need, adding, losing a device |
| 🔑 [Single sign-on](docs/single-sign-on.md) | Sign in through Kanidm, Authentik, Keycloak, Authelia … |
| 🧩 [GitHub plugins](docs/plugins.md) | Plugins from GitHub, versions, updates |
| ⬆️ [Updating](docs/updating.md) | New versions, image tags |
| 🩺 [Troubleshooting](docs/troubleshooting.md) | Blank login window, certificate problems, making a new CA |
| 🐞 [Debug mode](docs/debug-mode.md) | Let the log explain what went wrong |

All iam asking is give it a star if you like it so other people can see the repo <3

## License

[Apache-2.0](LICENSE) — free to use, change and share. Keep the
[NOTICE](NOTICE) file (credit to Menisk7) when you redistribute it.

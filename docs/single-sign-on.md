# Single sign-on

[← Back to the README](../README.md)

LocalOrcaCloud can let people sign in through an OpenID Connect provider such
as Kanidm, Authentik, Keycloak or Authelia. It is off unless configured, and
password sign-in keeps working next to it.

## How signing in works

The sign-in window in OrcaSlicer shows a **Sign in with …** button. It opens
your provider's sign-in page in your normal browser, so passkeys and password
managers work. After you sign in there, the browser hands the result back to
OrcaSlicer and the sign-in window closes.

The browser has to run on the same PC as OrcaSlicer, because OrcaSlicer
receives the result on a local port.

## Accounts

The first sign-in of a provider account creates a new LocalOrcaCloud account
for it. Its username is the one the provider suggests, with a random suffix
added when that name is taken. Every later sign-in of the same provider
account lands in that account, even after a rename at the provider.

An existing password account is never taken over by a provider account with the
same name. The provider decides who may sign in, so `LOC_REGISTRATION` and
`close-signup` do not apply to these accounts. Deleting an account does not
keep its provider account out, so remove people at the provider.

Signing in through the provider skips LocalOrcaCloud's own two-step
verification, so set up passkeys or two-step verification at the provider.

Accounts created this way have a random password nobody knows. These ask for
that password:

- changing the password
- turning two-step verification on or off
- adding or removing a [passkey](passkeys.md)
- unlocking the Management page, unless you use a passkey

If someone needs one of them, set a new password with `reset-password` (see
[admin commands](admin.md#accounts)).

## Set up the provider

Create an OAuth2 / OpenID Connect client with

- the redirect URL `https://<your server>/orcaslicer-login/oidc/callback`
- the scopes `openid` and `profile`
- a client secret (a confidential client)

The server has to reach the provider, and both your browser and the provider's
redirect have to reach the server's public URL.

For Kanidm, for example, this sets up the client.

```sh
kanidm system oauth2 create orcacloud "OrcaSlicer Cloud" https://orca.example.org
kanidm system oauth2 add-redirect-url orcacloud https://orca.example.org/orcaslicer-login/oidc/callback
kanidm system oauth2 update-scope-map orcacloud orcacloud_users openid profile
kanidm system oauth2 prefer-short-username orcacloud
kanidm system oauth2 show-basic-secret orcacloud
```

The issuer is then `https://<kanidm>/oauth2/openid/orcacloud`.

## Settings

| Variable | What it does |
|---|---|
| `LOC_OIDC_ISSUER` | The provider's issuer URL. Setting it turns single sign-on on |
| `LOC_OIDC_CLIENT_ID` | The client ID |
| `LOC_OIDC_CLIENT_SECRET` | The client secret, or use `LOC_OIDC_CLIENT_SECRET_FILE` |
| `LOC_OIDC_CLIENT_SECRET_FILE` | A file holding the client secret |
| `LOC_PUBLIC_URL` | The URL OrcaSlicer uses for this server, e.g. `https://orca.example.org`. [Passkeys](passkeys.md) use the same setting |
| `LOC_OIDC_NAME` | The name on the sign-in button. Default `single sign-on` |
| `LOC_PASSWORD_LOGIN` | `off` hides password sign-in and sign-up. Default `on`. Only allowed with single sign-on |

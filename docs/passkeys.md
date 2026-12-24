# Passkeys

[← Back to the README](../README.md)

A passkey lets you sign in to OrcaSlicer with your fingerprint, a PIN or a
security key, instead of typing your password and a code. Admins can also
[unlock the Management page](#unlock-the-management-page) with it. It is optional and
off until you turn it on. Passwords keep working next to it.

## Built-in passkeys or your identity provider?

There are two ways to sign in with a passkey. You need only one, and both can
be on at once.

| | Built-in passkeys (this page) | [Single sign-on](single-sign-on.md) with a provider such as Kanidm |
|---|---|---|
| Good for | A server without a login service of its own | People who already run one |
| Button | **Sign in with a passkey** | **Sign in with** the provider's name |
| Who checks the passkey | LocalOrcaCloud | The provider |
| What to set up | `LOC_PASSKEYS` and `LOC_PUBLIC_URL` | A client at the provider and the `LOC_OIDC_` settings |

- A passkey belongs to one address. A passkey of the provider does not work
  with **Sign in with a passkey**, and the other way round.
- Whether your provider offers passkeys depends on the provider.
- Accounts created by single sign-on do not need a built-in passkey. To add
  one anyway, for example to unlock the Management page, an admin has to reset
  the account's password first.
- A server with `LOC_PASSWORD_LOGIN=off` cannot turn built-in passkeys on, so
  that the provider alone decides who gets in.

## How signing in works

The sign-in window in OrcaSlicer shows a **Sign in with a passkey** button. It
opens a page of your server in your normal browser, where the browser (or your
password manager, phone or security key) asks you to confirm. Then the browser
hands the result back to OrcaSlicer and the sign-in window closes.

The browser has to run on the same PC as OrcaSlicer, because OrcaSlicer
receives the result on a local port.

A passkey replaces the password and the 6-digit code at sign-in. Admins still
need [two-step verification](two-step-verification.md) turned on. Signing in
with a passkey does not unlock the Management page; that is a step of its own.

## What you need

Passkeys only work with a **name**, never an IP address, and with an `https://`
page the browser trusts. You need neither a reverse proxy nor a public domain:
a line like `192.0.2.10 orca.home.arpa` in the hosts file of each PC is enough
for the name.

- **A name for the server**, like `orca.example.org` or `orca.home.arpa`. Both
  are a safe choice. A name that is itself a public suffix (like `home.arpa`
  or `duckdns.org`), or a single word without a dot, may be refused by
  browsers or password managers.
- **Every PC finds the name**, through your router's DNS or the PC's hosts
  file.
- **The browser trusts the certificate.** With the server's own certificate,
  that means [installing its CA](setup.md#2-trust-the-servers-certificate-once-per-pc)
  on the PC, as for OrcaSlicer. Some browsers and password managers keep their
  own trust settings and may not use the PC's: Firefox has its own certificate
  settings. With a reverse proxy, the proxy's certificate is used.
- **The name in `LOC_HOSTNAMES`**, when the server makes its own certificate,
  so the certificate is made for it. The server's CA only vouches for names on
  your own network (like `orca.home.arpa`) and for the names that were in
  `LOC_HOSTNAMES` on the first start. For any other name, like
  `orca.example.org`, you may have to
  [make a new CA](troubleshooting.md#make-a-new-ca).

OrcaSlicer itself can keep using the address it uses now, for example the IP
address of the same server. Only the passkey pages need the name.

## Settings

| Variable | What it does |
|---|---|
| `LOC_PASSKEYS` | `on` turns passkeys on. Default `off` |
| `LOC_PUBLIC_URL` | The full address you open in the browser, like `https://orca.example.org:8443`. Only `https://`, the name and the port: no IP address, no path |

Passkeys do not work together with `LOC_PASSWORD_LOGIN=off`. If a value is
wrong, the server does not start, and the log says what to fix. With
[single sign-on](single-sign-on.md) too, both use the same `LOC_PUBLIC_URL`.

```yaml
    environment:
      LOC_HOSTNAMES: "192.0.2.10,orca.example.org"
      LOC_PASSKEYS: "on"
      LOC_PUBLIC_URL: "https://orca.example.org:8443"
```

Run `docker compose up -d` again. Without a proxy, the address ends in the
port of the server (`8443` unless you changed `LOC_PORT`).

**Behind a reverse proxy**, `LOC_PUBLIC_URL` is the address of the proxy, and
the proxy has to pass on everything under `/passkey/` and leave the `Origin`
header as the browser sent it. See also
[Behind a reverse proxy](settings.md#behind-a-reverse-proxy).

## Add a passkey

1. In OrcaSlicer open the OrcaCloud tab, then **Settings**.
2. Under **Passkeys** press **Add a passkey**.
3. Enter your password, and the 6-digit code if you use two-step verification.
4. Copy the link that appears. It works once, for 10 minutes. A newer link
   replaces the older one, and turning two-step verification on or off voids
   it.
5. Open the link in a browser on any device that reaches the server, give the
   passkey a name and confirm.

The link has to be opened at the address in `LOC_PUBLIC_URL`. If the browser
cancels the prompt, try again with the same link. After it works, the link is
used up.

Each account can have up to 20 passkeys. Remove one in the same place with
**Remove**; that also asks for your password.

## Unlock the Management page

Admins who have a passkey can use it instead of their password and code:

1. On the [Management page](two-step-verification.md#the-management-page)
   press **Unlock** and choose for how long.
2. Press **Use a passkey**. Your browser opens a page of your server. If it
   does not, press **Open in browser**, or copy the link into your browser.
3. The page says which account it unlocks and for how long. Press **Unlock
   with a passkey** and confirm.

The Management page then unlocks by itself. The link works once, for 5
minutes, and only for the OrcaCloud tab it was made in. **Lock now** and
signing out void it too. Only confirm it if you just pressed Unlock yourself.

![Unlock account actions with a passkey](images/unlock-passkey-dark.png)

**Use a passkey** is not there? A passkey added before two-step verification
was turned on signs you in, but does not unlock. Remove it and add it again.

Before you make an account an admin, its owner should check the list of
passkeys in **Settings** and remove any they do not know.

Your password and code keep working there.

## Which passkeys work

Anything that can hold a passkey and check that it is you: your computer or
phone, a password manager that supports passkeys, or a security key.

- **User verification is required.** A security key needs a PIN or a
  fingerprint set up first.
- **Older U2F-only security keys do not work.** The key has to support
  FIDO2.

## Lost a device

Sign in with another passkey or with your password, then remove the passkey
of the lost device in **Settings**. A passkey cannot be used without the
fingerprint or PIN of its owner, but remove it anyway.

## Passwords and passkeys

- **Changing your own password** keeps your passkeys.
- **Resetting a password**, on the Management page or with
  `admin reset-password`, removes that account's passkeys. They add new ones
  afterwards.
- **If someone else knew your password**, also check the list of passkeys in
  **Settings** and remove any you do not know.
- **Accounts created by [single sign-on](single-sign-on.md)** have a random
  password nobody knows, so an admin has to reset it before they can add a
  passkey.

## Changing the name later

A passkey belongs to the name in `LOC_PUBLIC_URL`. If you change that name,
all existing passkeys stop working and everyone has to add them again. Until
then, the password works as before.

## Turning it off

Remove `LOC_PASSKEYS`, or set it to `off`, and run `docker compose up -d`. The
button and the pages disappear. The passkeys stay stored and work again when
you turn it back on with the same name.

## If it does not work

- **"Cancelled, or it took too long"**, and the browser never asked you
  anything: it may not trust the server's certificate. See
  [What you need](#what-you-need).
- **"This browser does not accept passkeys at this address"**: the name may be
  one that browsers refuse. See [What you need](#what-you-need) for names that
  work.
- **"Open this page at ..."**: you used another address than `LOC_PUBLIC_URL`.
  Open the page at the address it shows.
- **"The passkey was not accepted"** with a security key: the key needs a PIN
  or fingerprint set up first. See [Which passkeys work](#which-passkeys-work).

## Updating

Passkeys are off by default. Updating changes nothing until you turn them on.

If you go back to an older version, a password reset made there does not
remove passkeys, because that version does not know them. After updating
again, check the list of passkeys.

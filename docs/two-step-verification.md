# Admins and two-step verification

[← Back to the README](../README.md)

Two-step verification asks for a 6-digit code from your phone, after your
password, every time you sign in. It is optional for normal users, and
required for admins.

It works with any authenticator app that supports standard 6-digit time-based
codes (TOTP).

| Set it up | Sign in with a code |
|---|---|
| ![Scan the code to set up two-step verification](images/two-step-setup-dark.png) | ![Sign-in window asking for the 6-digit code](images/sign-in-code-dark.png) |

## Turn it on

1. In OrcaSlicer open the OrcaCloud tab, then **Settings**.
2. Under **Two-step verification** press **Set up**.
3. Enter your password.
4. Scan the QR code with your authenticator app, or type the key into it.
5. Enter the 6-digit code the app shows.

From then on OrcaSlicer's sign-in asks for the code after the password.

## Turn it off

In the same place, with your password and a code. Admins cannot turn it off
while they are admins.

## Wrong codes

After 5 wrong codes in a row, codes are refused for 15 minutes. Each code
works only once.

**Codes are always refused?** Only the current and the previous code are
accepted, so both clocks have to be right: the phone's as much as the
server's. Check the date and time on the phone and on the machine that runs
Docker.

## Passkeys

If the server has [passkeys](passkeys.md) turned on, the sign-in window also
has **Sign in with a passkey**. A passkey takes the place of the password and
the code, so no code is asked. Admins can also unlock the Management page with
a passkey, but still need two-step verification turned on. A passkey added
before two-step was turned on signs in but does not unlock: remove it and add
it again.

## Signing out

**Sign out** in the OrcaCloud tab also signs OrcaSlicer on that PC out.
OrcaSlicer then shows "Login information expired. Please login again." That
message is normal here. Other PCs stay signed in.

If you press Sign out within about 30 seconds of starting OrcaSlicer, the
message can take up to a minute to appear. This is not a bug: OrcaSlicer
ignores a refused sign-in for a short while after it starts.

## Roles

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
two-step verification turned on (see [Turn it on](#turn-it-on)). In this order:

1. Create the account in OrcaSlicer as usual.
2. In the OrcaCloud tab open **Settings** and turn on two-step verification.
   If there is a list of passkeys, check it and remove any you do not know.
3. Run, in the folder with `compose.yaml`:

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

## The Management page

Account actions are locked at first. To unlock them, choose how long the unlock
lasts (5 minutes, 10 minutes, 15 minutes or 8 hours), then enter your password
and a 6-digit code, or
[use a passkey](passkeys.md#unlock-the-management-page) if you have one. Press
**Lock now** to lock again at any time. The unlock only applies to the
OrcaCloud tab on that PC.

These need the unlock:

- Opening or closing sign-ups
- Making someone an admin, or a normal user
- Resetting a password. The new random password is shown once to the admin,
  and that person is signed out everywhere. Their [passkeys](passkeys.md) are
  removed too.
- Resetting someone's two-step verification
- Deleting an account. You type the username to confirm. The account and all
  its presets are removed.

**Sign out everywhere** for a user does not need the unlock.

You cannot do these actions to your own account on this page. Change your own
password and two-step in **Settings**.

![Unlock account actions](images/unlock-dark.png)

![Management page, dark mode](images/management-dark.png)

![Management page, light mode](images/management-light.png)

## Lost phone

If someone loses their phone, an admin can press **Reset two-step** for that
person on the Management page. Or run:

```sh
docker compose exec localorcacloud /localorcacloud admin disable-mfa <username>
```

The Management page refuses actions on your own account. So for your own
account, or when you are the only admin, only this command works.

If that account was an admin, it becomes a normal user until it sets up
two-step again and is made admin again. There are no recovery codes.

## Where the secrets are kept

The secrets behind your codes are stored encrypted on the server. The key is
the file `mfa.key` in the data volume, next to the database. Back it up
together with the database: see [Backup](admin.md#backup).

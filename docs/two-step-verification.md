# Two-step verification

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

## Signing out

**Sign out** in the OrcaCloud tab also signs OrcaSlicer on that PC out.
OrcaSlicer then shows "Login information expired. Please login again." That
message is normal here. Other PCs stay signed in.

If you press Sign out within about 30 seconds of starting OrcaSlicer, the
message can take up to a minute to appear. This is not a bug: OrcaSlicer
ignores a refused sign-in for a short while after it starts.

## Admins

An account can only be an admin while it has two-step verification turned on.
Admins also enter a code to unlock account actions on the Management page, for
5 minutes, 10 minutes, 15 minutes or 8 hours.

![Unlock account actions](images/unlock-dark.png)

Once unlocked, the Management page shows who has two-step on, and lets an
admin reset it for someone else:

![Management page, dark mode](images/management-dark.png)

![Management page, light mode](images/management-light.png)

See [Roles](../README.md#roles) for how to make the first admin.

## Lost phone

An admin can press **Reset two-step** for that person on the Management page.
Or run this in the folder with `compose.yaml`:

```sh
docker compose exec localorcacloud /localorcacloud admin disable-mfa <username>
```

The Management page refuses actions on your own account. So for your own
account, or when you are the only admin, only this command works.

After that the person signs in with only their password and can set two-step
up again. If the account was an admin, it becomes a normal user until it has
two-step again and is made admin again. There are no recovery codes.

## Where the secrets are kept

The secrets behind your codes are stored encrypted on the server. The key is
the file `mfa.key` in the data volume, next to the database. Back it up
together with the database: see [Backup](../README.md#backup).

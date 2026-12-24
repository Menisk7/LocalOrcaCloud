# Admin commands and backup

[← Back to the README](../README.md)

Run these in the folder with `compose.yaml`.

## Sign-ups

Once everyone in your household has an account, close them:

```sh
docker compose exec localorcacloud /localorcacloud admin close-signup
docker compose exec localorcacloud /localorcacloud admin open-signup
docker compose exec localorcacloud /localorcacloud admin signup-status
```

This takes effect immediately (no restart) and stays that way after restarts.
Existing accounts keep working; the "Create account" tab just disappears.

## Accounts

```sh
docker compose exec localorcacloud /localorcacloud admin list-users
docker compose exec localorcacloud /localorcacloud admin reset-password <username>
docker compose exec localorcacloud /localorcacloud admin delete-user <username> --yes
docker compose exec localorcacloud /localorcacloud admin revoke-sessions <username>
```

`list-users` shows, for every account, the username, display name, id, role,
and `two-step on` or `two-step off`. `reset-password` prints a new random
password. `delete-user` removes the account and all its presets.
`revoke-sessions` signs the person out everywhere. `reset-password` also
removes the account's [passkeys](passkeys.md).

## Roles and two-step verification

```sh
docker compose exec localorcacloud /localorcacloud admin set-role <username> admin
docker compose exec localorcacloud /localorcacloud admin set-role <username> user
docker compose exec localorcacloud /localorcacloud admin disable-mfa <username>
```

`set-role` makes an account an admin or a normal user. `disable-mfa` turns
two-step verification off for someone who lost their phone. Both are explained
in [Admins and two-step verification](two-step-verification.md).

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
[Roles](two-step-verification.md#roles)).

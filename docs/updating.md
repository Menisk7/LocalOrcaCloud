# Updating

New versions are listed on the
[Releases page](https://github.com/Menisk7/LocalOrcaCloud/releases), with what
changed in each. To be told about new ones, open the repository page and choose
**Watch → Custom → Releases**.

Updating keeps your accounts, presets and settings. Nobody has to create their
account again. Making a [backup](../README.md#backup) first is still a good
habit.

## Update the server

Run this in the folder with `compose.yaml`.

If you use the ready-made image:

```sh
docker compose pull && docker compose up -d
```

If you built it yourself:

```sh
git pull && docker compose up -d --build
```

## Which version am I running?

Look at the bottom of **Settings** in the OrcaCloud tab, or run:

```sh
docker compose exec localorcacloud /localorcacloud --version
```

## Image tags

The ready-made `compose.yaml` asks for `ghcr.io/menisk7/localorcacloud:0.2`.
To use a different tag, change that line.

| Tag | What you get |
|---|---|
| `0.2` | The newest release in the 0.2 series. Each update brings its fixes. To move to a newer series, change the number. |
| `0.2.0` | Exactly that release. It never changes. |
| `latest` | The current state of `main`. It can contain changes that are not in a release yet. |

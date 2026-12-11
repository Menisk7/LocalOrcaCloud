# GitHub plugins

[← Back to the README](../README.md)

OrcaSlicer plugins are Python add-ons that live in GitHub repositories. With
LocalOrcaCloud you add a repository once, on the **Plugins**
page of the OrcaCloud tab, and the plugin then shows up in OrcaSlicer's own
Plugins window on every PC signed in to your account. The server also checks
GitHub for new versions, so you hear about updates without visiting each
repository.

## Add a plugin

1. In OrcaSlicer open the OrcaCloud tab, then **Plugins** (the puzzle-piece
   icon in the left rail).
2. Type the repository in the **Add a plugin** box and press **Add**. All
   of these work:
   - `owner/repo`
   - `https://github.com/owner/repo`
   - `github.com/owner/repo`
   - an address ending in `.git`
3. The first time, a window reminds you that a plugin is code that runs on
   your PC (see [Safety](#safety)). Confirm it.

Only public repositories can be added (see
[`LOC_GITHUB_TOKEN`](#settings) for the rate limit). One account can follow
up to 50 plugins.

The card then shows the plugin's name, whether it is a **Release** or **Built
from source** plugin, the latest version, and when it was last checked.

## Turn it on in OrcaSlicer

Adding a plugin does not install it. On each PC:

1. In OrcaSlicer open the **Plugins** window.
2. Press **Refresh**. The plugin appears in the list.
3. Switch it on. OrcaSlicer downloads and loads it.

Removing a plugin from the Plugins page takes it off your account's list. On
the PCs, OrcaSlicer marks it as orphaned after the next Refresh; remove it
there too if you no longer want it. If you unsubscribe from a plugin in
OrcaSlicer, it disappears from the Plugins page.

## Updates

The server looks at every plugin once a day by default (see
[`LOC_PLUGIN_CHECK_INTERVAL`](#settings)). You can also press **Check now** on
a card; that works at most once a minute per plugin.

When a newer version is found you see it in three places:

- **On the Plugins page:** an "Update available" tag on the card, and a pill
  beside the page title (for example "1 update available"). The count is for
  the whole account, so it is the same on every PC.
- **In OrcaSlicer 2.5.2 and 2.5.3:** an **Update** badge in the Plugins window
  after OrcaSlicer starts.
- **In newer OrcaSlicer:** a popup, "Updates are available for your OrcaCloud
  plugins", when it starts.

Press **Update** in OrcaSlicer to install the new version. The pill goes away
once the Plugins page is reloaded.

## Release plugins and built-from-source plugins

The server decides how to handle a repository on its own:

- **Release:** the repository's latest GitHub release (not a draft or
  pre-release) has a `.whl` or `.py` file attached. If there are several
  files, the one for your PC's system and processor is chosen (for example
  `linux x86_64`); a file that fits every system, such as a `py3-none-any`
  wheel, is the fallback. Your PC downloads the file from GitHub
  (`github.com` and `objects.githubusercontent.com`), not from your server.
- **Built from source:** there is no such release, but the default branch has
  a `pyproject.toml`. The server downloads the source from GitHub, builds a
  wheel from it, and serves that wheel to your PCs.

A repository with neither is refused with a message saying so.

A built-from-source plugin is **updated only when the version number in
`pyproject.toml` changes**. New commits on their own are not picked up, so ask
the plugin's author to raise the version when they want people to update.

To be built from source, a plugin must:

- be pure Python (no compiled parts),
- have a `pyproject.toml` with a `[project]` section that has a `name` and a
  fixed `version` (not `dynamic`),
- have a package folder, with an `__init__.py`, named like the project (or
  listed under `[tool.setuptools] packages`; automatic package discovery is
  not supported),
- have a source download smaller than 50 MB.

Anything else needs the author to publish a release with a wheel.

## Moving from a hand-installed copy

If you installed the same plugin by hand, delete that copy in OrcaSlicer's
Plugins window before turning on the one from your account. Two copies of one
plugin get in each other's way.

## Safety

A plugin is code that runs on your PC with your rights, the same as any
program you install. Future versions come from the repository's owner, and
the server installs them without anyone reading them first. Only add plugins
from people you trust, and remove a plugin if its repository changes hands.

## Settings

Set these under `environment:` in `compose.yaml` (see
[Settings](../README.md#settings) in the README).

| Variable | Default | What it does |
|---|---|---|
| `LOC_PLUGINS` | `on` | `off` turns the feature off: the Plugins page then says plugins are turned off, and the server makes no calls to GitHub |
| `LOC_PLUGIN_CHECK_INTERVAL` | `24h` | How often every plugin is checked for a new version. Write it as minutes, hours or days: `90m`, `12h`, `1d`. The shortest allowed is `15m`; the server refuses to start with anything shorter |
| `LOC_GITHUB_TOKEN` | none | A GitHub access token. Without one GitHub lets a server make only 60 requests an hour, which a few plugins can use up. A [fine-grained personal access token](https://github.com/settings/personal-access-tokens/new) with **no permissions** is enough for public repositories, and raises the limit to 5,000 an hour |

## What the server must reach

The server needs outbound HTTPS (port 443) to `api.github.com`,
`codeload.github.com` and `github.com`. If your network blocks outgoing
traffic, allow those three.

Each PC needs to reach `github.com` and `objects.githubusercontent.com`, to
download release files.

## Behind a reverse proxy

Built-from-source plugins are handed to OrcaSlicer as a download address on
your server, and the server builds that address from the request. So the
proxy must:

- pass the original `Host` header (in nginx: `proxy_set_header Host $host;`;
  Caddy does this by default), and
- if `LOC_CLIENT_IP_SOURCE` is set to a proxy mode, send `X-Forwarded-Proto`
  with `https`.

Otherwise the plugin download fails because the address is wrong.

## Troubleshooting

**"GitHub's request limit was reached"** Add a
[`LOC_GITHUB_TOKEN`](#settings), or wait until the time shown on the card.

**"GitHub could not be reached"** The server cannot make outbound HTTPS to
GitHub. Check [what the server must reach](#what-the-server-must-reach).

**The plugin does not appear in OrcaSlicer** Press **Refresh** in the
Plugins window. If the card says "Not installed yet", that is expected until
you switch the plugin on.

**An update does not show for a built-from-source plugin** Its version in
`pyproject.toml` has not changed.

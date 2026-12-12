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
   - an address ending in `.git`, or one copied from the browser with
     `#readme` or `?tab=…` at the end
3. The first time, a window reminds you that a plugin is code that runs on
   your PC (see [Safety](#safety)). Confirm it.
4. If the plugin publishes releases, a window lists its versions. Keep
   **Newest** or pick one, and tick **Include pre-releases** to see test
   versions too (see [Choose a version](#choose-a-version-and-pre-releases)).
   Press **Add plugin**.

Only public repositories can be added. One account can have up to 50 plugins,
and can add only so many new ones an hour (see
[GitHub's request limit](#githubs-request-limit)).

The card then shows the plugin's name, whether it is a **Release** or **Built
from source** plugin, the latest version, and when GitHub was last checked.

## Choose a version and pre-releases

For a plugin that publishes releases, the version window opens when you add
it, and again from the **Version** button on its card. It lists the 30 newest
releases that have a file OrcaSlicer can install. Pre-releases (versions the
author marked as test versions) are only listed with **Include pre-releases**
ticked.

- **Newest** (the default) gives your PCs the newest version, and every update
  after it.
- **A picked version** stays on your PCs until the author publishes a version
  newer than the newest one at the moment you picked. From then on the plugin
  follows the newest again, and the usual update notice appears. To go back to
  an older version later, pick it again.
- **Include pre-releases** also counts pre-releases as updates. Picking a
  pre-release turns it on. A plugin that only publishes pre-releases takes
  them on its own.

The choice belongs to your account: it applies to all your PCs and does not
change what other accounts get. The card shows a **Pre-releases** tag, and
**Version … (picked)** while a picked version is in use. OrcaSlicer's own
release notes list the versions your account takes.

Built-from-source plugins have no list of versions: they always follow the
`version` in `pyproject.toml`.

## Turn it on in OrcaSlicer

Adding a plugin does not install it. On each PC:

1. In OrcaSlicer open the **Plugins** window.
2. Press **Refresh**. The plugin appears in the list.
3. Switch it on. OrcaSlicer downloads and loads it, and installs the Python
   packages it needs.

OrcaSlicer may ask for permissions when a plugin starts. That window can open
behind the Plugins window, so look there if nothing seems to happen.

## Remove a plugin

Press **Remove** on its card. That takes it off your account's list, but the
copies already installed stay on each PC. OrcaSlicer marks them **Orphaned**
after the next Refresh; delete them in the Plugins window if you no longer want
them. If you unsubscribe from a plugin in OrcaSlicer, it disappears from the
Plugins page.

## Updates

The server looks at every plugin once a day by default (see
[`LOC_PLUGIN_CHECK_INTERVAL`](#settings)). You can also press **Check now** on
a card; that works at most once a minute per plugin, and only so many times
an hour per account (see [GitHub's request limit](#githubs-request-limit)).

When GitHub cannot be reached, the card shows the reason and the server tries
again about an hour later.

When a newer version is found you see it in three places:

- **In the OrcaCloud tab:** an "Update available" tag on the plugin's card, a
  pill beside the title of every page (for example "1 update available") and a
  number on the Plugins icon. The count is for the whole account, so it is the
  same on every PC.
- **In OrcaSlicer 2.5.2 and 2.5.3:** an **Update** badge in the Plugins window
  after OrcaSlicer starts.
- **In newer OrcaSlicer:** a popup, "Updates are available for your OrcaCloud
  plugins", when it starts.

Press **Update** in OrcaSlicer to install the new version. OrcaSlicer 2.5.2
and 2.5.3 leave the plugin turned off after an update, so turn it on again;
newer versions do that themselves. The pill goes away once the Plugins page is
reloaded.

## Release plugins and built-from-source plugins

The server decides how to handle a repository on its own:

- **Release:** the repository's latest GitHub release (not a draft or
  pre-release) has a `.whl` or `.py` file attached. A repository whose only
  installable files are in pre-releases (or in older releases) and that has
  no `pyproject.toml` counts as a release plugin too. If there are several
  files, the one for your PC's system and processor is chosen (for example
  `linux x86_64`); a `py3-none-any` wheel, which fits every system, is the
  fallback. If there is only one file, every PC gets it, unless its name says
  it is for another system or processor. A single `.py` file always goes to
  every PC, whatever its name says: it is Python source and runs everywhere. Your PC downloads the file from
  GitHub, not from your server.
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
  listed under `[tool.setuptools] packages`, where every listed package has to
  exist; automatic package discovery is not supported),
- have a source download of at most 50 MB, and at most 50 MB once unpacked.

Anything else needs the author to publish a release with a wheel.

## Moving from a hand-installed copy

If you installed the same plugin by hand, delete that copy in OrcaSlicer's
Plugins window before turning on the one from your account. Two copies of one
plugin get in each other's way.

## Safety

A plugin is code that runs on your PC with your rights, the same as any
program you install. Nothing is installed or updated until you click in
OrcaSlicer. New versions come from the repository's owner, and nobody checks
them for you. Only add plugins from people you trust, and remove a plugin, also
on your PCs, if its repository changes hands.

## Settings

Set these under `environment:` in `compose.yaml` (see
[Settings](../README.md#settings) in the README). A blank value means the
default.

| Variable | Default | What it does |
|---|---|---|
| `LOC_PLUGINS` | `on` | `off` turns the feature off: the Plugins page then says plugins are turned off, and the server makes no calls to GitHub. Your list is kept, but OrcaSlicer shows the installed plugins as orphaned until the feature is on again |
| `LOC_PLUGIN_CHECK_INTERVAL` | `24h` | How often every plugin is checked for a new version. Write it as minutes, hours or days: `90m`, `12h`, `1d`. The shortest allowed is `15m`; the server refuses to start with anything shorter |
| `LOC_GITHUB_TOKEN` | none | A GitHub access token, which raises [GitHub's request limit](#githubs-request-limit). A [fine-grained personal access token](https://github.com/settings/personal-access-tokens/new) with **no permissions** is enough for public repositories |

## GitHub's request limit

Without `LOC_GITHUB_TOKEN`, GitHub allows 60 requests an hour. They are counted
per public IP address, so the server shares them with everything else in your
home that asks GitHub without signing in. With a token it is 5,000 an hour, for
that token's account.

Checking a plugin takes 2 requests for a release plugin and 4 for a
built-from-source one, and one more when there is a new version to build. Set a
token if you have more than about 10 plugins.

So that one account cannot use up the limit for everyone, each account can do
only so much an hour that needs GitHub: without a token that is, for example, 8
new plugins or 10 "Check now", and ten times as much with one. Adding a plugin
that another account on the server already has does not count. The checks in
the background stop while fewer than 15 requests are left, to leave those for
you.

## What must be reachable

The server needs outbound HTTPS (port 443) to `api.github.com`,
`codeload.github.com` and `github.com`. If your network blocks outgoing
traffic, allow those three.

Each PC needs to reach:

- `github.com`, `objects.githubusercontent.com` and
  `release-assets.githubusercontent.com`, to download release plugins,
- your LocalOrcaCloud server, to download built-from-source ones,
- `pypi.org` and `files.pythonhosted.org`, for the Python packages a plugin
  needs.

## Behind a reverse proxy

Built-from-source plugins are handed to OrcaSlicer as a download address on
your server, and the server builds that address from the request. So the
proxy must:

- pass the original `Host` header with its port (in nginx:
  `proxy_set_header Host $http_host;`, not `$host`, which drops the port;
  Caddy does this by default), and
- with `LOC_TLS=off`, send `X-Forwarded-Proto: https`. The server believes
  that header only when `LOC_CLIENT_IP_SOURCE` is set to a proxy mode (see
  [Settings](../README.md#settings)); otherwise the address starts with
  `http://`.

If the address is wrong, the plugin download fails.

## Troubleshooting

**"GitHub's request limit was reached"** or **"GitHub allows only so many
requests"** Add a [`LOC_GITHUB_TOKEN`](#settings), or wait as long as the
message says.

**"GitHub could not be reached"** GitHub has a problem, or the server cannot
make outbound HTTPS to it. Check [what must be
reachable](#what-must-be-reachable).

**The plugin does not appear in OrcaSlicer** Press **Refresh** in the
Plugins window. If the card says "Not installed yet", that is expected until
you switch the plugin on.

**An update does not show for a built-from-source plugin** Its version in
`pyproject.toml` has not changed.

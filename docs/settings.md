# Settings

[← Back to the README](../README.md)

Set these in the `environment:` section of `compose.yaml`, then run
`docker compose up -d`.

| Variable | Default | What it does |
|---|---|---|
| `LOC_HOSTNAMES` | container name, `localhost` | Names/IPs in the certificate — must include what your PCs use |
| `LOC_REGISTRATION` | `open` | Starting value for sign-ups; the [`close-signup` / `open-signup` commands](admin.md#sign-ups) override it |
| `LOC_TLS` | `internal` | `off` = plain HTTP, only if a reverse proxy in front does HTTPS |
| `LOC_CLIENT_IP_SOURCE` | `ConnectInfo` | Where the client address for the sign-in limits comes from. Only change it behind a reverse proxy, see [below](#behind-a-reverse-proxy) |
| `LOC_PLUGINS` | `on` | `off` turns the [GitHub plugins](plugins.md) feature off (blank = default) |
| `LOC_PLUGIN_CHECK_INTERVAL` | `24h` | How often plugins are checked for new versions, e.g. `90m`, `12h`, `1d` (at least `15m`; blank = default) |
| `LOC_GITHUB_TOKEN` | none | GitHub token (no permissions needed) that raises GitHub's request limit for plugin checks, see [plugins](plugins.md#settings) |
| `LOC_PORT` | `8443` (`8080` with `LOC_TLS=off`) | Main port |
| `LOC_CA_PORT` | `8080` | Port that serves `ca.crt` |
| `LOC_PASSKEYS`, `LOC_PUBLIC_URL` | off | `LOC_PASSKEYS=on` turns on sign-in with [passkeys](passkeys.md). `LOC_PUBLIC_URL` is then the `https://` name of the server, never an IP address. [Single sign-on](single-sign-on.md) uses it too |
| `LOC_OIDC_*`, `LOC_PASSWORD_LOGIN` | off | Single sign-on through an OpenID Connect provider, see [single sign-on](single-sign-on.md) |

## Behind a reverse proxy

The sign-in limits count attempts per client address. Behind a reverse proxy
every request seems to come from the proxy, so tell the server which header
holds the real address with `LOC_CLIENT_IP_SOURCE`:

- **Caddy or nginx:** `RightmostXForwardedFor` (they put the client's address
  in `X-Forwarded-For`).
- `XRealIp` only if the proxy sets `X-Real-IP` itself. nginx does, Caddy does
  not: with Caddy a client can forge it.
- **Nginx Proxy Manager** trusts an `X-Real-IP` sent by any client on a private
  network (10.x, 172.16–31.x, 192.168.x), so with it a device on your own
  network can forge its address whichever value you pick.

If the header is missing the server logs a warning and uses the proxy's
address, so all users share one limit.

> [!WARNING]
> Every header source can be forged by anyone who reaches the server without
> going through the proxy (`LeftmostXForwardedFor` and `Forwarded` always can).
> Only use one when the server is reachable only via the proxy.

Other values are listed in
[axum-client-ip](https://docs.rs/axum-client-ip/1.3/axum_client_ip/enum.ClientIpSource.html).

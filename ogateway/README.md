# ogateway

An OAuth2 / OIDC authentication gateway for reverse proxies that support
"auth request" style sub-requests: Caddy's `forward_auth`, nginx's
`auth_request`, Traefik's `forwardAuth`, and similar. The proxy asks
ogateway whether each request is signed in; ogateway also serves the
login flow (`/auth/*`) itself. One gateway can protect several
hostnames and offer several identity providers.

Built on [`otool`](../otool) and [`oath::server`](../oath).

## How it works

```
Browser ──► proxy ──(GET /proxy/verify, original cookies)──► ogateway
               │   204 → serve the request
               │   401 → redirect to /auth/login?return_to=…
               │   403 → refuse the request
               └── /auth/* ───────────────────────────────► ogateway
```

- **`GET <verify_route>`** returns `204 No Content` if the request
  carries a valid session cookie, `401 Unauthorized` otherwise.
- **`GET <verify_route>/<role>`** also requires the account to have that
  role (see [Roles](#roles)). It returns `403 Forbidden` if the account
  doesn't, and `503 Service Unavailable` if that can't be checked.
- **`/auth/*`** is the login flow: `/auth/login` (default provider or a
  provider chooser), `/auth/<id>/login`, the callbacks, and
  `POST /auth/logout`. The proxy must route these to ogateway on every
  protected host.
- Session cookies are per host, so users sign in separately on each
  hostname.

## Running

```sh
ogateway --config config.toml            # listen on server.bind_addr
ogateway --config config.toml --systemd  # use a systemd-activated socket
```

Configuration comes from the `--config` file (if given), overridden by
`OGATEWAY_*` environment variables. Nested keys are separated by `__`:

```sh
OGATEWAY_SERVER__BIND_ADDR=127.0.0.1:3030
OGATEWAY_SERVER__ORIGIN__KIND=x-forwarded
OGATEWAY_PROVIDERS__GOOGLE__CLIENT_ID=...
OGATEWAY_PROVIDERS__GOOGLE__CLIENT_SECRET=...
OGATEWAY_PROVIDERS__GOOGLE__ENDPOINTS__ISSUER=https://accounts.google.com
OGATEWAY_SESSIONS__KEY=...
```

See [otool's README](../otool/README.md#environment-variables) for the
details. With `--systemd`, ogateway serves
HTTP/1.1 on the first socket passed by systemd socket activation (e.g.
a Unix socket) instead of binding `server.bind_addr`.

An unknown setting is ignored with a warning. To look for them before a deploy, or to fail
when there are any:

```sh
ogateway config check config.toml
ogateway config check --strict config.toml
```

The check reads `OGATEWAY_*` variables too. It can't see unknown settings in `[server.origin]`,
`[sessions.store]` or a provider's `endpoints`.

## Configuration

See [`config.toml`](config.toml) for an annotated example. Provider,
`[oath]`, and `[sessions]` settings are the shared `otool` ones, see
[otool's README](../otool/README.md#configuration) for every field.
ogateway adds `[server]`:

```toml
[server]
bind_addr = "127.0.0.1:3030"   # default 127.0.0.1:0 (a random port)
verify_route = "/proxy/verify" # default "/verify"
role_cache = "60s"             # default: ask Bastion every time (see Roles)
identity_header = "X-User"     # default: don't say who it is (see Identity)
provider_header = "X-User-Provider"
name_header = "X-User-Name"

# Where every provider's redirect URI origin comes from.
[server.origin]
kind = "x-forwarded"           # or "forwarded", "trusted-header", "fixed"
# default_scheme = "https"     # when no proto is forwarded
# header = "X-Gateway-Callback"  # trusted-header only
# origin = "https://gw.example.com"  # fixed only
```

| `kind`           | Reads                                                                |
|------------------|----------------------------------------------------------------------|
| `fixed`          | Nothing: one `origin` for every request, for a single-host gateway   |
| `x-forwarded`    | `X-Forwarded-Proto` / `-Host` / `-Port`, falling back to `Host` (what Caddy's `reverse_proxy` sends by default) |
| `forwarded`      | RFC 7239 `Forwarded`                                                 |
| `trusted-header` | A custom header holding `scheme://host` (a full URL works too; only scheme and host are used) |

`trusted_header = "X-Gateway-Callback"` under `[server]` is shorthand
for `kind = "trusted-header"`.

Each provider's origin has exactly one source, checked at startup:

- with `[server.origin]`, it applies to every provider, and any
  provider's `external_origin` is ignored (with a warning);
- without it, every provider must set `external_origin`, or startup
  fails.

Only use a header-based kind when ogateway is reachable exclusively
through the proxy, since those headers come from the request. With one
configured, register `https://<host>/auth/callback` (for `[provider]`)
or `https://<host>/auth/<id>/callback` (for `[providers.<id>]`) with
each provider for **every** host.

A provider whose setup fails at startup (e.g. OIDC discovery times out)
is logged and left out; the others keep working. See
[otool's README](../otool/README.md#provider-setup-failures).

## Roles

By default everyone who can sign in may use a protected host. To let in only
some of them, put a role in the verification path, such as
`/proxy/verify/reader`. Each host can ask for a different one.

This needs [Bastion](../bastion) as the provider, set up with an `issuer` and a
`client_secret`. The roles are the ones an account has in the client ogateway
signs in with (`client_id`). List them in the client's grants schema, then give
them to accounts on Bastion's account pages.

By default ogateway asks Bastion on every request, so removing a role or
disabling an account takes effect at once. It also means that nobody gets in
while Bastion is down. Without a role in the path, Bastion isn't asked, and a
disabled account keeps its access until its session ends.

One page can make many requests. Set `role_cache` to keep Bastion's answer about
each person for that long. A minute covers a page load. Removing a role or
disabling an account can then take that long to have effect. Giving someone a
role still works at once, because ogateway asks again before it refuses anyone.

All hosts behind one ogateway share its client, and so its list of roles. To
keep them apart, run an ogateway for each client.

Send only `401` to the login page. Someone who gets a `403` is already signed
in, so they would be sent round in a loop.

## Identity

ogateway can say who is signed in, for the proxy to pass on to the app. Each header
is only added to the `204` answer if you name it in `[server]`:

| Setting | What the header holds |
|---|---|
| `identity_header` | The person's `sub`, exactly as their provider gave it |
| `provider_header` | The provider's ID: `default` for `[provider]`, `<id>` for `[providers.<id>]` |
| `name_header` | Their display name, for showing to people |

A `sub` is only unique within one provider. With several providers, set
`provider_header` too, and identify people by both.

The display name is UTF-8, with `%`, `+`, control characters and everything outside
ASCII percent-encoded: `Zoë Smith` is sent as `Zo%C3%AB Smith`. Decode it with
something like JavaScript's `decodeURIComponent`. The header is left out if the name
isn't known. People can often change their own name, so don't use it to identify them.

ogateway doesn't start if a name is invalid, is used twice, or belongs to a header
which HTTP itself uses. A `sub` which can't be sent in a header unchanged gets
`500 Internal Server Error`. OpenID Connect only allows ASCII, so this should be rare.

**An app that trusts these headers must only be reachable through the proxy, and the
proxy must not let visitors tamper with them.** ogateway never sees the request that
reaches the app, so the proxy has to:

- remove the visitor's own copies, even when ogateway leaves a header out;
- ignore headers which the visitor's `Connection` header names. A proxy removes
  those as it forwards the request, so `Connection: X-User` would hide who is
  signed in;
- refuse upgrades to another version of HTTP, such as `h2c`, if the app accepts them.
  The visitor could send any headers over the upgraded connection.

The Caddy setup below does all three.

## Proxy setup

### Caddy

[`Caddyfile`](Caddyfile) has a working local example and a reusable
`(gateway)` snippet:

```caddyfile
app.example.com {
    handle /auth/* {
        reverse_proxy unix//run/gateway/gateway.sock
    }

    handle {
        # `route` keeps this order. Caddy would otherwise run `forward_auth` first, and
        # `request_header` would remove the headers it has just added.
        route {
            # Only needed with identity headers (see Identity).
            request_header -X-User*
            request_header -X_User*
            @http-upgrade header_regexp Upgrade (?i)(h2|http|tls)
            request_header @http-upgrade -Upgrade
            request_header -Connection
            @upgrade header Upgrade *
            request_header @upgrade Connection Upgrade

            forward_auth unix//run/gateway/gateway.sock {
                uri /proxy/verify/reader   # or /proxy/verify for anyone signed in
                copy_headers X-User X-User-Provider X-User-Name
                @signed-out status 401
                handle_response @signed-out {
                    redir * {scheme}://{host}/auth/login?return_to={%uri}
                }
            }
            reverse_proxy localhost:8000   # the protected app
        }
    }
}
```

The `handle` blocks matter: Caddy orders `forward_auth` before
`reverse_proxy`, so without them `/auth/*` would itself require a
session and nobody could sign in. `{%uri}` (Caddy 2.11+) is the
query-escaped request URI, so users land back where they started. With
`kind = "x-forwarded"`, no extra headers are needed.

### nginx

A sketch (not tested in this repo):

```nginx
location /auth/ {
    proxy_pass http://127.0.0.1:3030;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
}

location = /_ogateway_verify {
    internal;
    proxy_pass http://127.0.0.1:3030/proxy/verify;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header Host $host;
}

location / {
    auth_request /_ogateway_verify;
    error_page 401 = @login;
    proxy_pass http://127.0.0.1:8000;
}

location @login {
    return 302 $scheme://$host/auth/login;
}
```

To pass on the identity, add
`auth_request_set $user $upstream_http_x_user;` and
`proxy_set_header X-User $user;` to `location /`, and the same for the other
headers. That replaces the visitor's copy.

nginx has no built-in way to URL-encode the original URI, so this
example doesn't pass `return_to`; users land on the login landing page
(`[oath] login_landing`, default `/`).

## Limitations

- Sessions are in memory: restarting ogateway signs everyone out.
- The identity headers aren't signed, so the app has to trust its network, and
  the proxy to remove a visitor's own copies.
- Only Bastion can be asked about roles. With other providers, everyone who
  can sign in may access a host.

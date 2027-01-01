# otunnel

A reverse proxy that requires an OAuth2 / OIDC sign-in before forwarding
requests to an upstream HTTP server. Useful for putting a login in front
of an internal service that has no authentication of its own.

Built on [`otool`](../otool) and [`oath::server`](../oath).

## How it works

- **`/auth/*`** is handled by otunnel itself: `/auth/login` (default
  provider or a provider chooser), `/auth/<id>/login`, the callbacks,
  and `POST /auth/logout`.
- **Everything else**, when the request carries a valid session, is
  forwarded to the upstream over HTTP/1.1, with:
  - hop-by-hop headers stripped and a `Via: otunnel` header added;
  - an `x-proxy-request-id` header (a fresh UUID);
  - connection upgrades (e.g. WebSockets) passed through, unless `allow_upgrades = false`
    (the request is then forwarded without its upgrade);
  - headers saying who is signed in, if configured (see [Identity](#identity)).
- **Unauthenticated requests** are redirected to
  `/auth/login?return_to=<original path and query>`, so users come back
  where they started after signing in.
- **If a role is required** (see [Roles](#roles)), someone who is signed in
  without it gets `403 Forbidden`, and `503 Service Unavailable` if that
  can't be checked.

## Running

```sh
otunnel --config config.toml 127.0.0.1:8000
```

The positional argument is the upstream authority (`host:port`); requests
are sent to it over plain HTTP.

Configuration comes from the `--config` file (if given), overridden by
`OTUNNEL_*` environment variables, with `__` separating nested keys,
e.g. `OTUNNEL_PROVIDERS__GOOGLE__CLIENT_ID` or
`OTUNNEL_SERVER__BIND_ADDR`. See
[otool's README](../otool/README.md#environment-variables) for the
details.

## Configuration

See [`config.toml`](config.toml) for an annotated example. Provider,
`[oath]`, and `[sessions]` settings are the shared `otool` ones, see
[otool's README](../otool/README.md#configuration) for every field.
otunnel adds:

```toml
[server]
bind_addr = "127.0.0.1:3030"   # default 127.0.0.1:0 (a random port)
```

```toml
[proxy]
required_role = "reader"       # default: let in anyone who is signed in
role_cache = "60s"             # default: ask Bastion every time (see Roles)
identity_header = "X-User"     # default: don't tell the upstream (see Identity)
provider_header = "X-User-Provider"
name_header = "X-User-Name"
allow_upgrades = true          # default: pass upgrades such as WebSockets through
```

An unknown key in `[proxy]` stops otunnel from starting, so that a misspelled
`required_role` can't leave the upstream open. Elsewhere, an unknown setting is ignored with a
warning. To look for them without starting otunnel, run `otunnel config check config.toml`, or add
`--strict` to fail when there are any.

Redirect URIs come from each provider's `external_origin`, which should
be otunnel's public origin: register `<origin>/auth/callback` for
`[provider]` and `<origin>/auth/<id>/callback` for each
`[providers.<id>]`.

## Roles

By default everyone who can sign in may reach the upstream. To let in only some
of them, set `required_role`. This needs [Bastion](../bastion) as the provider.

The roles are the ones an account has in the client otunnel signs in with
(`client_id`). List them in the client's grants schema, then give them to
accounts on Bastion's account pages.

Every provider then needs an `issuer` and a `client_secret`, or otunnel doesn't
start. It can't tell whether an issuer is really a Bastion: people who sign in
with another provider are refused.

By default otunnel asks Bastion on every request, so removing a role or disabling
an account takes effect on the next request. It also means that nobody gets in
while Bastion is down. A connection which is already open, such as a WebSocket,
is not checked again and stays open.

One page can make many requests. Set `role_cache` to keep Bastion's answer about
each person for that long. A minute covers a page load. Removing a role or
disabling an account can then take that long to have effect. Giving someone a
role still works at once, because otunnel asks again before it refuses anyone.

## Identity

otunnel can tell the upstream who is making each request. Each header is only sent
if you name it in `[proxy]`:

| Setting | What the header holds |
|---|---|
| `identity_header` | The person's `sub`, exactly as their provider gave it |
| `provider_header` | The provider's ID: `default` for `[provider]`, `<id>` for `[providers.<id>]` |
| `name_header` | Their display name, for showing to people |

A `sub` is only unique within one provider. With several providers, set
`provider_header` too, and identify people by both.

**The upstream must only be reachable through otunnel if it trusts these headers.**
They aren't signed, so anyone who can connect to the upstream directly can claim to
be anyone.

The display name is UTF-8, with `%`, `+`, control characters and everything outside
ASCII percent-encoded: `Zoë Smith` is sent as `Zo%C3%AB Smith`. Decode it with
something like JavaScript's `decodeURIComponent`. It is the ID token's `name`, or else
`preferred_username` or `email`. The header is left out if none is known. People can
often change their own name, so don't use it to identify them.

otunnel removes the client's own copies of the configured headers, including
spellings such as `X_User` for `X-User`, which some servers treat as the same.
It doesn't start if a name is invalid, is used twice, or belongs to a header which
otunnel or HTTP itself uses.

While any of these headers is configured, a request to upgrade to another version of
HTTP, such as `h2c`, is forwarded without the upgrade. The client could otherwise send
its own identity headers over the upgraded connection. A `sub` which can't be sent in a
header unchanged gets `500 Internal Server Error`. OpenID Connect only allows ASCII, so
this should be rare.

## Limitations

- Sessions are in memory: restarting otunnel signs everyone out.
- The identity headers aren't signed, so the upstream has to trust its network.
- There is one role for the whole upstream, not one for each path. Only Bastion
  can be asked about roles.
- The upstream is reached over plain HTTP only.

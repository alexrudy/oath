# Bastion scopes

A scope limits what a bearer token may do. A token is only ever as powerful as the scopes it was
minted with. A browser session is not held to scopes, only to the account's rights.

This document is the vocabulary. [API.md](API.md) says which endpoint needs which scope.

## Syntax

Scopes follow RFC 6749 §3.3: a space-separated list of case-sensitive tokens, with no spaces,
quotes or backslashes inside a token. Bastion's own scopes use `:` to separate a namespace from a
name. `oath_types::Scope` validates the syntax.

## Who can obtain what

Scopes fall into three groups, by how a token comes to hold them.

| Group | Granted by | Examples |
|---|---|---|
| **Protocol** | The user, on the consent page, to an OAuth client | `openid`, `email` |
| **Self-service** | The user, on the consent page, to an OAuth client | `bastion:account`, `bastion:client:publishers` |
| **Administrative** | Bastion itself, to the local token or an administrator's API token. **Reserved**: no OAuth flow can grant them | `bastion:admin:clients`, `bastion:admin:accounts`, `bastion:admin:keys` |

Every scope in the `bastion:` namespace is Bastion's. A third party's scopes must not use it, and
a service consuming Bastion tokens must not mint it.

The administrative scopes live in their own sub-namespace, `bastion:admin:*`, so that a scope's
power shows in its name. (The first draft had `bastion:account` for a user and `bastion:accounts`
for an administrator: one letter apart, and easy to confuse in a config file or a code review.)

## Protocol scopes

Exist today. Advertised in `scopes_supported`.

| Scope | Grants |
|---|---|
| `openid` | The client is doing OpenID Connect. The ID token is issued, and `GET /api/oauth/userinfo` answers |
| `email` | The ID token and userinfo also carry `email` and `email_verified` |
| `profile` | The ID token and userinfo also carry `name`, the account's display name, if it has one |

## Self-service scope

**Proposed.** Advertised in `scopes_supported`.

| Scope | Grants |
|---|---|
| `bastion:account` | The token's own account, and only that. List its authorizations and passkeys, read its info, revoke an authorization (`/api/account/...`) |
| `bastion:client:publishers` | The trusted publishers of the client the token was issued to, if the token's account holds the `bastion:publishers` role for it and the request carries that client's secret (see [CLIENT_PUBLISHERS.md](CLIENT_PUBLISHERS.md)). The scope alone grants nothing: the role says the account may |

The consent page describes this plainly ("manage your Bastion account"), since it is a stronger
grant than `openid`. It can reach only the account the token is for. An administrator's token with
`bastion:account` still manages only that administrator's own account through these routes: the
admin-only rights of the web UI (`manage_account` of another account) are not extended to tokens.
It cannot add or remove passkeys, or change a password. Those need a browser (WebAuthn) or a
session.

## Administrative scopes

**Proposed. Reserved.** Never advertised, never shown on a consent page, never granted by any
OAuth flow.

| Scope | Grants |
|---|---|
| `bastion:admin:clients` | Register, list, inspect, delete and rotate the secrets of OAuth clients; manage their trusted publishers (including reading exchange history) |
| `bastion:admin:accounts` | Create accounts and registration links; list, inspect, enable, disable, promote, demote, reset and delete accounts |
| `bastion:admin:clients:read` | Read what `bastion:admin:clients` manages, and registrars. Change nothing |
| `bastion:admin:accounts:read` | Read what `bastion:admin:accounts` manages, and the record of API tokens. Change nothing |
| `bastion:admin:keys` | Rotate the signing and cookie keys. **Reserved for later**: there is no API for it yet, and it is not minted until there is |

The local access token holds the scopes named in `local_access.scopes`. By default these are
`bastion:admin:clients` and `bastion:admin:accounts`.

An [API token](API_TOKENS.md) holds one or more of those two and their `:read` halves, chosen when
an administrator creates it. There is no default.

Two scopes (and not one `bastion:admin`) so that a script can be given less than everything. For
example, a deploy step that registers clients needs no power over accounts.

Each has a read-only half, for a script or an agent which only answers questions. A route which
changes something never accepts one, and a route which only reads accepts either. No response holds
a secret, but they do hold people's email addresses, and the addresses which trusted publishers'
requests came from.

### Client capabilities

`bastion:admin:device` is not held by a token. An administrator gives it to a **client**, to let
that client issue device codes (RFC 8628), in the client's `capabilities`. It lives in the
reserved namespace so that the rules below keep it out of every token and every request: asking
for it as a `scope` is refused with `invalid_scope`. It is never advertised.

`bastion:admin:audit:append` is the other capability. It lets the client's own service add entries
to Bastion's [audit log](AUDIT.md), and read nothing.

### What keeps them reserved

A single predicate (`BastionScope::is_reserved` in Bastion's `scope` module, an extension trait on `oath_types::Scope`: every scope in `bastion:admin:*`, and
`bastion:admin` itself) is checked at each place a scope enters a token. It is a rule about the
namespace and not a list, so an administrative scope added later is reserved from the day it is
named, without anyone remembering to add it anywhere:

| Entry point | Rule |
|---|---|
| Authorization request (`/authorize`) | A reserved scope is refused with `invalid_scope` |
| Consent (`POST /authorize`) and stored authorizations | A reserved scope is never stored |
| Refresh | May ask for less than the original scope, never more. The refresh token keeps the original. Reserved scopes cannot be in the original |
| Token exchange (trusted publishing) | A publisher's configured scopes may not include a reserved scope, and a request may not ask for one |
| Client registration | A client's id may not begin with `bastion:` (the local token's audience is `bastion:local`) |

Each has a test. Today none of these checks exists: scopes are free-form tokens, and
`/authorize` records whatever is requested. This list is therefore a prerequisite of issuing
administrative tokens at all.

### How they are used

An endpoint that accepts administrative scopes accepts three kinds of caller:

1. An **administrator session** (the account's `admin` flag; scopes do not apply).
2. A **local** bearer token (`sub = local:bootstrap`, `aud = bastion:local`) holding the scope.
3. An administrator's **API token** holding the scope, within the limits
   [API_TOKENS.md](API_TOKENS.md) puts on `bastion:admin:accounts`.

It never accepts a user or workload token. Even if one somehow carried the scope, the actor kind
is checked first. This is a second, independent barrier behind the reserved-scope rule.

The check is `AuthenticatedActor::require_scope`. A missing scope is `403` with
`WWW-Authenticate: Bearer error="insufficient_scope"`.

## Other services' scopes

Scopes Bastion does not interpret pass through it untouched. A trusted publisher might be
configured with `publish`, `read` or `publish:library`, and a consuming service checks them. They
are not advertised in discovery, and Bastion neither checks nor grants them as capabilities of its
own API. Bastion only guarantees that a token minted for a publisher carries no more than the
publisher's configured scopes.

## Summary

| Scope | Group | Status | Grantable by OAuth | Advertised |
|---|---|---|---|---|
| `openid` | Protocol | Exists | Yes | Yes |
| `email` | Protocol | Exists | Yes | Yes |
| `profile` | Protocol | Exists | Yes | Yes |
| `bastion:account` | Self-service | Proposed | Yes | Yes |
| `bastion:client:publishers` | Self-service | Proposed | Yes | No |
| `bastion:admin:clients` | Administrative | Proposed | **No** | No |
| `bastion:admin:accounts` | Administrative | Proposed | **No** | No |
| `bastion:admin:clients:read` | Administrative | Exists | **No** | No |
| `bastion:admin:accounts:read` | Administrative | Exists | **No** | No |
| `bastion:admin:keys` | Administrative | Reserved for later | **No** | No |

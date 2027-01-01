# Administrator API tokens

**Status: Implemented.**

## Problem

A script that administers Bastion from another machine has no credential of its own. The local
access token is a file on the server, lasts at most an hour, and can be limited to loopback. The
alternative is to copy the `bastion-id` cookie out of a browser.

That cookie is a poor API credential. It holds only the encrypted account id. Its 48 hour
`Max-Age` is advice to the browser, and the server never checks it. A copied value therefore works
until the account is disabled or deleted, or the cookie key changes. Logging out does not revoke
it. It carries every right the account has, and logs cannot tell a script from the person.

An **API token** is a named, scoped, expiring, revocable bearer credential that an administrator
creates for a script.

## Decisions

### Opaque, not a JWT

```
bastion_api_<43 characters: 32 random bytes, base64url without padding>
```

Only Bastion consumes these tokens, so nothing needs to verify them offline. A database record
makes them listable and revocable. A token signed with the JWT key could also be mistaken by a
relying party for one of its own.

The database holds the SHA-256 of the whole string, uniquely indexed, and never the token. A
password hash such as Argon2 is not needed for 256 random bits, and would make every request
expensive. The fixed prefix lets secret scanners and log filters recognise a leaked token.

A bearer value with this prefix is looked up as an API token. Any other value is verified as a
JWT. Neither path falls back to the other.

### Who the caller is

A new `Principal::Administrator(AccountId)`. It is not `Principal::User`, so it never passes a
self-service or `userinfo` route by accident. `Principal::account()` answers `None` for it, and
the token path does its own account check. Introspection reports an API token as inactive, since
no client was issued it.

`Admin<S>` accepts it when the token holds `S`, and records `Caller::ApiToken { account, token }`
so that logs name both the person and the credential. No CSRF token or JSON `Content-Type` is
required. `bootstrap.require_local` does not apply.

### What is checked on every request

1. The hash matches a record that is not revoked and has not expired.
2. The owning account exists, is active, and is still an administrator.
3. The token holds the route's scope.

Failing 1 or 2 is the same `401 invalid_token`. Failing 3 is `403 insufficient_scope`.

### Scopes

A token holds one or more of `bastion:admin:clients`, `bastion:admin:accounts` and their read-only
halves, `bastion:admin:clients:read` and `bastion:admin:accounts:read`, chosen at creation. There is no default. This widens the rule in
[SCOPES.md](SCOPES.md): reserved scopes may be held by the local token **or an API token**. No OAuth
flow can grant them, as before.

### Limits on `bastion:admin:accounts`

Without a further rule, this scope is equivalent to full and permanent control. Its holder can
promote an account, or create an administrator's registration link and read the token and code
from the response. Revoking the API token would then not remove the access it created.

An API token is therefore refused (`403`) when it would create or take over an administrator:

- `POST /api/accounts` with `admin: true`
- `POST /api/accounts/{id}/promote`
- `POST /api/accounts/{id}/reset` for an administrator

These need a session (or the local token, as today). An API token may still disable, demote or
delete an administrator, subject to the rule that one active administrator must remain. So a
leaked token can still do damage, but cannot add an administrator.

### Lifetime and revocation

Every token expires. The default is 30 days and the most is `api_tokens.max_ttl`, by default 90
days. There is no refresh: to rotate, create a second token, deploy it, and revoke the first. The
`/expirations` page lists every administrator's working tokens, soonest to expire first, with
client tokens, registrars and their credentials.

A token is revoked permanently when:

- someone revokes it, or it revokes itself;
- its account is demoted, disabled or deleted;
- its account completes a passkey or password reset. Setting a password from the account page is
  not a reset: it has its own kind of link and revokes nothing.

Demotion and disabling revoke in the same transaction as the change, in the accounts repository,
so that the API, web UI and CLI cannot differ. This is stricter than for sessions and OAuth
tokens, which resume when an account is enabled again. A long-lived administrative credential
should not come back by surprise. The per-request check in step 2 stays as a second barrier.

### Creating a token

Only a person can create a token: from the web UI, or with the CLI on the server. No bearer token
of any kind can, so a leaked token cannot renew itself. The token is shown once.

A session may create a token only for its own account, and only if the person signed in within
the last 10 minutes. This depends on the session change below. The web UI sends anyone else to the
login page, which makes them sign in again although they are signed in, and then back to the form.
The API answers `403`.

```sh
bastion api-token create --account admin@example.com --name deploy \
  --scope bastion:admin:clients --ttl 30d [--output FILE]

# Only answers questions, such as for an agent
bastion api-token create --account admin@example.com --name agents \
  --scope bastion:admin:clients:read --scope bastion:admin:accounts:read

bastion api-token list [--account EMAIL]
bastion api-token revoke ID
```

## Endpoints

| Method and path | Auth | Notes |
|---|---|---|
| `POST /api/api-tokens` | Administrator session, recent sign-in | Body: `{ "name", "scope", "ttl"? }`. `201` with `{ "id", "token", "scope", "expires_at" }` |
| `GET /api/api-tokens` | `Admin<Accounts>`, or the read scope | All tokens: id, account, name, scope, created, expires, last used, revoked. Never the token or its hash |
| `DELETE /api/api-tokens/{id}` | `Admin<Accounts>` | Revoke. `204` |
| `DELETE /api/api-tokens/current` | Any API token | A token revokes itself, whatever its scope. `204` |

The web UI gets a token section on the administrator's own account page, with the usual CSRF
protection. Another administrator sees the account's tokens on its page and may revoke them, but
not create one.

## Storage

Table `api_tokens`, with a migration:

| Column | Notes |
|---|---|
| `id` | UUID v7, the `TokenId` used in logs and URLs |
| `account_id` | Indexed |
| `name` | The person's label |
| `hash` | SHA-256, unique |
| `scope` | Space-separated |
| `created_at`, `expires_at` | Unix milliseconds; `expires_at` indexed |
| `last_used_at`, `revoked_at` | Nullable |

`last_used_at` is written at most once a minute per token. Revoked and expired rows are kept for
90 days after `expires_at` as a record, then removed by `purge_expired`.

## Configuration

```toml
[api_tokens]
enabled = false   # off: none can be created, and existing ones are refused
max_ttl = "90d"
```

## The session cookie

API tokens give scripts a better option, but they do not stop a copied cookie from working. The
cookie changes too:

- Put the sign-in time in the cookie and have the server refuse a cookie older than 48 hours.
  Existing cookies would be refused, so everyone signs in once more.
- Use that time for the recent sign-in rule above.

This still leaves logout unable to revoke a copied cookie within those 48 hours. Server-side
session records would close that, and are not part of this design.

Cookies stay accepted on `/api`, because the web UI and Swagger UI use them.

## Not covered

- **Self-service routes** (`/api/account/...`), including an administrator managing another
  account through them, and **`/api/openapi.json`** stay session or OAuth only.
- **Non-administrator accounts** cannot hold API tokens.
- **Restricting a token by source address.**
- **Notifying** an administrator when a token is created for their account.
- **Rate limiting.** Guessing a 256-bit token is not practical.

## Documents to change on implementation

[API.md](API.md) (callers, endpoints, section 4), [SCOPES.md](SCOPES.md) (who may hold reserved
scopes), and the OpenAPI security schemes (`api_token` on each administration route).

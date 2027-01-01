# Client tokens

**Status: Implemented**, except for the web pages: see [Not built](#not-built).

A **client token** is a named, expiring, revocable bearer credential for one client. An
administrator creates it, but it does not act for them: it has its own identity, scopes and grants
in that client. A script sends it straight to the service, or exchanges it for a short-lived JWT.

## Problem

A script which calls a service such as bintainer has no simple credential. What exists fits other
callers:

- An **[API token](API_TOKENS.md)** is for Bastion's own administration API, and acts as the
  administrator who made it.
- A **[trusted publisher](TRUSTED_PUBLISHING.md)** has scopes and grants of its own, but needs an
  OIDC token from an issuer such as GitHub Actions.
- A **[client which acts as itself](GRANTS.md#a-client-which-acts-as-itself)** holds grants in the
  client it calls. It suits a service. For a script it means registering a confidential client,
  and a request to the token endpoint before the first call.
- A **person's token** has the person's access, and identifies the script as them.

None of them is a fixed string which a caller can send as it is, as `curl` or a package manager's
configuration file needs.

## Decisions

### Opaque, with a prefix of its own

```
bastion_client_<43 characters: 32 random bytes, base64url without padding>
```

It is made and stored as an API token is: Bastion keeps the SHA-256 and never the token. The prefix
tells a service that this is not a JWT, so it knows which way to check it, and lets secret scanners
recognise a leaked one.

The records go in a table of their own. An API token is good at Bastion and nowhere else, and a
client token is good at one client and never at Bastion. With separate prefixes and tables, no
mistake in a scope check can turn one into the other. Bastion's API accepts a client token on
one route only, where it revokes itself.

### The token is its own subject

Its subject is `token:<id>`. That is not an account id, a `workload:` or a `client:` subject, so a
service cannot mistake it for a person. The administrator who created it is recorded, and is not a
limit on it or part of what the service is told.

It holds scopes, grants or both, and at least one of either:

- **Scopes** are the client's vocabulary, as a publisher's are. A reserved scope is refused.
- **Grants** are checked against the client's grants schema when the token is created. A change to
  the schema is refused while a working token holds a grant it would not allow.

It has no roles. A role such as bintainer's `admin` is for people, and a publisher cannot have one
either.

What a token may do is fixed when it is created. To change it, create another and revoke the first.

### Only administrators create them

A token is created from an administrator's session with a recent sign-in, or with the CLI on the
server. These are the rules for API tokens, for the same reason: if a bearer token could create
one, whoever stole it could keep access after it was revoked. Registrars cannot create them.

### Sending the token directly

The caller sends the token as its bearer credential, and the service asks Bastion about it:

```
POST /api/clients/{client}/tokens/check
{ "token": "bastion_client_..." }
```

```json
{
  "active": true,
  "id": "0199...",
  "name": "nightly mirror",
  "scope": "read",
  "grants": [{ "type": "repository", "identifier": "me/*", "actions": ["read"] }],
  "expires_at": "2027-04-01T00:00:00Z"
}
```

The service authenticates as it does to ask about a person: with the client's secret, or a public
client's [service secret](PEOPLE_GRANTS.md#a-public-client-may-hold-a-service-secret). The token is
in the body, and not the path, to keep it out of access logs.

A token which is unknown, revoked, expired or for another client gets `{"active": false}` and
nothing more. The service cannot tell these apart, so it cannot be used to find out about another
client's tokens. Bastion logs which it was.

This is not `/api/oauth/introspect`. That endpoint is for OAuth client authentication, which a
service secret never satisfies, and its answer has no grants.

A service asks with `PeopleClient::token_access`, beside `account_access` and `client_access`. It
does not send Bastion anything without the prefix. Its answers can be kept in the same way, with two
differences: the key is the token's hash, so that the cache holds no credentials, and an answer is
never used past the token's `expires_at`. Without a cache, a revoked token stops working on the next
request. With one, it can work for up to `max_age` longer.

The costs are those of asking about a person. The service cannot check a client token while Bastion
is down, and it sees the token itself, so a compromised service can replay the tokens it was sent.
They are good only at that service.

### Exchanging the token

A service which verifies JWTs and never asks Bastion can take client tokens without changing, if
the caller exchanges the token first. This is the token exchange grant which trusted publishers
use:

| Parameter | Value |
|---|---|
| `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` |
| `subject_token` | the client token |
| `subject_token_type` | `urn:ietf:params:oauth:token-type:access_token` |
| `resource` | the client's id |
| `scope` | optional, to ask for less |

The JWT has the client as its audience, `token:<id>` as its `sub`, and the scopes and
`authorization_details` which a publisher's token would have. It lasts 15 minutes, or until the
client token expires if that is sooner, and has no refresh token. A client token can be exchanged
many times, so the replay check for a publisher's OIDC token does not apply.

`subject_token_type` chooses between the two kinds of exchange, and neither falls back to the other.
A `subject_token` of this type without the prefix is `invalid_request`. Asking for more than the
token's scopes is `invalid_scope`, and every other refusal is the same `invalid_grant`.

Revoking a client token also revokes the JWTs made from it. A service which only checks signatures
does not see that, so there a revoked token can work for up to 15 minutes longer.

### Lifetime and revocation

Every token expires. The default is 90 days, and the most is `client_tokens.max_ttl`, by default a
year. That is longer than for an API token, since a client token reaches one service and cannot
administer Bastion. The `/expirations` page lists the working tokens of every client, soonest to
expire first, and [the metrics](METRICS.md) say when each expires.

An administrator revokes a token for good, or it revokes itself. Revoking is one transaction with
revoking its JWTs, and a JWT is only recorded if its token still works at that moment, so an exchange
which is under way cannot escape it. Deleting the client deletes its tokens. While a client is
disabled they do not work.

**Demoting, disabling or deleting the administrator does not revoke them.** This differs from API
tokens, which act for the administrator. A client token is the script's, and a nightly job should
not stop because the person who set it up left. But that person may have kept a copy, so when
someone leaves, look at what `bastion client-token list --account` shows for them and replace those
tokens. It takes the id of an account which has been deleted.

## Endpoints

| Method and path | Auth | Notes |
|---|---|---|
| `POST /api/clients/{id}/tokens` | Administrator session, recent sign-in | Body: `{ "name", "scope"?, "grants"?, "ttl"? }`. `201` with the record and the token, which is shown once |
| `GET /api/clients/{id}/tokens` | `bastion:admin:clients` or `bastion:admin:clients:read` | Every record: id, name, scope, grants, who created it, and when it was created, expires, was last used and was revoked |
| `DELETE /api/clients/{id}/tokens/{token}` | `bastion:admin:clients` | Revoke. `204` |
| `POST /api/clients/{id}/tokens/check` | The client's service | The question above |
| `DELETE /api/client-tokens/current` | The client token | It revokes itself. `204` |

```sh
bastion client-token create --client bintainer --account admin@example.com \
  --name "nightly mirror" --scope read --grant 'me/*=read' --ttl 90d
bastion client-token list [--client ID] [--account EMAIL]
bastion client-token revoke ID
```

Creating and revoking through the API are audited. As for API tokens, the CLI does not write to the
audit log. Uses are not audited, but `last_used_at` is kept to within a minute, for a check and for
an exchange. A service which keeps answers makes it less exact.

## Storage

Table `client_tokens`, with a migration:

| Column | Notes |
|---|---|
| `id` | UUID v7 |
| `client_id` | Indexed |
| `created_by` | The administrator's account id, indexed. Not a relation: it outlives the account |
| `name` | The label |
| `hash` | SHA-256, unique |
| `scope` | Space-separated |
| `grants` | JSON, as for publishers |
| `created_at`, `expires_at` | Unix milliseconds; `expires_at` indexed |
| `last_used_at`, `revoked_at` | Nullable |

Revoked and expired records are removed 90 days after `expires_at`, as for API tokens.

## Configuration

```toml
[client_tokens]
enabled = false   # off: none can be created, and existing ones are not active
max_ttl = "365d"
```

## Not built

No web page creates or revokes them. A section on the client's page, and a list of an administrator's tokens where
they are demoted, disabled or deleted, would suit both. The `/grants` overview shows publishers only.

## Not covered

- **Accounts which are not administrators.** If they may create tokens later, a token should never
  do more than its creator can at the time it is used. `created_by` is what that would need.
- **One token for several clients.** Every service which received it could use it at the others.
- **Registrars and `bastion apply`.** A declaration would have to put the token somewhere.
- **Other ways of sending it.** A service which takes credentials as a Basic password, as
  `docker login` sends them, can take the token from there and ask the same question.

See also [API_TOKENS.md](API_TOKENS.md), [GRANTS.md](GRANTS.md) and
[PEOPLE_GRANTS.md](PEOPLE_GRANTS.md).

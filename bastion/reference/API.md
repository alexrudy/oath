# Bastion API

An overview of every HTTP endpoint Bastion serves or is planned to serve. Each endpoint is marked:

- **Exists**: implemented today.
- **Proposed**: planned, and not yet implemented. Names and shapes may still change. See
  `reference/Bastion API Bootstrap and Local Token.md` for the reasoning.
- **Changes**: exists, but its authentication or behaviour is planned to change.

Scopes named below are defined in [SCOPES.md](SCOPES.md).

## Conventions

### Surfaces

| Surface | Paths | Clients | Format |
|---|---|---|---|
| **OAuth / OIDC protocol** | `/authorize`, `/api/oauth/*`, `/.well-known/*` | Relying parties, resource servers, CI jobs | RFC 6749 forms and JSON |
| **JSON API** | `/api/*` | Scripts, tools, and the Bastion web UI | JSON |
| **Web UI** | everything else (`/login`, `/account/...`, `/clients/...`) | Browsers | HTML, HTMX fragments, forms |

The web UI is not a stable API. The OAuth protocol endpoints are standards-defined. The JSON API
is the supported way to automate Bastion.

### Authentication

An endpoint accepts one or more of these kinds of caller.

| Caller | Credential | Used for |
|---|---|---|
| **Session** | Encrypted `bastion-id` cookie, set at login. Holds the account, the sign-in time and how the person signed in, and is refused 48 hours after it | People using the web UI (and the JSON API from it) |
| **Bearer: user** | `Authorization: Bearer <access token>`, `sub` is an account id | An OAuth client acting for the person who authorized it |
| **Bearer: workload** | Same header, `sub` is `workload:{issuer}:{id}` | A trusted publisher's CI job |
| **Bearer: local** | Same header, `sub` is `local:bootstrap`. Written to a file by the server when turned on (section 5) | A script on the same machine as Bastion, using the token file |
| **Bearer: API token** | Same header, an opaque `bastion_api_...` value which an administrator created ([API_TOKENS.md](API_TOKENS.md)) | A script on another machine |
| **Client** | HTTP Basic (`client_secret_basic`) or `client_id`/`client_secret` in the form body | An OAuth client acting as itself |

Rules:

- A bearer token is always held to a scope (see [SCOPES.md](SCOPES.md)). A session is held to
  the account's own rights (an `admin` flag), not to scopes.
- A credential that is present and bad is an error, never a silent fallback to another credential.
- An endpoint that takes a bearer token never needs a CSRF token. Cookie-authenticated endpoints
  that change state need one, or a JSON `Content-Type`, which a cross-site form cannot send.
- Everything under `/api` answers errors with JSON (below). Other paths answer with HTML, or a
  redirect to `/login?return_to=...` when unauthenticated, or when the page needs a more recent
  sign-in than the person's.

### Errors

`/api` errors are JSON, in the OAuth error shape:

```json
{ "error": "invalid_scope", "error_description": "invalid scope" }
```

The description says what *kind* of failure it was, never which internal check failed. Statuses:

| Status | Meaning |
|---|---|
| `400` | Malformed request, or an OAuth error such as `invalid_grant` or `invalid_scope` |
| `401` | No credential, or a bad one. Carries `WWW-Authenticate` (`Bearer`, with `error="invalid_token"` if one was presented, or `Basic` for client authentication) |
| `403` | Authenticated, but not allowed. For a bearer, `WWW-Authenticate: Bearer error="insufficient_scope"` |
| `404` | No such resource |
| `409` | The resource already exists. **Proposed** for `POST` client creation (today a generic error) |

### Base URL

The issuer (`oauth.issuer`) is the public origin, for example `https://idp.example.com`. All paths
below are relative to it. The web UI and the API share an origin.

---

## 1. OAuth 2.0 and OpenID Connect

Discovery lists these endpoints, so clients should use discovery and not hard-code paths.

### Discovery

| Method and path | Status | Auth | Notes |
|---|---|---|---|
| `GET /.well-known/openid-configuration` | Exists | none | OIDC discovery document |
| `GET /.well-known/oauth-authorization-server` | Exists | none | RFC 8414 metadata, the same document |
| `GET /.well-known/jwks.json` | Exists | none | The signing key as a JWK Set (RS256) |

Advertised today: `code` response type; `authorization_code`, `refresh_token`, `client_credentials`,
`urn:ietf:params:oauth:grant-type:device_code` and `urn:ietf:params:oauth:grant-type:token-exchange`
grants, and the device authorization endpoint; `client_secret_basic`, `client_secret_post` and `none`
token endpoint auth, the same for revocation, and `client_secret_basic` alone for introspection;
PKCE `S256` and `plain`; scopes `openid`, `email` and `profile`; and the claims `sub`, `iss`, `aud`,
`exp`, `iat`, `auth_time`, `nonce`, `email`, `email_verified` and `name`. **Proposed** additions:
`bastion:account` in `scopes_supported`.
The admin scopes in [SCOPES.md](SCOPES.md) are never advertised.

### Authorization

| Method and path | Status | Auth | Notes |
|---|---|---|---|
| `GET /authorize` | Exists | Session | The authorization endpoint named in discovery. Shows the consent page, unless the user has already approved the client for every scope requested, at every `resource` requested, and `prompt` does not ask for it |
| `POST /authorize` | Exists | Session, CSRF | Consent form: `action=allow` or deny, plus the request's own parameters |


Request parameters: `response_type=code`, `client_id`, `redirect_uri` (must match the client's
registered domain), `scope`, `resource` (see [Resource indicators](#resource-indicators)), `state`,
`nonce`, `code_challenge`, `code_challenge_method`, `prompt`, `max_age`.

`prompt` and `max_age` are those of OpenID Connect:

| Parameter | Effect |
|---|---|
| `prompt=none` | Never shows a page. Redirects with `login_required` or `consent_required` if one is needed. Cannot be combined with another value |
| `prompt=login`, `prompt=select_account` | The user signs in again, even if signed in |
| `prompt=consent` | Shows the consent page, even if the client is approved |
| `max_age` | The user signs in again if they last did so more than this many seconds ago |

Any way of signing in counts for these, including with Tailscale from an approved machine.
Any other `prompt` redirects with `invalid_request`. The ID token from a code exchange has
`auth_time`, when the user signed in. The user's browser
carries the request and can change it, so a client which relies on a recent sign-in must check
`auth_time`. ID tokens from a refresh or a device code do not have it.

Success redirects to `redirect_uri?code=...&state=...`. Errors that are safe to redirect carry
`error` and `error_description`. An invalid `client_id` or `redirect_uri` is shown to the user and
never redirected to.

A request for a reserved scope ([SCOPES.md](SCOPES.md)) is refused: `GET /authorize` shows an
error page. **Proposed**: it redirects with `invalid_scope` instead.

A `resource` the client may not ask for, or more than one, redirects with `invalid_target`.

### Device authorization

RFC 8628, for a device which cannot take a browser: a command line tool, a television.

| Method and path | Status | Auth | Notes |
|---|---|---|---|
| `POST /api/oauth/device_authorization` | Exists | Client (confidential), or none (public) | Form-encoded: `client_id` (unless HTTP Basic carries it), `client_secret`, `scope`, `resource`. A confidential client sends HTTP Basic and no body at all if it asks for no scope |
| `GET /device` | Exists | Session | Asks for the code, or with `?user_code=` shows who is asking and for what |
| `POST /device` | Exists | Session, CSRF | `user_code` and `action=allow` or `deny` |

The device gets `device_code` (a secret it polls with), `user_code` (`BCDF-GHJK`: letters only, and
typed in any case, with or without the hyphen), `verification_uri`, `verification_uri_complete`,
`expires_in` and `interval`. The person opens the URI on another device, signs in, checks that the
code is the one on the device, and answers. Arriving with `verification_uri_complete` grants
nothing: the person still has to answer.

The device polls `POST /api/oauth/token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code`,
`device_code` and `client_id` (and its secret, if confidential). It is told:

| `error` | Meaning |
|---|---|
| `authorization_pending` | Nobody has answered. Poll again after `interval` |
| `slow_down` | It polled before `interval` was up. The interval is now 5 seconds longer, for good, and the poll counted as a poll |
| `access_denied` | The person refused. Told once. `400`, as RFC 8628 says, though Bastion's other `access_denied` answers are `403` |
| `unauthorized_client` | The client may not use the device flow (see below), or lost the right since it asked |
| `expired_token` | The codes ran out of time (`oauth.device_code_ttl`, 15 minutes). Start again |
| `invalid_grant` | Unknown, already collected, or issued to another client. Another client which presents a device code spends it |
| `invalid_client` | The client did not authenticate. Checked first, so a failed attempt does not spend an approval |

All of these are `400` except `invalid_client` (`401`). The responses of the device authorization and
token endpoints carry `Cache-Control: no-store` and `Pragma: no-cache`.

**Which clients.** Only a client which an administrator gave the `bastion:admin:device` capability
([SCOPES.md](SCOPES.md#client-capabilities)). Set it with `"capabilities": "bastion:admin:device"` in
`POST /api/clients` or `PUT /api/clients/{id}`, the checkbox on the client registration page, or
`bastion clients register --device` (and `bastion clients device <id> [--off]` for a client which is
registered already). A client without it is refused with `unauthorized_client`, and anything it
had under way is not answered or collected. It works for public clients as well as confidential ones.

**Guessing.** A user code is short enough to guess, so an account which enters 5 wrong ones in 15
minutes (`oauth.device_guess_limit`, `oauth.device_guess_window`; a limit of `0` turns it off) is
refused all lookups for the rest of the window with `429`, even for a right code, so the refusal tells
a guesser nothing. A right code does not reset the count. The count is per account and kept in
memory, so a restart forgives it. Codes are also 8 letters from a 20-letter alphabet (about
2.6e10), and expire in 15 minutes.

Approving a device records the authorization as the consent page does, so it appears in
`GET /api/account/authorizations` and revoking it stops the device's refresh token. Any registered
client may use the flow: it is not restricted by redirect domain, which a device does not use. A
reserved scope ([SCOPES.md](SCOPES.md)) is refused with `invalid_scope`.

The device code is stored as a SHA-256 hash. A request is answered once and collected once, even
when several requests race. `oauth.device_poll_interval` (default 5 seconds) sets `interval`.

### Token

| Method and path | Status | Auth | Notes |
|---|---|---|---|
| `POST /api/oauth/token` | Exists | Client (confidential), or none (public) | Form-encoded, per RFC 6749 §4 |

Grants:

| `grant_type` | Status | Result |
|---|---|---|
| `authorization_code` | Exists | Access token, refresh token, ID token. PKCE verified. A code works once: see [Replayed codes](#replayed-codes) |
| `refresh_token` | Exists | New access and refresh token. The old pair is revoked, and presenting a spent refresh token again revokes everything issued from the same sign-in (RFC 9700 §4.14.2). A request may narrow the scope of its access token, never go beyond what was approved. The new refresh token keeps the whole scope, so a later request may ask for it again |
| `urn:ietf:params:oauth:grant-type:token-exchange` | Exists | **Trusted publishing**: an external OIDC token is exchanged for a short-lived access token with no refresh token. See `bastion/reference/TRUSTED_PUBLISHING.md`. With `subject_token_type` `urn:ietf:params:oauth:token-type:access_token`, a [client token](CLIENT_TOKENS.md) is exchanged for one which lasts at most 15 minutes |
| `client_credentials` | Exists | For a confidential client with `service_scopes`. An access token for the client itself, or for a `resource`, and no refresh token |
| `urn:ietf:params:oauth:grant-type:device_code` | Exists | Access token, refresh token, and an ID token if `openid` was granted (it has no `nonce`). See [Device authorization](#device-authorization). The grant is named by its URN alone |

A request may carry `resource` with any grant except token exchange, which names a client with it
(see [Resource indicators](#resource-indicators)).

Response (`200`):

```json
{
  "access_token": "eyJ...",
  "token_type": "Bearer",
  "expires_in": 43200,
  "refresh_token": "eyJ...",
  "id_token": "eyJ...",
  "scope": "openid email"
}
```

### Replayed codes

An authorization code is spent the first time an authenticated client presents it (a public client only
names itself), even if the exchange then fails. Presenting it again is `invalid_grant`, but it does
**not** revoke the tokens from the first exchange, which RFC 6749 §4.1.2 recommends. Bastion deletes a
spent code, so it cannot tell a replay from a code it never issued.

If a code may have been stolen and used, revoke the client's authorization for that account (see
`POST /api/account/{account}/authorizations/revoke`), which also revokes the tokens issued under it.
This differs from refresh tokens, where presenting a spent one revokes everything issued from the same
sign-in.

### Resource indicators

RFC 8707. A client says which resource server a token is for with `resource`, an absolute URI with
no fragment, and the access token's `aud` is that resource. Without it `aud` is the client, as it has
always been. Either way the token's `client_id` claim (RFC 9068) names the client it was issued to,
and a token issued before that claim existed is read as if `client_id` were its `aud`.

* **One resource per request.** The parameter may repeat in RFC 8707, but a token for several
  servers can be used at each of them, so a request which names more than one is `invalid_target`.
* **Only the client's own list.** A client may ask for the resources an administrator listed for it
  (`resources` of a client: see [Clients](#clients)), and for none if the list is empty. Anything
  else, and anything which is not an absolute URI with no fragment, is `invalid_target`.
* **Where it can be asked.** `GET /authorize` (the code is given for that resource), the device
  authorization endpoint, and the token endpoint for the `authorization_code`, `refresh_token`,
  `client_credentials` and device code grants. A token request may repeat the resource its code,
  device code or refresh token was given for, or some of several, or name one if none was, and may
  not go beyond that. Naming fewer narrows that access token alone: a later refresh may name the others.
  The list is checked again at the token endpoint, so a resource taken off it stops working at once.
* **Refresh tokens stay the client's.** A refresh token's `aud` is the client, and it carries a
  `resource` claim so that its access tokens go to the same place. An ID token is always for the client.
* **Bastion's own API.** A token for another resource is not accepted by Bastion, since whoever
  receives it there could use it here. A client which wants a token for Bastion lists Bastion's issuer
  as a resource.
* **Introspection and revocation** are for the client the token was issued to, as before, whatever its
  audience. The response's `aud` is the resource and `client_id` is the client.
* **Token exchange** is not affected: `resource` still names the client whose publisher vouches for
  the caller (see [Trusted publishing](#trusted-publishing-machine-to-machine)).

A service which accepts such tokens lists its resource as an audience of the issuer in
`oath-resource`. Its access tokens have the header type `at+jwt` (RFC 9068), and an issuer in
`oath-resource` can require that type with `requiring_access_token_type()`. Older versions of Bastion
signed access tokens as `JWT`, so after an upgrade, turn it on only once those have expired. ID and
refresh tokens carry a `token_type` claim, and `oath-resource` refuses them as access tokens either
way.

### Token management and user info

Every access and refresh token Bastion issues is recorded until it expires, and is accepted only
while its record is there and not revoked. ID tokens are not recorded.

| Method and path | Status | Auth | Notes |
|---|---|---|---|
| `POST /api/oauth/revoke` | Exists | Client (public clients allowed) | RFC 7009. Body: `token`, optional `token_type_hint`. Revoking a refresh token also revokes the access tokens of its grant. Answers `200` |
| `POST /api/oauth/introspect` | Exists | Client (confidential only) | RFC 7662. Body: `token`. Returns `active` and claims |
| `GET`, `POST /api/oauth/userinfo` | Exists | Bearer: user, scope `openid` | `sub`, and `email` and `email_verified` when `email` was granted, and `name` when `profile` was granted and a display name is set. Also accepts `access_token` in a form body |

### Trusted publishing (machine to machine)

| Method and path | Status | Auth | Notes |
|---|---|---|---|
| `GET /api/trusted-publishing/audience` | Exists | none | The audience string a CI job must request in its external OIDC token |
| `POST /api/oauth/token` (token-exchange grant) | Exists | none (the external token is the credential) | See above |

---

## 2. Registration and login

### Browser flows (HTML)

| Method and path | Status | Auth | Notes |
|---|---|---|---|
| `GET /login`, `POST /login` | Exists | none, CSRF | Password or passkey sign-in. Sets the session cookie |
| `GET /logout` | Exists | Session | Clears the cookie, then redirects |
| `GET /register/{token}`, `POST /register/{token}` | Exists | The link token, CSRF | Complete a registration link: new account, passkey reset, password reset. A new password of fewer than 12 characters is refused with `400`, and the link can be used again |
| `GET /set-password`, `POST /set-password` | Exists | Session, CSRF | Set or change the password of the signed-in account. An account which has a password must give its current one: a wrong or missing one is refused with `401` and is limited as wrong passwords at `/login` are, with a count of its own, and while the limit holds the form is refused with `429`, even for the right one. A new password of fewer than 12 characters, or one which does not match its confirmation, is refused with `400`. Success redirects to `/account/@me` and keeps the session and passkeys |
| `GET /new-passkey` | Exists | Session | Starts adding a passkey |
| `POST /forgot` | Exists | none, CSRF | Requests a credential reset link by mail. The answer is the same whether or not the address has an account, and the mail is sent after it, so a failure to send is only logged. `403` unless `registration.recovery_enabled` is on (default off), for every address |

**Who has an account.** `POST /login` answers `401` with the same page for a wrong password, an address with
no account, a disabled account and an account with no password, and does the same work for each. Only
someone who enters the right password of a disabled account is told that it is disabled (`403`).

**Guessing passwords.** After 10 wrong passwords for an address in 15 minutes
(`registration.password_guess_limit`, `registration.password_guess_window`; a limit of `0` turns it off),
`POST /login` answers `429` for the rest of the window, even to the right password. An address with no
account is locked in the same way. Anyone who knows an address can cause that, so a browser which signed
in to the account with its password in the last 90 days has a count of its own (the encrypted
`bastion-known-browser` cookie), and others cannot lock it out. A new password makes every browser
unknown again. Other browsers wait, or sign in with a passkey, which has no limit because it cannot be
guessed. Counts are kept in memory, so a restart forgives them and each instance of Bastion has its own.

**Guessing codes.** After 10 wrong codes for one registration or reset link in 15 minutes
(`registration.code_guess_limit`, `registration.code_guess_window`), the link is refused with `429` for
the rest of the window, even with the right code. The password form, the JSON form and starting a
passkey share the count.

**Reset mails.** `POST /forgot` sends an account at most 3 mails in 15 minutes
(`registration.recovery_mail_limit`, `registration.recovery_mail_window`). Past that it gives the same
answer and sends nothing.

### WebAuthn ceremonies (JSON, browser only)

These need an authenticator in a browser, so they are **cookie-only** and are not part of the
scripted API.

| Method and path | Status | Auth | Notes |
|---|---|---|---|
| `POST /api/auth/begin` | Exists | none | Starts passkey authentication. Body: optional `returnTo`. The challenge accepts any passkey the browser holds for the site, and the one chosen says which account is signing in. It takes no email, so the answer does not say who has an account |
| `POST /api/auth/finish` | Exists | none | Completes it, sets the session cookie |
| `POST /api/register/begin` | Exists | The link token and code | Starts passkey registration |
| `POST /api/register/finish` | Exists | The link token | Completes it |
| `POST /api/logout` | Exists | Session | Clears the cookie. `204` |

### Signing in with Tailscale (JSON)

Specified in [TAILSCALE.md](TAILSCALE.md). Off unless `tailscale.enabled`; while off, each of these is `400`.

| Method and path | Status | Auth | Notes |
|---|---|---|---|
| `POST /api/auth/tailscale` | Exists | none (the machine's Tailscale identity) | Body: `{ "returnTo"? }`. Signs in the person whose machine the request comes from, if they approved that machine and their account is active. `200` with `{ "accountId", "email", "returnTo" }` and a session cookie. Every refusal is the same `401` |

The session this sets has the same rights as any other. It also ends when the machine is removed.

### Scripted registration (JSON)

| Method and path | Status | Auth | Notes |
|---|---|---|---|
| `POST /api/register/{token}` | Exists | The link token | The JSON form of `POST /register/{token}` for a **password** account. Body: `{ "email", "password", "code"? }`. Runs the same logic as the form (token lookup, expiry, `allow_password_accounts`, the emailed-code rule, password policy, consuming the link). No CSRF. Does **not** sign anyone in or set a cookie. `201` with `{ "account", "email" }` |

---

## 3. Account self-service

For the signed-in person, or a user's bearer token holding `bastion:account`. `{account}` is an
account id, or `@me` for the caller's own account. An administrator session may name any account.

| Method and path | Status | Auth | Notes |
|---|---|---|---|
| `GET /api/account/{account}/info` | Exists | Session, or bearer `bastion:account` | Id, email, passkey count, authorization count |
| `GET /api/account/authorizations` | Exists | Session, or bearer `bastion:account` | The OAuth clients this account authorized: id, client, granted, last used, scopes |
| `GET /api/account/passkeys` | Exists | Session, or bearer `bastion:account` | Registered passkeys |
| `POST /api/account/{account}/authorizations/revoke` | Exists | Session, or bearer `bastion:account` | Body: `{ "authorization_id" }`. Revokes the authorization and the tokens issued under it |

| `GET /api/account/{account}/tailscale` | Exists | Session, or bearer `bastion:account` | The Tailscale identities that sign in to the account: id, tailnet, login name when linked, and `machines`, the approved ones: id, name when last approved |
| `POST /api/account/{account}/tailscale` | Exists | Session, from a machine on an allowed tailnet | Approves the machine making the request to sign in to the caller's own account only (`@me` or their id), linking the person's identity if it is not yet. `201`, with the identity and its machines. Approving a machine again is the same `201`. An identity that signs in to another account is `400` |
| `DELETE /api/account/{account}/tailscale/{link}` | Exists | Session | Unlinks the identity, removes its machines, and ends their sessions. An administrator's session may name any account. `204`, or `404` if the account has no such link |
| `DELETE /api/account/{account}/tailscale/{link}/machines/{machine}` | Exists | Session | Removes one machine and ends its sessions. The identity stays linked. An administrator's session may name any account. `204`, or `404` if the link has no such machine |

As for every cookie-authenticated request that changes state, `POST` and `DELETE` must declare
`Content-Type: application/json`.

Web pages and HTMX actions for the same things (`/account/{account}`, `DELETE
/account/{account}/authorizations/{id}`, `DELETE /account/{account}/passkeys/{id}`, `DELETE
/account/{account}/password`) are session-only and not part of the API.

Administrators set what an account may do in a client on web pages too: `/account/{account}/access`
lists it, and `/account/{account}/access/{client}` edits one record. They use the same checks and
audit as the account grants API. What one client may do in another is set at
`/clients/{client}/client-grants` in the same way. A client's roles are set with its grants schema, at
`/clients/{client}/grants-schema`.

---

## 4. Administration

Callers: an **administrator session**, or a **local** bearer token or **API token**
([SCOPES.md](SCOPES.md)) holding the scope in the table. A user bearer token, whatever its scope,
is never accepted: the admin scopes cannot be granted to one.

A scope ending `:read` reaches only the `GET` routes which name it. Where a row covers `GET` and
other methods, only the `GET` takes the read scope. Everything else is `403` to it, and so is a
dry run of a change.

An API token may not create or take over an administrator: `POST /api/accounts` with
`admin: true`, `.../promote`, and `.../reset` of an administrator are `403` for it.

### Clients

| Method and path | Status | Scope | Notes |
|---|---|---|---|
| `POST /api/oauth/register` | Exists | the gate: see below | RFC 7591 registration, for a client that registers itself. Advertised as `registration_endpoint` in discovery when `oauth.registration.mode` is not `off` |
| `POST /api/client/register` | Exists | `bastion:admin:clients` | Body: `{ "client_id", "name", "domains", "confidential"? }`. `domains` is a list of the hosts redirect URIs may have (a single `"domain": "host"` is still accepted). A confidential client may have `*.example.com`, for any host below `example.com`, over https only. `201` with `{ "client_id", "client_secret"? }`. The secret is shown once. Not the RFC 7591 endpoint, and no longer advertised. Ids starting `bastion:` are refused. **Proposed**: `409` when the id is taken (today `400`) |
| `POST /api/clients` | Exists | `bastion:admin:clients` | The same, under a plural collection. `/api/client/register` stays as an alias |
| `PUT /api/clients/{id}` | Exists | `bastion:admin:clients` | **Idempotent upsert** so provisioning can be re-run. `201` plus the secret when created, `200` and no secret when it already matches. `409` if it exists with different `domains` (the order does not matter) or another type |
| `GET /api/clients` | Exists | `bastion:admin:clients` or `bastion:admin:clients:read` | List: id, name, `created_at`, and `namespace`, `created_by_registrar` and `disabled_at` where they apply. A registrar prunes only the clients with `created_by_registrar` |
| `GET /api/clients/{id}` | Exists | `bastion:admin:clients` or `bastion:admin:clients:read` | Inspect: what the client is (`domains`, `confidential`, `service_scopes`, `resources`, `capabilities`, `namespace`, `created_by_registrar`), `disabled_at` and `disabled_reason` if it is disabled, `secret_set_at` (when a confidential client's secret was made or last rotated, which Bastion cannot say for a secret older than the record), `service_secret_set_at` (when a public client's service secret was made, absent if it has none), and its trusted publishers. Never a secret |
| `GET /api/registrars` | Exists | `bastion:admin:clients` or `bastion:admin:clients:read` | Every registrar, by name, with revoked and expired ones: `id`, `name`, `namespaces`, `operations`, `ceiling`, `namespace_ceilings`, `file_namespaces`, `file_ceilings`, `keys` and `file_errors` (where [ceilings](REGISTRARS.md#ceilings-from-files) and [keys](REGISTRARS.md#keys-in-ceiling-files) come from files), `created_at`, `expires_at`, `revoked_at`, its `credentials` (never a secret) and `clients`, the ids in its namespaces. A registrar's own credential is refused |
| `GET /api/registrars/{id}` | Exists | `bastion:admin:clients` or `bastion:admin:clients:read` | One of them |
| `GET /api/registrar` | Exists | a registrar's credential | What the calling registrar is: `name`, `namespaces` (`["*"]` for any), `operations`, `ceiling` in the namespace the request names, `expires_at` of the registrar and `credential_expires_at` of the credential in use. `403` for any other caller |
| `DELETE /api/clients/{id}` | Exists | `bastion:admin:clients` | Deletes the client, and revokes its authorizations and every token issued for it |
| `POST /api/clients/{id}/secret` | Exists | `bastion:admin:clients` | Rotates the secret of a confidential client. Returns the new one once |
| `POST /api/clients/{id}/service-secret` | Exists | `bastion:admin:clients`, or a registrar whose ceiling allows it | Makes or replaces a public client's service secret, with which its server asks what accounts may do. Returns `{client_id, service_secret}` once. `400` for a confidential or self-registered client. See [PEOPLE_GRANTS.md](PEOPLE_GRANTS.md) |
| `DELETE /api/clients/{id}/service-secret` | Exists | `bastion:admin:clients`, or a registrar with `rotate_secret` | Removes it. `404` if there is none |

| `PATCH /api/clients/{id}` | Exists | `bastion:admin:clients`, or a registrar | Changes only the fields the body names: `name`, `domains`, `service_scopes`, `resources`, `capabilities`. Naming the other `confidential` is `409`: a client's type never changes |

`resources` is the list of resource servers (RFC 8707) the client may ask for tokens for, each an
absolute URI with no fragment and none twice (`400` otherwise). It is in `POST /api/clients`,
`PUT /api/clients/{id}` and `PATCH /api/clients/{id}`, on the client's page and registration page,
and set with `bastion clients register --resource <uri>` or `bastion clients resources <id> [uri...]`.
An administrator may set any. A registrar may set only those in its ceiling's `resources` (exact
URIs), and a write over it is `403` like any other. A dynamically registered client never has any. Removing one stops it working at once, for new tokens and refreshes.

#### Registrars

A registrar is a host's authority over the clients of some namespaces, made by an administrator
(`bastion registrars create`, or the `/registrars` pages) and used with a `bastion_reg_` bearer credential. It calls the
same client and trusted publisher routes as an administrator, and each request says its
namespace:

```
Authorization: Bearer bastion_reg_...
Bastion-Namespace: bintainer
```

In place of the credential, the bearer may be a JWT which a service signs with a *registrar key*,
whose public half is in a ceiling file. `typ` is `bastion-registrar+jwt`, `alg` is `ES256`, `kid` is the
key's RFC 7638 thumbprint, `aud` is Bastion's issuer, and `iat` and `exp` are at most 5 minutes apart. A
key reaches the clients of its own namespace and those inside it. In the namespace above, it reaches
only the client which has its namespace as its id. See
[REGISTRARS.md](REGISTRARS.md#keys-in-ceiling-files).

- A request with no `Bastion-Namespace` is `400`. One for a namespace the registrar was not given is
  `403`, and is audited. A namespace may have parts, as in `prd.bintainer`, and a registrar given
  `prd` is given every namespace inside it too.
- A client it makes has the id `<namespace>.<name>`, and belongs to the namespace and the
  registrar. Any other id is `403`.
- It sees and changes only the clients of its namespace. A client it cannot see, one an
  administrator made, and one that does not exist are all the same `404`. A `PUT` of an id an
  administrator used first is `409`.
- A write over its **ceiling** (service scopes, capabilities, resources, redirect hosts, confidential or public, service secrets)
  is `403` and is audited. The ceiling is checked on a write, not kept: lowering it revokes nothing.
- Its **operations** are `register` (always: create, change and read), `rotate_secret`, `publishers`
  and `delete`. A route it may not use is `403`.
- It is not an administrator: every route that wants an administrator, an account or `userinfo`
  answers `401` to its credential, and introspection does not know it.
- A write route takes `?dry_run=true` (an administrator may use it too). It makes every check of
  the real request, the policy, the ceiling, the id, the scopes, whether the id or the
  publisher is taken, and then stops before it writes. The answer has the status the request would
  have had, no secret, and `Bastion-Dry-Run: true`, and nothing is audited. A value which is not
  `true` or `false` is `400`. A dry run of a change answers with the client as it still is, and a
  dry run of a new publisher shows an id it will not have.

`bastion registrars revoke <name>` stops the registrar and **disables every client in its
namespaces**, whoever made them, and revokes their authorizations and refresh tokens, in one
transaction (`--dry-run` lists them). A disabled client is refused by the authorization, token
and device endpoints and trusted publishing, and a registrar's change to it is `403`. Only
`bastion clients enable` brings it back, rotating a confidential client's secret, or a public one's
service secret, unless told to keep it.

#### Registering a client by itself (RFC 7591)

`POST /api/oauth/register` takes the RFC's client metadata and answers `201` with the metadata as
registered, plus `client_id` and `client_id_issued_at`. It never sends a `client_secret`. It is
configured by `[oauth.registration]`:

| Setting | Who may register |
|---|---|
| `token = true` | A bearer with `bastion:admin:clients` (the "initial access token"). If `network` is off, a signed-in administrator's session also works |
| `network = true` | A request whose client address is in `allowed_cidrs`. With `tailscale = true`, Tailscale must also say the address is a node of an allowed tailnet |

Both are off by default, and then the endpoint answers `404` and discovery does not name it. Both may
be on. A request with a bearer token is judged by the token alone: a bad one is `401` and is not
rescued by the network, and with `token` off it is `403`. A request with no bearer is judged by the
network.

A request from outside the gate is `403`. The address comes from `oauth.registration.client_addr`,
which is `connection` unless set: forwarding headers are refused unless it trusts one, and a request
whose address cannot be found is refused. With `network` on, Bastion refuses to start if
`client_addr` is `connection` and `allowed_cidrs` holds a loopback address, because behind a reverse
proxy that would let in everyone the proxy does. Behind a proxy, trust a header that the proxy
**replaces** rather than appends to.

A dynamic client is public and uses PKCE. What it can register:

- `redirect_uris`: required, at most 10. Each is matched **exactly**, with no change for a host's other
  paths. `https` URIs, `http` on `127.0.0.1` or `[::1]` (any port is accepted at authorization time, as
  RFC 8252 asks), and private-use schemes in the form `scheme://host/path`. No fragments, and never
  `javascript:`, `data:`, `file:` and the like. (A private-use URI with no authority, such as
  `com.example:/cb`, is refused: Bastion's URI type cannot hold it.)
- `token_endpoint_auth_method`: `none` only. `grant_types`: `authorization_code`, and `refresh_token`.
  `response_types`: `code`.
- `client_name`, up to 100 characters. The consent page shows it as unverified, and the client list
  marks the client as registered dynamically.
- Refused, not ignored: `jwks`, `jwks_uri`, `software_statement`, and a reserved `scope`.

A dynamic client never has `service_scopes` or the device flow. It cannot be read, changed or deleted by
itself (RFC 7592 is not built): an administrator uses `/api/clients`. Every registration is audited as
`client.register`, with how it was registered.

Errors have the RFC's shape, `{ "error", "error_description" }`, with `400` and one of:

| `error` | When |
|---|---|
| `invalid_redirect_uri` | A redirect URI is missing, too many, or not acceptable |
| `invalid_client_metadata` | Any other metadata is not acceptable, or the body is not JSON |

### Trusted publishers

Specified in `bastion/reference/TRUSTED_PUBLISHING.md`. Each publisher belongs to a client.

| Method and path | Status | Scope | Notes |
|---|---|---|---|
| `GET`, `POST /api/clients/{id}/trusted-publishers` | Exists | `bastion:admin:clients` (`GET`: or `bastion:admin:clients:read`) | List, create. A `POST` of an issuer and claims which the client already has is `409`, with the existing `publisher_id` in the answer, so repeated or concurrent registrations make one publisher |
| `GET`, `PUT`, `DELETE /api/clients/{id}/trusted-publishers/{pid}` | Exists | `bastion:admin:clients` (`GET`: or `bastion:admin:clients:read`) | Inspect, change, remove. A `PUT` which would give the publisher the issuer and claims of another of the client's is `409`, with that one's `publisher_id` in the answer. Removing one revokes the tokens minted through it. The scopes a publisher may mint may not include reserved scopes |
| `GET /api/trusted-publishers/{pid}/activity` | Exists | `bastion:admin:clients` or `bastion:admin:clients:read` | Exchange history, including rejections. Replays are not recorded, so that resending a token cannot fill the database. Today the only rejections recorded are those for scope |
| `GET /api/clients/{id}/trusted-publishers/{pid}/activity` | Exists | `bastion:admin:clients` or `bastion:admin:clients:read` | The same history, for a publisher of that client |
| `GET`, `PUT /api/clients/{id}/grants-schema` | Exists | `bastion:admin:clients` (`GET`: or `bastion:admin:clients:read`), or a registrar with `publishers` on its own clients | The kinds of thing and actions the client's publishers may be granted. A `PUT` is refused if a publisher, account, client or working client token holds a grant the new schema does not allow. A registrar may replace only a schema that none set or that a registrar set, and may set publisher grants only under one of those. A `GET` says who set it in the `Bastion-Schema-Owner` header: `administrator` or `registrar` |
| `GET /api/clients/{id}/client-grants` | Exists | `bastion:admin:clients` or `bastion:admin:clients:read`, or a registrar with `publishers` on its own clients | What other clients, acting as themselves, may do in this one (see [GRANTS.md](GRANTS.md#a-client-which-acts-as-itself)) |
| `PUT`, `DELETE /api/clients/{id}/client-grants/{subject}` | Exists | `bastion:admin:clients`, or a registrar with `publishers` on its own clients | Set or delete one client's record. `subject` may be outside the registrar's namespace, and the answer then does not say whether it exists. A `PUT` takes `{grants}`, which must fit the schema, for a confidential `subject`. A registrar may only under a schema that a registrar set. Both take `dry_run`, and a change is audited |
| `GET /api/clients/{id}/clients/{subject}/grants` | Exists | the client itself: its secret, or a public client's service secret | `{active, grants}`. A subject which is unknown, disabled or public is not active |
| `POST /api/clients/{id}/tokens` | Exists | administrator session, recent sign-in | Creates a [client token](CLIENT_TOKENS.md). Body: `{ "name", "scope"?, "grants"?, "ttl"? }`, with a scope or a grant. `201` with the record and the `token`, which is shown once. Needs `client_tokens.enabled` |
| `GET /api/clients/{id}/tokens` | Exists | `bastion:admin:clients` or `bastion:admin:clients:read` | The client's tokens, with revoked and expired ones still on record. Never a token or its hash |
| `DELETE /api/clients/{id}/tokens/{token}` | Exists | `bastion:admin:clients` | Revoke a token, and the JWTs it was exchanged for. `204` |
| `POST /api/clients/{id}/tokens/check` | Exists | the client itself: its secret, or a public client's service secret | Body: `{ "token" }`. `{active, id, name, scope, grants, expires_at}`, or only `{"active": false}` for a token which is unknown, revoked, expired or for another client |
| `POST /api/clients/{id}/audit` | Exists | the client itself: its secret, or a public client's service secret, with the capability `bastion:admin:audit:append` | Body: `{ "entries" }`, at most 100 [audit entries](AUDIT.md#an-entry). `200` with `{ "results" }`, one for each in order: `{"status": "recorded"}`, also for one sent before, or `{"status": "refused", "reason"}`. `429` with `Retry-After` after about 2,000 entries in 24 hours |
| `DELETE /api/client-tokens/current` | Exists | a client token | It revokes itself. `204`. No other route accepts one |
| `GET`, `PUT`, `DELETE /api/clients/{id}/publisher-ceiling` | Exists | `bastion:admin:clients` (`GET`: or `bastion:admin:clients:read`), or a registrar with `publishers` on its own clients | The limits the client's publishers are expected to stay within: the issuers, claims whose values must begin with a prefix, the longest lifetime and the scopes (see [CLIENT_PUBLISHERS.md](CLIENT_PUBLISHERS.md)). A `PUT` needs an issuer the server trusts, at least one claim pinned to a prefix, and no reserved scope; a registrar's scopes are bounded by its own service scopes, and it may replace or remove only a ceiling that none or a registrar set. Both `PUT` and `DELETE` take `dry_run`. It limits nobody, including publisher managers. Publishers above it are flagged `over_ceiling` in the publisher and client details, and keep working |

A **publisher manager** may also call the trusted publisher routes of one client: with a person's
token holding `bastion:client:publishers`, issued to that client, for an account with the
`bastion:publishers` role on it, and with the client's secret (a public client's service secret)
in `Bastion-Service-Secret`. See [CLIENT_PUBLISHERS.md](CLIENT_PUBLISHERS.md).

A publisher may also carry `grants`, checked against its client's grants schema, which the client must have. A minted token carries them as `authorization_details` (RFC 9396), next to its scopes. A `PUT` of a publisher replaces its grants, so leaving `grants` out clears them. See [GRANTS.md](GRANTS.md).

### What people may do

Bastion keeps what each account may do in each client: grants, and the roles it has, checked against the client's grants schema (which lists the roles a record may hold). A service asks about the account behind a person's token. Bastion answers from its database each time, and the service may keep the answer for a short time, about a minute. See [PEOPLE_GRANTS.md](PEOPLE_GRANTS.md).

| Route | Status | Access | |
|---|---|---|---|
| `PUT`, `DELETE /api/accounts/{id}/grants/{client}` | Exists | `bastion:admin:accounts` | Set or delete the record. A change is audited with what it was before and after |
| `GET /api/accounts/{id}/grants` | Exists | `bastion:admin:accounts` or `bastion:admin:accounts:read` | Every client's record for the account |
| `GET /api/clients/{client}/grants` | Exists | `bastion:admin:accounts` or `bastion:admin:accounts:read` | Every account's record for the client |
| `GET /api/account/grants` | Exists | the account, `bastion:account` | The signed-in account's own, read-only |
| `GET /api/clients/{client}/accounts/{id}/grants` | Exists | the client itself: its secret, or a public client's service secret | `{active, grants, roles}`. A disabled or unknown account is not active |

`POST /api/accounts` also takes `grants`, a map from client id to `{grants, roles}`, so that a person arrives with what they were invited to have.

### Accounts

| Method and path | Status | Scope | Notes |
|---|---|---|---|
| `POST /api/accounts` | Exists | `bastion:admin:accounts` | Body: `{ "email", "admin"?, "notify"? }`. Creates a **registration link**; the account exists once the link is completed. `201` with `{ "account", "email", "token", "url", "code"? }`. `code` is present for an administrator's link, and otherwise only when `allow_insecure` is off. Sends the mail unless `notify` is false. `409` if an account has the email |
| `GET /api/accounts` | Exists | `bastion:admin:accounts` or `bastion:admin:accounts:read` | List |
| `GET /api/accounts/{id}` | Exists | `bastion:admin:accounts` or `bastion:admin:accounts:read` | Inspect |
| `POST /api/accounts/{id}/enable`, `.../disable` | Exists | `bastion:admin:accounts` | Status. `204`. A disabled account's sessions and tokens stop working, until it is enabled again |
| `POST /api/accounts/{id}/promote`, `.../demote` | Exists | `bastion:admin:accounts` | Administrator flag. `204` |
| `POST /api/accounts/{id}/reset` | Exists | `bastion:admin:accounts` | Body: `{ "credential": "passkey" or "password", "notify"? }`. `201` with a reset link, shaped as above. Sends the mail unless `notify` is false. `400` for a password when password accounts are disabled |
| `DELETE /api/accounts/{id}` | Exists | `bastion:admin:accounts` | Deletes the account, its authorizations and its tokens. `204` |

There is always an active administrator: demoting, disabling or deleting the last one is a `409`.
Demoting, disabling or deleting an account, or completing a passkey or password reset, revokes its
API tokens for good.
A service which verifies access tokens offline, with the JWKS, accepts a disabled or deleted
account's token until it expires. Introspection reports it inactive.

### API tokens

Specified in [API_TOKENS.md](API_TOKENS.md). Off unless `api_tokens.enabled`.

| Method and path | Status | Auth | Notes |
|---|---|---|---|
| `POST /api/api-tokens` | Exists | Administrator **session**, signed in within 10 minutes. No bearer token | Body: `{ "name", "scope", "ttl"? }`, for the session's own account. `201` with `{ "id", "token", "scope", "expires_at" }`. The token is sent once |
| `GET /api/api-tokens` | Exists | `bastion:admin:accounts` or `bastion:admin:accounts:read` | Every token on record: `id`, `account`, `name`, `scope`, `created_at`, `expires_at`, `last_used_at`, `revoked_at` |
| `DELETE /api/api-tokens/{id}` | Exists | `bastion:admin:accounts` | Revoke. `204` |
| `DELETE /api/api-tokens/current` | Exists | Any API token | A token revokes itself, whatever its scope. `204` |

An administrator's own account page also lists, creates and revokes their tokens, and the CLI has
`bastion api-token create`, `list` and `revoke`.

### Web equivalents (session only)

`/clients`, `/clients/register`, `/clients/{id}/`, `/clients/{id}/publishers/...`,
`/clients/{id}/publisher-ceiling`, `/account/{id}/access/...` (where the `bastion:publishers` role is
given), `/accounts`,
`/new-registration`, `/reset/passkey`, `/reset/password`, and the HTMX toggles under
`/account/{id}/...`. These serve the admin UI, render HTML, and carry CSRF tokens. They are not
scripted.

---

## 5. Local access (bootstrap)

Not an endpoint: a file. With `bootstrap.enabled = true`, the server writes a short-lived bearer
token with the admin scopes to `bootstrap.token_file` (mode `0600`) and replaces it at half its
life. The replaced token stays valid for the rest of its life and is then revoked. The lifetime,
`bootstrap.ttl`, is at most one hour. A script should read the file for each request. On a clean
shutdown every outstanding token is revoked and the file removed. Anyone who can read the file
can administer Bastion with the token until it expires or is revoked. A script calls the
administration endpoints above:

```sh
curl -X PUT "$BASTION/api/clients/ott" \
  -H "Authorization: Bearer $(cat bastion.token)" \
  -H "Content-Type: application/json" \
  -d '{ "name": "ott", "domain": "127.0.0.1", "confidential": true }'
```

| Item | Status | Notes |
|---|---|---|
| `[bootstrap]` config and the token file | Exists | Off by default. `enabled`, `token_file`, `scopes`, `ttl` |
| `bastion token [--scope ...] [--ttl ...] [--output FILE]` | Exists | Mints the same kind of token offline, for first boot or containers. Scopes and lifetime default to the `[bootstrap]` settings. The server accepts it whether or not local access is on |
| `bootstrap.require_local` | Exists | Off by default. Refuse a local token, wherever it was minted, unless the request comes from a loopback address or over a unix socket. Fails closed, with the same `401` as a bad token |
| `bootstrap.client_addr` | Exists | `kind` is `connection` (default), `forwarded`, `x-forwarded-for` or `trusted-header` (with `header`). `connection` refuses requests with forwarding headers. The others judge by the proxy's header, except that a unix socket request with no forwarding headers is local |
| `server.socket`, `server.tcp` | Exists | Listen on a unix domain socket (mode `0660`) as well as TCP, or instead of it. Also `bastion server --socket PATH` |
| `server.systemd` | Exists | Serve every socket systemd passes in, TCP or unix, instead of binding. Also `bastion server --systemd` |

A reverse proxy on the same machine connects from a loopback address or over the socket. If it
adds no forwarding header, its requests cannot be told apart from a local script's, so make
sure it adds one before relying on `require_local`.

---

## 6. Other

| Method and path | Status | Auth | Notes |
|---|---|---|---|
| `GET /docs/` | Exists | Session, of any account | Swagger UI for the API |
| `GET /api/openapi.json` | Exists | Session, of any account | The OpenAPI description of the OAuth protocol and JSON API endpoints, and of `/healthz` |
| `GET /healthz` | Exists | none | Liveness. `200` |
| `GET /` | Exists | none | Landing page |
| `GET /static/{*path}` | Exists | none | Embedded assets |

The two documentation endpoints need no session when `[docs] require_login = false`. The
description is generated from the routes and their annotations. Where it and this document
disagree, one of them is wrong.

## Summary by caller

| Caller | May use |
|---|---|
| Anyone | Discovery, JWKS, `/healthz`, `GET /api/trusted-publishing/audience`, `/login`, registration pages, the token-exchange grant |
| API token | Administration, as far as its scopes and the limits in section 4 allow, and revoking itself |
| Browser session | The web UI, the API documentation, WebAuthn ceremonies, `/authorize`, self-service and (as an administrator) administration |
| OAuth client (confidential) | `/api/oauth/token`, `introspect`, `revoke` |
| OAuth client's user bearer | `userinfo` (`openid`), and self-service with `bastion:account` |
| Local script | Administration, with `bastion:admin:clients` and `bastion:admin:accounts` |
| CI job | `GET /api/trusted-publishing/audience`, the token-exchange grant, `revoke` |

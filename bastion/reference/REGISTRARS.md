# Registrars

**Status: Proposed.** Nothing here is built. It is a plan for letting an application manage its
own OAuth clients, with a single credential for each host.

## Problem

An application often needs several OAuth clients, one for each purpose. Bintainer has three: one
for the device flow, one for trusted publishing, and one for its users. Today an administrator
creates each of them by hand and copies each secret to the host.

An application cannot do this for itself. Every route that creates, changes or rotates a client
needs `bastion:admin:clients`, and that scope covers every client in Bastion. Giving it to an
application would let it read, change and delete the clients of all the others.

The missing piece is a smaller authority: one that can manage the clients of one application, and
no others. A **registrar** is that authority. An administrator creates one for each host, once.
The applications on that host then declare the clients they need, and Bastion makes them so.

## Decisions

### A registrar is a principal with a policy

A registrar is a record, made by an administrator, with:

- a **name**, such as the host's name,
- the **namespaces** it may act in: a list, or `*` for any,
- a **ceiling** on what it may give a client (below),
- the **operations** it may do (below),
- an expiry, and a revocation time.

It is a new principal, `Principal::Registrar`. It is not an administrator: it never passes a
route that wants `bastion:admin:accounts`, a self-service route, or `userinfo`. Introspection
reports its credential as inactive, as it does for an API token.

### Credentials: one bearer secret, and a way to add others

A credential is an opaque string, made the way an API token is (see
[API_TOKENS.md](API_TOKENS.md)):

```
bastion_reg_<43 characters: 32 random bytes, base64url without padding>
```

The database holds the SHA-256 of the whole string, uniquely indexed, and never the string. The
prefix lets secret scanners recognise a leak. A bearer value with this prefix is looked up as a
registrar credential, and neither this path nor the API token path falls back to the other.

A registrar may have more than one credential at a time. That is how a host's secret is replaced
without a gap: add the new one, deploy it, revoke the old one. Credentials are rows of their own
so that other kinds can follow without changing the registrar: a public key that signs a short
lived JWT (RFC 7523), or a Tailscale tag that Bastion checks with `whois`. Both are left out of
this plan.

### A namespace is declared, and Bastion keeps clients apart by it

Every client a registrar creates belongs to a namespace, and the registrar can only see and
change clients in the namespaces it was given.

A namespace is 1 to 32 characters of lowercase ASCII letters, digits, `-` and `_`. The id of a
client in it is `<namespace>.<name>`: `bintainer.device`, `bintainer.publishing`,
`bintainer.users`. A `.` never occurs in a namespace, so the split is unambiguous. The existing
rule that refuses ids starting `bastion:` stays, and `bastion` is not a namespace.

The application says which namespace it acts in with a header on every request:

```
Bastion-Namespace: bintainer
```

The request is refused if the registrar was not given that namespace. A request with no header is
refused, including a list: nothing is listed across namespaces.

**Today the declaration is trusted.** Every application on a host shares its registrar's
credential, and the applications trust each other, so any of them could name any namespace the
registrar has. Bastion keeps clients of different namespaces apart, but it cannot tell which
application on a host is asking. The plan does not pretend otherwise: a registrar has a flag,
`trust_declared_namespace`, which is `true` and cannot yet be turned off.

Enforcing the namespace later is a change to where the namespace comes from, not to what Bastion
does with it. The host would sign a short-lived assertion for each application, with the namespace
as a claim, and Bastion would read the claim in place of the header. The flag would then be
`false` and the header refused. Everything after that point, the ownership and the checks below,
stays the same.

### A client records who made it

The client row gets a `namespace` and a `registrar_id`. Both are empty for a client an
administrator made, and a registrar can neither see nor change such a client. A registrar's
request for a client it does not own, or that does not exist, is `404`, in both cases. A `403`
would say that the id is taken.

An administrator can see which registrar owns a client, and can still change or delete any
client. The ids a registrar chooses cannot collide with an administrator's: it can only name ids
that start with a namespace it holds, and an administrator who has made a client in that range
has simply used it first.

### The ceiling: a registrar cannot give more than it has

Every create and every change is checked against the registrar's ceiling:

| The ceiling | What it limits |
|---|---|
| `service_scopes` | The scopes a client may get for itself with the client credentials grant. Each must be in the ceiling. |
| `capabilities` | What a client may do besides the authorization code flow. `bastion:admin:device` must be in the ceiling for a client to have it. |
| `redirect_hosts` | The hosts a client's redirect URIs may have. Exact hosts, or `*.example.com` for any host below one. |
| `confidential` / `public` | Which kinds of client it may make. |

A reserved scope (`bastion:admin:*` and the others in [SCOPES.md](SCOPES.md)) is never in a
ceiling, whatever an administrator writes. Creating or changing a registrar with one is refused.

The ceiling is checked on a write, not kept. If an administrator lowers it, the clients that are
over the new ceiling are left as they are, and the registrar's next change to one of them is
refused until the client fits. Nothing is revoked without being asked. The registrar's page says
which clients are over.

### The operations

A registrar is given any of these:

| Operation | What it allows, on a client in its namespaces |
|---|---|
| `register` | Create and change clients: their name, redirect domains, scopes and capabilities, within the ceiling. Read them. |
| `rotate_secret` | Make a new secret for a confidential client. The new secret is returned once, as it is for an administrator. |
| `publishers` | Create, change and remove trusted publishers on its clients, and read their activity. The scopes a publisher may mint stay within the ceiling's `service_scopes`, and may not be reserved. |
| `delete` | Delete a client, which revokes its authorizations and every token issued for it. |

`register` is the only one that is always present. A host that only needs to rotate secrets has
no reason to hold `delete`.

A client's type cannot change: a public client does not become confidential, nor the other way.
Both would need a secret made or dropped as a side effect of an edit. Removing and creating it
again is the way.

### The routes: the same ones, with a new kind of caller

Registrars use the routes that administrators use: `POST` and `GET /api/clients`, `GET`, `PUT`
and `DELETE /api/clients/{id}`, `POST /api/clients/{id}/secret`, and the trusted publisher
routes. No parallel set is made.

The `ClientsAdmin` extractor becomes one that answers with a **scope**: everything, for an
administrator, or one namespace and a policy, for a registrar. Each handler asks the scope
before it reads or writes: whether the client is visible, and whether the change fits the
ceiling. A list is filtered by the scope. That puts the rule in one type and not in each handler,
and a handler that forgets to ask will not compile, because it cannot reach the database
without a scope. The cost is that every client route changes. The tests below are there for that.

`PUT /api/clients/{id}` today never changes a client that exists: it answers `200` if the
request matches, and `409` if not. That suits provisioning and not an application that wants to
say what it needs and be told it has it. A new `PATCH /api/clients/{id}` changes the fields that
the body names, for administrators and registrars alike, and answers `409` for a change of type.
An application's start-up is then: `PUT` to make the client if it is missing, and `PATCH` if the
`PUT` answered `409`.

### Everything is audited, and names the registrar

Each action records `Caller::Registrar { registrar, namespace }`, so a log line says which host
and which application it declared. The credential's `last_used_at` is kept, as it is for API
tokens, so that a credential nobody uses can be found and revoked. A rejection for the ceiling or
the namespace is recorded too, since that is the first sign of a host that has been taken over.

### Revoking a registrar deactivates its clients

A stolen credential can do more than stop working when it is revoked. While it was in use it
could make clients, point existing ones at other redirect hosts (any the ceiling allows), rotate
their secrets and so learn them, and add trusted publishers. Cutting off the credential does not
undo any of that. So an administrator has two actions, and they are different on purpose:

- **Revoke a credential** stops that one credential. Nothing else changes. It is for replacing a
  secret that is not known to be lost.
- **Revoke a registrar** is for a registrar that may be compromised. It stops every credential,
  and it deactivates the registrar's clients, in one transaction. Nothing is half done: either
  the registrar and its clients are all changed, or none are.

**Which clients.** Every client in a namespace the registrar was given, whoever in that namespace
made or last changed it. The credential could change any of them, so any of them may be
tampered with. A registrar given `*` takes every client that has a namespace with it. It does not
touch a client an administrator made, which has no namespace and was never visible to it.

This is wide where namespaces are shared. If two hosts hold the same namespace, revoking one
deactivates clients the other host uses. The plan accepts that: it is the safe side of the
trade, and the fix is to give each host the namespaces it needs and no more. An administrator
who wants to be sure of it can run `bastion registrars revoke --dry-run`, which lists the clients
that would be deactivated and changes nothing.

**What deactivated means.** A client has a `disabled_at` and a reason. A disabled client:

- is refused at the authorization endpoint, the token endpoint (every grant, the refresh token
  and token exchange included), the device endpoints, and introspection, which reports its
  tokens as inactive,
- has its authorizations and refresh tokens revoked, as `DELETE /api/clients/{id}` does today, so
  that enabling it later does not bring back a grant that was made while the credential was in
  doubt, and people have to authorize again,
- cannot be used through a trusted publisher: an exchange for a disabled client is refused, and
  the publisher's records stay as they are,
- is kept: its name, redirect domains, scopes, publishers and history are all there to be read.

An access token that was already issued is a JWT which other services check themselves, so it
stays valid until it expires. Deactivation shortens that no more than deleting a client does.

All of this rests on one check in the cached client lookup in `OAuthManager`, and on dropping
the cache entry in the same step as the write, as `delete_client` does now. A few web pages read
the client table directly and must make the same check.

**Getting back.** Only an administrator can enable a client. A registrar never can, including a
new one for the same namespace: it sees the disabled client, and its changes to it are refused
until the flag is cleared. That keeps a client the thief may have changed from coming back
because someone else has made a new credential. An administrator enables clients one at a time
(`bastion clients enable <id>`) or by namespace, and each time is asked to choose between three
ways to treat the secret of a confidential client:

1. rotate it as part of enabling (the default, since the thief may have read it),
2. keep it, after looking at the audit log of the registrar for rotations,
3. leave the client disabled.

The audit log is what makes the review possible. Every change the registrar made is there, with
the client and the namespace it declared, and `bastion registrars activity <name> [--since T]`
lists them. Before enabling a client, the administrator can see what changed it, and can undo it
with `PATCH`.

**What does not deactivate clients.** A registrar or a credential that reaches its expiry stops
acting and leaves its clients alone. Otherwise a lapsed date would take an application down. The
registrar's page says which clients it owns, and which have no live credential.

### What is not decided here

A stolen credential is a stolen registrar: it can do everything the registrar's operations and
ceiling allow, in every namespace it was given, until it is revoked or expires. That is the
cost of one secret for a host, and it is why the ceiling exists, and why revoking a registrar
reaches its clients (above). Revoking cannot take back what the thief already learned, such as a
secret, or what a client's users did while it was in use. An administrator should give a
registrar the namespaces it needs and not `*` where it is practical, set an expiry on every
credential, and keep `delete` and a wide ceiling for the hosts that need them.

## Work

### Bastion

1. **Schema.** Toasty migrations add `registrars` (name, namespaces, ceiling, operations,
   expiry, revoked), `registrar_credentials` (registrar, hash, name, expiry, last used, revoked),
   and `namespace`, `registrar_id`, `disabled_at` and `disabled_reason` columns on
   `oauth_clients`. Existing clients read as having no namespace, no registrar, and as enabled.
2. **Credential.** Mint, hash and look up `bastion_reg_` strings, with the checks an API token
   gets on every request: the hash matches, the credential is neither revoked nor expired, and the
   registrar is neither revoked nor expired.
3. **Scope type.** The new extractor, the `Scope`, and its two methods: whether a client is
   visible, and whether a change fits the ceiling.
4. **Routes.** Move each client and publisher handler to the scope. Add `PATCH`. Allow a
   registrar's `POST /api/clients/{id}/secret` and the publisher routes by operation.
5. **Administration.** `bastion registrars create | list | show | revoke`, and
   `bastion registrars credential add | revoke`, in the CLI. A page in the web UI lists
   registrars, their credentials, and the clients each owns, with those over the ceiling marked.
   A credential is shown once, when it is made.
6. **Revocation.** One repository call that, in a transaction, revokes the registrar and its
   credentials, disables the clients in its namespaces, and revokes their authorizations and
   refresh tokens. The disabled check goes in `OAuthManager::get_client`, with the cache entries
   dropped in the same step, and in the web pages that read clients directly. Add
   `bastion registrars revoke [--dry-run]`, `bastion registrars activity`, and
   `bastion clients enable`, with a matching button on the client's page.
7. **Audit.** `Caller::Registrar`, and the actions for a rejection, a revocation and an enable.
8. **Docs.** `API.md`, `SCOPES.md`, `ERRORS.md`, and the OpenAPI document.

### Bastion's client library

`bastion-api` gets the `PATCH` body and the registrar's credential type. An application then
declares its clients in a few lines. A helper that takes a list of client declarations and makes
them so (`PUT`, then `PATCH` on `409`, returning the secret of a client that was just made) is
worth having, because every application would otherwise write it.

## Not in this plan

- **Enforcing a namespace against an application on the same host.** See "A namespace is
  declared". The assertion that would do it is not designed here.
- **Public keys and Tailscale as credentials.** The credential table allows for them.
- **A limit on how many clients a registrar may have.** Add it if a host is found making them
  in a loop.
- **Registrars that make registrars.** Only an administrator makes one.
- **Anonymous registration.** That is [DYNAMIC_REGISTRATION.md](DYNAMIC_REGISTRATION.md). It is
  for public clients that name themselves, and a registrar is for clients that need more.

## Open questions

- **`PATCH`, or converge on `PUT` for a registrar?** The plan adds `PATCH`. The other choice
  keeps one call, but `PUT` would then mean something different for each kind of caller.
- **What does rotating a secret do to the old one?** A registrar can only rotate as an
  administrator can today, and this plan does not look at whether the old secret stops working at
  once. If an application rotates its own secret, the instances still holding the old one are cut
  off, so a short overlap may be worth adding. That is a change to rotation for everyone.
- **Should revocation reach only the clients a registrar touched?** The plan takes every client in
  its namespaces, which is simple and cannot miss one, but it is wide where hosts share a namespace.
  Recording which registrar last changed each client would narrow it. It would also miss a client
  the thief changed and a second registrar then changed again. The plan chooses the wide set.
- **Should enabling a client always rotate its secret?** The plan asks, and defaults to rotating.
  A rotation breaks every instance of the application until each has the new secret.
- **Should a registrar hold the secret at all?** It receives each new client's secret, because
  the application needs it. The alternative is to let the application name a secret it made. That
  puts the choice of strength in its hands, so it is left out.

## Verification

Unit tests for the ceiling, the namespace rules, and the id split. Router tests for each client
and publisher route, with an administrator, a registrar in its namespace, a registrar in
another, and a registrar with no header: the registrar must never see, change, or learn of a
client outside its namespaces, and every `404` must look the same. A test that lowers a ceiling
and checks that nothing is revoked and the next write is refused. A test that revokes a registrar
and checks, for each grant type and the device and introspection endpoints, that its client is
refused; that a client an administrator made, and a client in another namespace, are not; that a
new registrar for the same namespace cannot enable the clients; and that the whole change is
undone if any step fails. An in-process test in
`oath-interop` that makes a registrar, declares three clients as an application would, rotates
one secret, and then runs the authorization code flow, the device flow and a trusted publishing
exchange with them. Before a host depends on it, a manual run through a real proxy: the
`Bastion-Namespace` header must reach Bastion unchanged, and nothing else on the path may set it.

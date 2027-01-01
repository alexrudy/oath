# Registrars

**Status: Built, except the agent and the helper in `bastion-api`.** The first slice is
the registrar with its bearer credentials and no per-application authentication: the agent and
delegations below were not built, and [keys in ceiling files](#keys-in-ceiling-files), which are
proposed, would take their place. An administrator manages registrars on the `/registrars` pages
(create, read, add and revoke credentials, revoke the registrar, enable a client it left disabled), as
well as with the command line. What was built is in `API.md`. Where it differs from the plan:
there is no `Principal::Registrar`, because a `bastion_reg_` bearer is read only by the client routes
and every other route sees a token that does not verify; `trust_declared_namespace` is not stored,
since nothing yet turns it off; the audit actions are `registrar.create`, `registrar.revoke`,
`registrar.rejected`, `registrar.credential_create`, `registrar.credential_revoke` and
`client.enable`; and a registrar's credential lasts 90 days unless `--ttl` says otherwise.

The rest of this page is the plan for letting an application manage its own OAuth clients,
with a single credential for each host. It has not been edited to match what was built.

## Declaring clients with `bastion apply`

An application does not have to call the API itself. It writes the clients it needs in a TOML or
JSON file, and `bastion apply` makes them so, using a registrar's credential. It talks to the
server over HTTP and opens no database or configuration, so a host needs only the credential.

```toml
namespace = "prd.bintainer"

[[clients]]
id = "prd.bintainer.ci"
name = "Bintainer CI"
domains = ["ci.example.com"]
confidential = true
secret_file = "/run/bintainer/ci-secret"

[clients.publisher_ceiling]
issuers = ["github"]
claims = [{ key = "repository", prefix = "me/" }]
max_lifetime = 900
scopes = "publish:library"

[[clients.publishers]]
issuer = "github"
claims = [{ key = "repository", value = "me/bintainer" }]
scope = "publish:library"
lifetime = 600
```

An id which starts with a dot is in the namespace being acted in: with `namespace = "prd.bintainer"`,
`.ci` is `prd.bintainer.ci`. Leave `namespace` out of the file and give it with `--namespace` or
`BASTION_NAMESPACE`, and the same ids serve each environment.

```
bastion apply bintainer.toml --url https://bastion.example.com --token-file /etc/bintainer/registrar-token
```

The file holds no credential, so it can be kept with the source. The credential comes from
`--token-file` (or `BASTION_REGISTRAR_TOKEN_FILE`), or `BASTION_REGISTRAR_TOKEN`; the address from
`--url` (`BASTION_URL`); and the namespace from the file or `--namespace` (`BASTION_NAMESPACE`), which
must agree if both are given.

- **It is safe to run at every start.** It reads each client first and sends only what differs, so a
  second run changes nothing. `--dry-run` makes every check the server makes and changes nothing.
- **It never removes anything.** A client, publisher, grants schema or ceiling which the file leaves out
  stays as it is. A publisher is found by its issuer and claims, not by an id.
- **What the file leaves out is left alone.** `redirect_uris`, `service_scopes`, `resources` and
  `capabilities` are managed only if the file has them, so a value set by hand on an existing client
  survives. A new client gets none. To clear one, say so: `redirect_uris = []`. The same holds for the
  grants schema and the publisher ceiling.
- **A confidential client names `secret_file`.** The secret is sent once, when the client is made, and
  is written there (mode `0600`, replacing the file) before anything else is done. A client that
  exists keeps its secret, and the file is not touched; if the file is missing it warns and does not
  make another secret.
- **A public client may name `service_secret_file`.** A client with no service secret is given one,
  new or not, and it is written there as above. This needs `service_secret` in the registrar's
  ceiling. Left out, the client's service secret is not touched.
- **`--secrets` replaces secrets.** `keep` is the default. `replace-missing` makes a new secret for an
  existing client whose file is gone, and writes it there. `rotate` makes a new secret for every
  secret file the declaration names and replaces the file: the old secret stops working at once, so
  roll the service's restart in with it. Both need the registrar to hold `rotate_secret`. A dry run
  says which would be replaced, and replaces none.
- **A failure does not stop the rest.** A client which fails does not stop the others, and a
  publisher which is refused does not stop the client's other publishers. What happened to each is
  printed, and the exit status is 1 if anything failed.

The same is `Client::apply` in `bastion-api`, for a service that would rather do it in its own code.

## Ceilings for namespaces

A registrar's ceiling holds in every namespace it may act in. On its page an administrator may
add a ceiling for one namespace: a client there, or in a namespace inside it, may have what the
registrar's ceiling allows and also what each of these for its namespace and those above it
allows. So an added ceiling only ever adds, and gives nothing to namespaces beside its own.

## Ceilings from files

The ceiling can be kept in files beside each application's deploy configuration, in place of the
one stored with a registrar. The configuration names the namespaces whose ceilings come from
files, and a directory for each:

```toml
[registrar.files]
prd = "/etc/bastion/ceilings/prd"
stg = "/etc/bastion/ceilings/stg"
```

No named namespace may be inside another. A file may only have entries for its directory's
namespace and those inside it. A namespace with a dot in it is quoted, as `"prd.app"`.

Every `*.toml` file in a directory holds `[[ceiling]]` tables, each for one namespace. The other
fields are those of a ceiling, and any left out allow nothing:

```toml
[[ceiling]]
namespace = "prd.bintainer"
redirect_hosts = ["ci.example.com"]
resources = ["https://api.example.com"]
service_scopes = "publish:library"
capabilities = "bastion:admin:device"
confidential = true
public = false
service_secret = false
```

- **An entry is for its namespace and those inside it.** A client in `prd.bintainer` may have what
  the entries for `prd.bintainer` and for `prd` allow together. An entry for `prd.bintainer` gives
  `prd.other` nothing.
- **It goes by namespace, not by registrar.** Every registrar which may act in the namespace gets
  the same ceiling there. A namespace the configuration names has no use for a registrar's stored
  ceiling, so the registrar's pages leave it out for a registrar whose namespaces are all named.
  Its namespaces, operations and credentials are still set as before.
- **A named namespace with no entry is allowed nothing.** Removing its last file does not bring
  back the stored ceiling.
- **The files are read whenever a ceiling is needed,** so a change needs no restart. A change to
  the configuration does.
- **A wrong file is left out:** one which does not parse, has an unknown field, asks for a
  reserved scope or names a namespace outside the directory's. Entries only ever add, so this
  takes away what the file allowed and gives nothing, and the other files are used. A missing
  directory allows nothing. A refusal says when a file was left out, and the log, the
  registrar's page and `GET /api/registrars` say which and why. A mistake in a file may only
  show when a client needs it, so look there after changing one.
- **Writing these files grants authority.** Whoever can write to a directory can raise its
  namespace's ceiling, short of a reserved scope. Nothing records the change in Bastion's audit log.

## Keys in ceiling files

**Status: proposed. None of this is built.**

A *registrar key* is a public key in a ceiling file. Whoever holds the private key may act as a
registrar, but only for one service's clients. Each service has its own key, so the services on a
host no longer share a credential which can change all of their clients.

```toml
[[key]]
registrar = "prd"
namespace = "prd.bintainer"
operations = ["rotate_secret", "publishers"]
public_key = """
-----BEGIN PUBLIC KEY-----
...
-----END PUBLIC KEY-----
"""

[[ceiling]]
namespace = "prd.bintainer"
resources = ["https://api.example.com"]
```

- **`registrar`** names a registrar which an administrator made. The key acts as that registrar, so
  ownership and the audit log work as they do now. It must hold `namespace`, and the key stops
  working when the registrar is revoked or expires.
- **`namespace`** is what the key may reach (below). As for a ceiling, it must be the directory's
  namespace or one inside it.
- **`operations`** are those the key has besides `register`. Left out, it has no others. One the
  registrar does not have is refused when it is used.
- **`public_key`** is a P-256 key, as PEM. A file with any other kind is left out.

Only a namespace whose ceilings come from files can have keys. Other registrars keep their bearer
credentials, which go on working everywhere.

### What a key may reach

A key for `prd.bintainer` reaches two things, and a request still says which namespace it acts in:

| `Bastion-Namespace` | What it reaches |
|---|---|
| `prd.bintainer`, or one inside it | The clients of that namespace, such as `prd.bintainer.ci` |
| `prd` | The client `prd.bintainer`, and no other |

The second is needed because the client `prd.bintainer` is in the namespace `prd`. Without it, a
service with one client named after itself would have to rename that client, and a new id loses what
people have authorized. Every other client in `prd` is a `404` to the key, and a list leaves it out.
Any other namespace is `403`, and is audited.

**The ceiling is narrowed too.** When a key acts on the client `prd.bintainer`, it gets the entries
for `prd.bintainer` and for `prd`. A bearer credential acting in `prd` gets only those for `prd`. So a
service's own resources and scopes can be in an entry for its own namespace. This matters: whatever
is in the entry for `prd` is open to every key under it, and a service could give its client the
resources or scopes of another. Keep in `prd` only what any service may have.

### How a service uses its key

The service signs a short-lived JWT and sends it as its bearer token, on the same routes as a
`bastion_reg_` credential:

| Part | Value |
|---|---|
| `typ` | `bastion-registrar+jwt` |
| `alg` | `ES256` |
| `kid` | The key's RFC 7638 thumbprint, SHA-256 |
| `aud` | Bastion's issuer |
| `iat`, `exp` | At most 5 minutes apart |

Bastion uses `typ` to tell it from its own tokens, and never tries one as the other. It checks the
`alg`, `aud` and times, finds the key in the files by its `kid`, and checks the signature. It allows
a minute of difference between the clocks. The `alg` must be `ES256` whatever the token says, and a
key in the token itself is never used. Every failure is the same `401`, and the log says why. As with
a bearer credential, every route besides the client and publisher routes refuses it.

`bastion apply` takes `--key-file` (`BASTION_REGISTRAR_KEY_FILE`) in place of a token, and signs for
itself. The audience is `--url`, unless `--issuer` (`BASTION_ISSUER`) says otherwise, for a host which
reaches Bastion at another address. It is not taken from Bastion's metadata, so that a wrong address
cannot ask for a token which is good at the right one. `bastion-api` gets the same as a `TokenSource`.

`bastion registrars keygen --registrar prd --namespace prd.bintainer --key-file <path>` writes a new
private key with mode `0600` and prints the `[[key]]` entry. It talks to no server.

### Replacing and revoking a key

A namespace may have several keys. To replace one, add the new one, move the service to it, and
remove the old one. A key has no expiry, so a service does not stop registering because nobody
renewed it.

Removing an entry stops its key at the next request, including any JWT it has already signed. It does
not undo what the key did. Revoking the registrar would, but it disables the clients of every service
under it. So an administrator also gets `bastion clients disable --namespace prd.bintainer
[--dry-run]`, which disables the clients that key could reach, including `prd.bintainer` itself, and
revokes their authorizations as revoking a registrar does. Remove the key first. The clients come back
with `bastion clients enable`.

### What changes for an administrator

- **Writing to the directory is now enough to act.** Today it raises a ceiling, and using that still
  takes a credential. With keys, whoever can write a file can add their own key. They get no more than
  the registrar named holds, but a registrar for `prd` holds every client in it.
- **A mistake in a file stops its keys.** The file is left out whole, as now, so a wrong `[[ceiling]]`
  also takes away the keys beside it. It is reported in the same places.
- **The same key in two entries works in neither**, and both are reported. Otherwise which entry
  applied would depend on the order of the files.
- **Upgrade Bastion first.** A version without keys leaves out a file which has one, with its
  ceilings.
- **The registrar's page and `GET /api/registrars` list its keys**, with their namespaces, operations,
  files and thumbprints. Each audit record names the key's thumbprint. Bastion does not record when a
  key was last used.

### Moving a host to keys

Nothing has to change at once, since bearer credentials and keys work side by side. For each service:

1. Add its key, and an entry for its own namespace with what it needs.
2. Give the service the private key, and change `--token-file` to `--key-file`. Its declaration and
   client ids stay the same.
3. Take what it alone needed out of the entry for the host's namespace.

When no service uses the shared credential, revoke it. Revoke the credential and not the registrar,
which the keys still act as.

### Why not something else

- **X.509 certificates.** A certificate would also tie a key to a namespace, and a service could
  enrol with no change to the files. It needs an authority to run, certificates to renew and a way to
  revoke them. Every service here already has its ceiling in a file, so adding a key there costs
  less. Certificates are worth another look if services must enrol without such a change.
- **Mutual TLS.** Bastion is often behind a proxy which ends TLS. It would have to trust a header in
  which the proxy names the certificate, and a signed token needs no such trust.
- **Exchanging the JWT for a `bastion_reg_` credential.** That adds a route and a stored credential,
  and the JWT is already short-lived.
- **The agent** (below). Keys give each service its own authority with no program on the host and no
  list of units in Bastion. An agent would still avoid keeping a private key for each service.

### What this does not protect

- A JWT can be used again until it expires, by anyone who reads it. It is sent only over TLS, and is
  not limited to one request, because `apply` makes several.
- A stolen private key works from anywhere until its entry is removed.
- Two services which can read each other's keys are one service to Bastion. Deliver each with
  `LoadCredential=`, to its own unit.
- Root on the host can read every key there.

### Left out

Signing in to the token endpoint with a key (`private_key_jwt`) is a separate change. Until then a
confidential client still has a secret, which `apply` writes as it does now.

### Work

1. **Files.** Parse `[[key]]`, compute thumbprints, and report a key found twice.
2. **Authentication.** Recognise the `typ` in `ClientAccess`, verify the JWT, and refuse a key whose
   registrar is not active or does not hold the namespace.
3. **Reach.** A scope for the one client a key reaches in the namespace above its own. It applies to
   reading, listing, changing and creating, and the ceiling is resolved for that client.
4. **Tools.** `--key-file` and `--issuer` for `apply`, the signing `TokenSource`, `registrars keygen`
   and `clients disable --namespace`.
5. **Records.** The thumbprint in the audit log, and keys on the registrar's page and in the API.
6. **Docs.** `API.md` and the OpenAPI document.

Tests, besides the ordinary path: a key for `prd.app` never sees, lists, changes or makes `prd.other`
or `prd.application`, and cannot give its client a resource from the entry for `prd.other`. A JWT is
refused if it has the wrong `aud`, `typ` or `alg`, a life which is too long, or a key of its own in the
header. Removing an entry, or revoking the registrar, refuses a JWT which was signed before.

### Open questions

- **Should a bearer credential also get the entry for `prd.bintainer` on the client
  `prd.bintainer`?** The rule would then be the same for every caller, and a file could be narrowed
  before its service moves to a key. But a bearer credential reaches many clients in one namespace,
  so the ceiling would have to be resolved for each client and not once for a request.
- **Should a key be able to hold `delete`?** The plan allows it if the entry says so.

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
so that other kinds can follow without changing the registrar (the agent's delegations are one,
below): a public key that signs a short
lived JWT (RFC 7523), or a Tailscale tag that Bastion checks with `whois`. Both are left out of
this plan.

### A namespace is declared, and Bastion keeps clients apart by it

Every client a registrar creates belongs to a namespace, and the registrar can only see and
change clients in the namespaces it was given.

A namespace is one or more parts joined by `.`, such as `bintainer` or `prd.bintainer`. A part is 1
to 32 characters of lowercase ASCII letters, digits, `-` and `_`, and the whole is at most 128. The id
of a client in it is `<namespace>.<name>`: `bintainer.device`, `bintainer.publishing`,
`bintainer.users`, or `prd.bintainer.ci` in `prd.bintainer`.

A namespace a registrar holds includes every namespace inside it: the registrar for `prd` may act in
`prd.bintainer`, and a registrar given only `prd.bintainer` may not act in `prd`. `prdx` is not
inside `prd`. A request still acts in one namespace, the one its header names, and sees only the
clients of that namespace, not those of the namespaces inside it. Revoking a registrar disables the
clients of every namespace it held, the ones inside them too. The existing
rule that refuses ids starting `bastion:` stays, and `bastion` is not a namespace.

The application says which namespace it acts in with a header on every request:

```
Bastion-Namespace: bintainer
```

The request is refused if the registrar was not given that namespace. A request with no header is
refused, including a list: nothing is listed across namespaces.

**A header alone is trusted.** On a host with no agent (below), every application shares its
registrar's credential, and the applications trust each other, so any of them could name any
namespace the registrar has. Such a registrar has `trust_declared_namespace = true`. Bastion keeps
clients of different namespaces apart, but it cannot tell which application on a host is asking.
Where the applications do not trust each other, use the agent: a registrar that uses it has the
flag `false`, and the namespace comes from the credential and the header is only checked against it.

### Hosts with several applications: the agent

**Not built.** [Keys in ceiling files](#keys-in-ceiling-files) are proposed in its place.

Bastion is not always on the same machine as the applications, so it cannot look at who is calling
it. A small program on each host can. `bastion-agent` runs on a host as a systemd service, and
tells Bastion which unit is asking. Its job is to **turn a unit into a short-lived credential**. It
is not in the path of the requests that follow.

**What it does.** The agent listens on a unix socket on its host, such as
`/run/bastion-agent/agent.sock`. When an application connects and asks for a token:

1. The agent reads who connected from the kernel: `SO_PEERCRED`, and on kernel 6.5 or later
   `SO_PEERPIDFD`, which a recycled pid cannot fool. A process cannot lie about this, and it cannot
   move itself into another unit's cgroup without root.
2. It reads that process's cgroup (`/proc/<pid>/cgroup`) and takes the unit, such as
   `bintainer.service`. A process which belongs to no service, or to a user session, is refused. A
   process in a sub-cgroup that the unit made for itself (`Delegate=yes`) is the unit's.
3. It asks Bastion for a **delegation**, with its own credential, and the unit's name.
4. It returns the token to the application, which then talks to Bastion directly with it.

The agent keeps a token until shortly before it expires, so a start-up does not cost a round trip
each time. The application's client secrets never pass through the agent, and neither do its
requests. An application needs the agent only to get a token, not while it runs.

**What Bastion keeps.** The registrar for a host lists its **units**: for each unit name, the
namespaces it may act in, and optionally fewer operations or a lower ceiling than the registrar has.
The registrar's own are the most any unit can have. An administrator writes this list, so what a
unit may do is decided in Bastion, not on the host. An agent cannot give a unit more than the list.

`POST /api/registrar/delegations` takes `{ "unit": "bintainer.service" }`, and only from a
registrar credential which has the `delegate` operation. If the unit is not in the registrar's list
the answer is `403`, and the refusal is audited. Otherwise Bastion makes a credential of its own, in
the same table and in the same `bastion_reg_` form, which:

- belongs to the registrar, with the unit's namespaces, operations and ceiling,
- expires in 15 minutes by default, and never in more than an hour,
- records the unit and the credential that asked for it,
- cannot make a delegation itself,
- stops working at once if its registrar or the credential that made it is revoked.

With this kind of credential the namespace comes from the credential. `Bastion-Namespace` is still
required if the unit has more than one, and is refused if it is not one of them. Every record of an
action names the registrar, the unit and the namespace.

The host's own credential is held by the agent alone, and is delivered by systemd
(`LoadCredential=`). It is only good for making delegations, so the `register` operation is not
given to it. A registrar made for an agent is made with `delegate` and a list of units.

**What this does not protect.** Root on the host owns the agent, the units and the kernel, and
nothing here helps. A stolen host credential, used from somewhere else, can ask for a delegation for
any unit in the list, so it is as strong as the list: keep the list short, and see "Not in this
plan" for a credential that can only be used from the host. A compromised application can do what
its unit may do, and no more. Because the unit is a unit of systemd, two applications in the same
unit are one application to Bastion.

A host which runs one application, or where the applications trust each other, can skip the agent
and give each application its own registrar and a `LoadCredential=` secret. Both ways work, with the
same routes.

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
| `resources` | The resource servers (RFC 8707) a client may ask for tokens for, as exact absolute URIs: not by prefix or by host. Each of a client's `resources` must be in the ceiling. |
| `redirect_hosts` | The hosts a client's redirect URIs may have. Exact hosts, or `*.example.com` for any host below one. |
| `confidential` / `public` | Which kinds of client it may make. |
| `service_secret` | Whether it may give a public client a service secret, which reads what the client's accounts may do ([PEOPLE_GRANTS.md](PEOPLE_GRANTS.md)). |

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
| `rotate_secret` | Make a new secret for a confidential client, or replace or remove a public client's service secret. The new secret is returned once, as it is for an administrator. |
| `publishers` | Create, change and remove trusted publishers on its clients, read their activity, and set the grants schema of a client. A registrar sets a publisher's grants only under a schema that a registrar set. An administrator's schema is not the registrar's to replace, and grants under it stay the administrator's. An administrator who sets a schema takes it back. The scopes a publisher may mint stay within the ceiling's `service_scopes`, and may not be reserved. |
| `delete` | Delete a client, which revokes its authorizations and every token issued for it. |
| `delegate` | Ask for a short-lived credential for one of the registrar's listed units. Only for an agent's credential, which holds no other operation. |

`register` is the only one that is always present, except for an agent's credential, which has only `delegate`. A host that only needs to rotate secrets has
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
7. **Audit.** `Caller::Registrar` with the unit, and the actions for a rejection, a revocation and
   an enable.
8. **Delegations.** The `delegate` operation, a `units` list on the registrar (with the CLI and
   page to edit it), `credential kind = delegated` with its unit, parent and expiry, and
   `POST /api/registrar/delegations`. The extractor takes the namespace from a delegated
   credential. Revoking a registrar or a credential stops its delegations.
9. **Docs.** `API.md`, `SCOPES.md`, `ERRORS.md`, and the OpenAPI document.

### The agent

A new crate, `bastion-agent`, a small binary for Linux: the socket and the peer lookup above, the
call to Bastion, and the cache of tokens. A systemd unit and socket file for it, and a documented
`LoadCredential=` for its credential. It refuses to start if it cannot read its credential, or if
its socket's directory is writable by anyone but its owner. Its log says which unit asked for what,
and what Bastion answered.

### Bastion's client library

`bastion-api` gets the `PATCH` body and the registrar's credential type, and a way to get a token
from the agent's socket when one is configured, and from a credential file when not. An application then
declares its clients in a few lines. A helper that takes a list of client declarations and makes
them so (`PUT`, then `PATCH` on `409`, returning the secret of a client that was just made) is
worth having, because every application would otherwise write it.

## Not in this plan

- **Letting Bastion look at the caller itself.** Where Bastion is on the same machine as the
  applications, it could read `SO_PEERCRED` on its own socket, with no agent. That is a credential
  kind of its own, and is left until it is wanted.
- **Public keys and Tailscale as credentials.** Public keys are now proposed, in
  [ceiling files](#keys-in-ceiling-files) and not in the credential table, which allows for both. A
  Tailscale tag for the agent's host credential is the likeliest first: it would make that
  credential useless anywhere but on its host.
- **Agents for other platforms.** The agent is for Linux and systemd, because it reads cgroups.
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

- **Where does the list of units live?** The plan puts it in Bastion, so an administrator decides
  and a taken-over host cannot widen it. The cost is that adding an application means a change in
  Bastion as well as on the host. A file on the host would be easier and would let a root-less
  intruder on the host change nothing, but it moves the decision out of Bastion.
- **How long should a delegation last?** 15 minutes suits an application that asks at start-up. One
  that holds a client open for hours would ask again. A short life is the only revocation a
  delegation has apart from revoking its registrar.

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
exchange with them. Tests for delegations: a unit not in the list is refused and audited; a delegation is never wider
than its unit's entry or its registrar; it cannot make another; it expires; it stops when its
registrar or parent credential is revoked; and a header naming another namespace is refused. For
the agent, a test of the unit lookup against recorded `/proc/<pid>/cgroup` files, including a
sub-cgroup, a user session and a path that is not a service; and one that a client over the socket
is refused when its pid has no unit. An in-process test in `oath-interop` runs the agent against
Bastion, with the peer lookup replaced. Before a host depends on it, a run on a real host with two
units, each of which must be refused the other's namespace, and a manual run through a real proxy: the
`Bastion-Namespace` header must reach Bastion unchanged, and nothing else on the path may set it.

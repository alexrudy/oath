# Grants: a common permissions model

**Status: Partly built.** The `oath-grants` crate, and grants on Bastion's publishers and minted tokens, are built. An administrator manages them through the JSON API or the web UI: each client's grants schema, the grants on each publisher's form, and a `/grants` overview that filters by client, kind and a name the grants cover. No service reads the claim yet. Bintainer, sysdmon and systowd each have their own
permissions code, and Bastion hands them only scope strings.

**Scope of the first version:** workloads only, meaning CI jobs that exchange a platform token for
a Bastion token. People (accounts, invitations, web sessions) are out. They keep working as they do
today, and nothing here changes how they sign in or what they may do.

## Problem

Three services decide what a caller may do, and each does it with its own code:

| | Permissions | Target | Grant text |
|---|---|---|---|
| bintainer | `read publish register manage deploy admin` | `*`, `org/*`, `org/repo`, `host:NAME` | `target=perm,perm` |
| sysdmon | `read logs operate enable host` | `*`, `prefix*`, `host` | `host=perm,perm` |
| systowd | `read apply` | the agent itself | none |

The shape is the same in all three. A permission enum is paired with a target pattern, and a
grant is a target with a set of permissions. The parser, `Display`, error type, "empty grant is
a mistake" rule, and "scopes only narrow grants" rule are written separately in each. A route
table maps each route to a requirement, and a route missing from the table is refused. The code
is close to copied, and the copies have already drifted (the host patterns do not agree).

Bastion's side is thinner. A trusted publisher carries `scopes`, which Bastion "does not
interpret": they are "the vocabulary of the client that consumes the token". So each app must
translate scopes into its own grants, and rules that say *who gets what* live in the app (bintainer's
stored trust rules, systowd's and bintainer's `rules` config, each with `claim_prefix`), where
Bastion cannot validate or audit them.

We want Bastion to hold what a caller may do, in a form richer than a scope string, and
the apps to read it without a call back to Bastion. Every one of these services already needs
Bastion in production, so depending on it is acceptable.

## Decisions

### A grant is a resource kind, a target and a set of actions

```
grant   = { kind, target, actions }
```

`kind` names the sort of thing (`repository`, `host`), `target` is a pattern over things of that
kind, and `actions` is a non-empty set of that kind's actions. This is the shape of RFC 9396
(`authorization_details`): `type`, `locations`/`identifier`, `actions`. Using its names for the
wire form keeps the claim from being a private format, and the registered claim name for the
standard is `authorization_details`. We use that name in tokens.

Roles that are not grants (bintainer's `admin`) stay out. A schema simply does not list them, so
a grant that names one is refused as an unknown action.

### Each app declares a schema, and Bastion validates against it

A schema lists the app's kinds. For each kind it names the actions, in the order they are written, and
the pattern type used for targets. Bastion keeps one schema per client. That gives the admin UI
and API what they need to check a grant when it is created, so an invalid grant is refused
there, and not found later by an app that cannot read it.

The app builds its own schema from the same types at startup and compares it with the one
Bastion holds (or simply uses it), so the two cannot drift.

### Patterns belong to the kind

Today the two host patterns disagree: bintainer's is `*`, `*.domain` or a DNS name, and sysdmon's
is `*`, `prefix*` or a name. A single glob would change what existing grants match, which is the
one thing a permissions change must not do. So a pattern is a property of the kind: the schema names
a matcher (`repository`, `dns-host`, `name-prefix`), and the shared crate provides each. An app
that needs another adds one. Each matcher's syntax and its tests are ported from the code that
has it today.

### Evaluation is local, and narrowing is shared

An app verifies the token, reads the claim, and asks
`grants.allows(kind, target, action)`. There is no call to Bastion per request.

A token may carry a subset of what its subject holds. Bintainer's scopes already work this way
(a scope narrows an account's grants), and sysdmon's and systowd's do too. The shared crate
provides `narrow(grants, requested)`, so that rule is written once, and defined as "the subset of
`requested` that is covered by `grants`".

### The route table stays in each app

Which route needs which action is the app's own knowledge, and its "unknown route is refused"
property is worth keeping where the routes are. The shared crate provides the requirement types
and the check, not the tables.

### What to list is the app's decision

Bintainer shows a caller only the repositories they may read. That is not something Bastion
decides or the shared crate enumerates: the app knows its own repositories, and asks the grants
about each, with the same `allows` it uses on a request. The crate has the matching and the app
has the data, so there is nothing more to add to the crate for listing.

### Grants have no domain: the client is the domain

Bintainer's stored CI trust rules each name a domain (or every domain), so that a staging
server cannot be commanded by production's CI, or the reverse. Its plan
(`bintainer/docs/ADMIN_PLAN.md`) already gives each domain its own Bastion clients, including a
CI publisher, and its own token audience, so that the admin service rejects a token meant for
another domain.

A Bastion trusted publisher already belongs to one client, and the token it mints is for
that client. So the publisher's client is what separates domains, and a grant needs no domain
field. Bintainer's per-domain rule becomes a publisher on that domain's client.

An "every domain" rule has no equivalent, and we drop it. To trust one repository in several
domains, create a publisher in each client. That is more typing, and it is the better default: a
rule that reaches production should say so. If it proves too tedious, Bastion can offer a
"create on these clients" convenience, which would still store one publisher per client.

Existing stored rules are moved by hand, or by a one-off script that writes a publisher for each
(domain, rule) pair. A rule for every domain becomes one per domain.

### Scopes keep being emitted, for now

A minted token carries the `authorization_details` claim and also the scope strings it carries
today, derived from the grants. An app moves to grants when it is ready, and the scopes stay as the
fallback until none read them.

### A client which acts as itself

A service which is not a person or a CI job, such as a program on a server, gets its token with the
client credentials grant. That token says which client it is (`sub` is `client:<id>`) and carries no
grants. The client it calls holds a record of what each such client may do there, checked against
its grants schema, and asks Bastion:

```
GET /api/clients/{client}/clients/{subject}/grants
```

It asks as it does about a person (see [PEOPLE_GRANTS.md](PEOPLE_GRANTS.md)): only as itself, with
its secret or service secret, and it may keep the answer for a short time
(`PeopleClient::client_access`). A subject which is unknown, disabled or public is not active. The
grants are not put in the token, so that withdrawing one reaches a long-running service on its
next question.

The records are set with `PUT /api/clients/{client}/client-grants/{subject}` by an administrator,
or by a registrar which has `{client}` in its namespace, under a schema that a registrar set. A
declaration lists them on the client they are in:

```toml
[[clients]]
id = ".registry"
# ...

[[clients.client_grants]]
client = ".agent"
grants = [{ type = "repository", identifier = "me/*", actions = ["read"] }]
```

`{subject}` may be in any namespace, as `client = "stg.agent"` would be here. Whoever controls a
client decides what may be done in it, and being given grants lets a client do nothing anywhere
else. Nobody has to hold both namespaces, so a service on one host can give access to those on
another.

- **In the registrar's own namespace, the subject must exist** and be confidential, so that a
  mistake in an id is refused. A registrar key which reaches only one client there answers only for
  that one, and any other id is treated as outside.
- **Outside it, the grants are kept whatever the id,** and the answer does not say whether there is
  such a client. So the two may be declared in either order, but a mistake in an id is not reported.
  The grants have no effect until there is a confidential client with that id, and it then has them.
- **The client's page shows the records which have no effect,** and why: the subject is not
  registered, is public or is disabled.

An administrator can also set them on web pages. A client's page lists the other clients which have
grants in it, `/clients/{client}/client-grants` offers the clients to add, and
`/clients/{client}/client-grants/{subject}` edits one record. They use the same checks and audit as
the API. A record made by someone else while the form to add one was open is shown, not replaced.

Deleting either client deletes the record. One made again with the same id has no grants until they
are set again.

## Where it lives

A new module in `oath-resource` is the obvious home: it already holds `ClaimMatch`, and the apps
already depend on it. But `oath-resource` brings JWT verification and an HTTP stack, and Bastion
needs the grant types to store and validate grants without any of that. So the pure types
(`Grant`, schema, matchers, `allows`, `narrow`, parse and display) go in a new crate, `oath-grants`,
with no I/O. `oath-resource` re-exports it and adds the step that reads the claim out of a
`Verified` token. `bastion-api` carries the wire form for the publisher endpoints.

## What changes in Bastion

- A trusted publisher holds grants, with the scopes derived from them. Existing publishers keep
  their scopes and have no grants until someone sets them.
- The publisher's claim rules get the pinning check (`repository`, plus `ref`, `environment` or
  `job_workflow_ref` for GitHub). It is a property of the issuer, so GitHub's names are a profile
  of the issuer and not a constant, as in `ClaimMatch::validate_pinned` today.
- Minted tokens carry `authorization_details`. `forward_claims` stays, for an app that still
  wants a forwarded claim to decide something a grant cannot say.

### Registrars and schemas

A registrar may define the schema of its own clients, and set publisher grants under a schema a
registrar set. Bastion records whether a registrar or an administrator set each schema. A
registrar cannot replace an administrator's schema, or change grants under it, because its
ceiling is in service scopes and does not bound grants. An administrator setting a schema takes
it back. Schemas that existed before this record are administrator-owned.

## Migration

1. Extract `oath-grants` from bintainer's `permission.rs` and sysdmon's `auth/grant.rs`, porting
   the pattern tests of both. Nothing else changes, and no app has to move.
2. Add grants to Bastion's publishers and the claim to minted tokens, with scopes still emitted.
3. Move one app's CI trust rules (bintainer first) to read the claim, and retire its `rules`
   config and stored rules once existing ones are re-created as publishers.
4. Move sysdmon and systowd.

Each step can ship alone, and steps 2 to 4 leave the old path working until the end. People are
not part of any step.

## Out of scope

- **People.** Accounts, invitations, per-domain account grants and web sessions stay in the apps.
  A person with many repositories could make a very large token, so a claim may not suit them,
  and that needs its own design, which is in [PEOPLE_GRANTS.md](PEOPLE_GRANTS.md). Nothing in this
  one should make it harder: the grant type and the matching are the same, and only where they
  come from would differ.
- **Staleness.** A changed grant does not reach a token already minted. For CI tokens that last
  minutes this is accepted, and no introspection is planned.

## Open questions

- **Does each domain really have its own publisher client today?** The plan says so, and
  bintainer's records are already per domain, but I have not checked that a deployment is set up
  that way. A deployment where two domains share a client would need to split it first.
- **Standalone use.** A systowd agent run without Bastion has no source for grants. It keeps its
  local `rules` for now, which means `ClaimMatch` stays as it is.
- **Dropping the scopes.** There is no date, and it depends on every app having moved.

See also [SCOPES.md](SCOPES.md) and [TRUSTED_PUBLISHING.md](TRUSTED_PUBLISHING.md).

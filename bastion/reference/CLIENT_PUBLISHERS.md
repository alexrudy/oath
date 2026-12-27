# Managing a client's trusted publishers without an administrator

**Status: proposed. Steps 1 to 4 are built, and the role and the ceiling are on the admin pages as
well as in the API. Step 5's tests are written for what exists.** Written 2026-12-15. It continues
[PEOPLE_GRANTS.md](PEOPLE_GRANTS.md), which says only Bastion administrators change a person's
access and that delegation can be added later without changing what is stored. This is that
delegation, for one thing: a client's trusted publishers.

## Problem

Only an administrator (a session, the local token, an API token) or a registrar with the
`publishers` operation may create, change or delete a client's trusted publishers. A registrar's
namespace is broad, and there are no nested namespaces, so it is the wrong tool for "this person
looks after this one service". The person who runs a service should be able to say which CI
systems may publish to it.

## Decisions

### A person manages a client if their record for it holds a Bastion role

A record is `(account, client) -> { grants, roles }`. A role named `bastion:publishers` in it
means the account may manage that client's trusted publishers. It is not in the client's grants
schema and a schema may not declare it: the schema is the client's vocabulary and is what bounds a
publisher's grants, so a manager must not be able to rename or add roles. Roles in the
`bastion:` namespace are Bastion's, are never listed in the service-facing answer, and only an
administrator may put one in a record.

This reuses the account grants API, its audit trail and its pages, instead of a second table of
managers.

### A scope says the person let the application act, the role says they may

`bastion:client:publishers` is a self-service scope (not reserved), granted by the person on the
consent page, like `bastion:account`. A request needs the scope, and a record holding the role for
the client **the token was issued to**, which must be the client in the path. A token issued to
one client never manages another's publishers. The token's audience does not pick the client. See
"Audience" below.

### The client's own service makes the request

A manager's request also carries the client's secret (a public client's
[service secret](PEOPLE_GRANTS.md#a-public-client-may-hold-a-service-secret)) in the
`Bastion-Service-Secret` header. The person's token says who is acting, and the secret says the
client's service is the one asking. Without it, a person could take their token and call Bastion
directly, skipping whatever the service checks first. A client with neither secret has no managers.

### Bastion does not limit what a manager configures

A manager may create, change and delete the client's publishers as an administrator may: any
enabled issuer, claims, scopes that are not reserved, and grants that fit the client's schema.
Which person may publish what (who owns which repository, say) is the service's knowledge, so the
service checks it, for the claims and the grants both, before it sends the request. Bastion trusts
the service with every publisher of that one client.

A manager cannot edit the grants schema, secrets, resources or redirects, or delete the client.
Those stay with administrators and registrars.

### The publisher ceiling

A *publisher ceiling* on a client records the issuers, claim prefixes, longest lifetime and scopes
its publishers are expected to stay within. Publishers over it are flagged and keep working. It
limits nobody: it was built to bound managers, before the client's service vouched for their
requests. An administrator sets it. A registrar that has the `publishers` operation may set it for
its own clients, with scopes bounded by the registrar's service scopes, but only one that none set
or a registrar set. Who set it is kept with it.

### Audience

A user's token for Bastion has Bastion's issuer as `aud` (RFC 8707): Bastion refuses any token
for another resource. A client lists Bastion's issuer among its `resources` to ask for one, and
must make a separate authorization request, since a token names one resource and a refresh
cannot change it. Bintainer's side is in its `docs/plans/BASTION_PUBLISHERS_PLAN.md`.

## Steps

1. The scope `bastion:client:publishers`: defined, described on the consent page, and written up
   in `SCOPES.md`. Like `bastion:account` it is not advertised in `scopes_supported`, which lists
   only `openid` and `email`.
2. The reserved role `bastion:publishers`: accepted in a record without the client having a
   schema, refused in a schema, left out of the service-facing answer, assignable only by an
   administrator.
3. The publisher ceiling on a client: stored, set by administrators and registrars through
   `/api/clients/{id}/publisher-ceiling`, shown in the client's details, with publishers over it
   flagged. On the client page, and at `/clients/{id}/publisher-ceiling`, which edits it. The
   account pages give the role, and a client with no grants schema may hold it (and only Bastion's
   roles).
4. A caller for a user's token with the scope and the role, sent with the client's secret, and
   limited to the `publishers` operation. It is `PublisherAccess`, which the publisher routes take
   instead of `ClientAccess`: it accepts whoever `ClientAccess` does, and also a manager. Every
   other client route keeps `ClientAccess`, which never produces a manager, so a route reaches one
   only by asking for it. A manager sees only the client the token was issued to (any other is a
   `404`), and may read but not write the ceiling.
5. Tests: a token without the role, or a role without the scope, is refused; so is a request
   without the client's secret, or with a token issued to another client; a manager cannot change
   the ceiling or the schema or grant the role; a publisher's token and a client-credentials token
   are refused.

## Not decided

- Whether a client may also be limited to certain managers' *own* publishers. Not needed yet.
- Finer roles (reading publisher activity apart from editing). The namespace leaves room.
- Whether a record for a client with no schema should be allowed at all besides Bastion roles.
  Step 2 allows only Bastion roles there.

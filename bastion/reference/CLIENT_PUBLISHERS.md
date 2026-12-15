# Managing a client's trusted publishers without an administrator

**Status: proposed. Steps 1 to 5 are built, and the role and the ceiling are on the admin pages as
well as in the API. Step 6's tests are written for what exists.** Written 2026-12-15. It continues
[PEOPLE_GRANTS.md](PEOPLE_GRANTS.md), which says only Bastion administrators change a person's
access and that delegation can be added later without changing what is stored. This is that
delegation, for one thing: a client's trusted publishers.

## Problem

Only an administrator (a session, the local token, an API token) or a registrar with the
`publishers` operation may create, change or delete a client's trusted publishers. A registrar's
namespace is broad, and there are no nested namespaces, so it is the wrong tool for "this person
looks after this one service". The person who runs a service should be able to say which CI
systems may publish to it, within limits an administrator sets.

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
consent page, like `bastion:account`. A request needs both: a user's token holding the scope, and a
record holding the role for the client in the path. The token's audience does not pick the
client. See "Audience" below.

### A client has a ceiling for its own publishers

A registrar's ceiling bounds what it may give a client. A *publisher ceiling* on a client bounds
what its managers may configure, and has the same shape of rule: set by someone above it, checked
when a manager writes, and not retroactive.

It holds the issuers a publisher may use, claims every publisher must require (at least these
keys, optionally pinned to a value or prefix), a longest lifetime, and the scopes a publisher
may carry. **Without a ceiling a manager may do nothing**, so existing clients do not change.
An administrator sets it. A registrar that has the `publishers` operation may set it for its own clients, and the scopes in it are bounded by the registrar's service scopes, as a publisher's scopes already are. (A registrar's ceiling holds nothing else that applies, and it could already create any publisher it likes.)

A manager cannot edit the ceiling, the grants schema, secrets, resources or redirects, or delete
the client. Those stay with administrators and registrars.

The ceiling does not bound a publisher's **grants**, which decide what its tokens may do at the
service, so a manager may not set or change them: a new publisher has none, and a replacement
sends back what is there. An administrator or a registrar sets grants, within the client's schema.
Bounding grants in the ceiling would let managers set them, and is left for when someone needs it.

A registrar may set, replace and remove a ceiling, but only one that none set or a registrar set,
as it may a grants schema. A ceiling an administrator set is the administrator's to change. Who set
it is kept with it.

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
4. A caller for a user's token with the scope and the role, limited to the `publishers`
   operation. It is `PublisherAccess`, which the publisher routes take instead of `ClientAccess`:
   it accepts whoever `ClientAccess` does, and also a manager. Every other client route keeps
   `ClientAccess`, which never produces a manager, so a route reaches one only by asking for it.
   A manager sees only the clients it holds the role on (any other is a `404`), may read but not
   write the ceiling, and may write nothing on a client with no ceiling.
5. Enforcement of the ceiling in `create_publisher` and `put_publisher` for that caller: a
   publisher over it is a `403` saying why. Built with step 4, since a manager without it could
   write anything.
6. Tests: no ceiling is refused; a publisher over the ceiling is refused; a token without the
   role, or a role without the scope, is refused; a manager cannot change the ceiling or the
   schema or grant the role; a publisher's token and a client-credentials token are refused.

## Not decided

- Whether a client may also be limited to certain managers' *own* publishers. Not needed yet.
- Finer roles (reading publisher activity apart from editing). The namespace leaves room.
- Whether a record for a client with no schema should be allowed at all besides Bastion roles.
  Step 2 allows only Bastion roles there.

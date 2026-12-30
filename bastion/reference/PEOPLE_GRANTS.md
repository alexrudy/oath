# Grants for people

**Status: Step 1 built.** Bastion's store, API, schema roles and the service's question exist. A service asks with `bastion_api::client::PeopleClient`. It continues [GRANTS.md](GRANTS.md), which covers CI
workloads: there, a trusted publisher holds grants and Bastion puts them in the token it mints.
This is the same for people, and it is a different problem, because a person's access changes while
their session lasts, and their access is looked after by someone.

## Problem

Bintainer and sysdmon each keep their own accounts for people. An account is keyed by the identity
provider and the `sub` it gave (for a person who signs in through Bastion, Bastion's account id),
and holds a role, a disabled flag and grants. Each has its own web pages and API for editing them,
and bintainer also has invitations, per-domain grants, an admin service and backups of all this.

That works, and has three costs:

- **Several places to manage access.** To see what a person may do, or to remove them, an
  administrator visits each service.
- **Disabling a person in Bastion does not reach the services.** A service verifies a token's
  signature and expiry. A disabled account's token keeps working there until it expires, which for
  a command line sign-in is twelve hours, and the account's grants stay in the service's database
  for good.
- **The same account code, written again for each service.** It is the code `oath-grants` removed
  for workloads.

We want Bastion to hold a person's grants for each service, and the services to ask.

Bintainer will rely on Bastion completely for people: Bastion is the only identity provider for
them, and it is the only place their access is kept. That is what makes this worth doing, since
none of bintainer's account code is left over for some other provider.

## Decisions

### Grants belong to an account and a client

A record holds one account's grants for one client, in the form a publisher's grants have, and
the roles it has there:

```
(account, client) -> { grants: [Detail], roles: [name] }
```

It is checked against the client's grants schema, the same one the client's publishers are. A
client is a service, or one domain of it (see [GRANTS.md](GRANTS.md): the client is the domain), so
a person's access to staging and to production are separate records, as they are today.

A person's access is made when an administrator sets it. There is no consent step: consent is how a
person lets an application act as them, and these are what they may do.

### Roles are not grants, and the schema lists them

Bintainer's `admin` is a role: it is never part of a grant, and a workload can never have it. The
schema gets a list of role names beside its kinds. A person's record may hold roles from it, and a
publisher has none. Bastion stores the names and nothing more. What a role allows is the
service's to decide.

### A service asks for them by account, and does not read them from the token

For workloads the grants are in the token, because it lives for minutes and is made for one job.
A person's token is different. It lasts hours and is renewed, it is sent with every request, and
what it says would be out of date the moment an administrator changed it. A person with access to
many repositories also makes it as large as their grants.

So the service verifies the token as it does now, which tells it who the caller is, and then asks
Bastion what that account may do:

```
GET /api/clients/{client}/accounts/{account}/grants
```

It is answered only to that client's service, and only about the client's own record. A
confidential client authenticates with its secret, and a public one with its service secret (see
below). The answer says whether the account is active, and gives its grants
and roles. A disabled account is inactive, and the service treats it as nobody.

Bastion keeps no cache. It answers from its SQLite database, which is fast enough that the answer
needs no memory in front of it.

A service may keep an answer for a short time, and by default does not. The cost of asking is the
round trip, not Bastion's work: one page can make ten API calls, each of which needs the answer.
`PeopleClient::caching` keeps each account's answer for as long as the service chooses. About a
minute covers a page load. Calls which arrive together share one question.

What the service chooses is how long a change may take to reach it:

- Without a cache, a withdrawn grant or a disabled account stops working on the next request. With
  one, it can keep working for up to that time.
- Access newly given can take as long to appear, unless the service asks again before it refuses
  someone. `PeopleClient::refresh_account_access` asks Bastion now and replaces the kept answer.
- An answer is never used past its time, even if Bastion can't be reached. Bastion is still a hard
  dependency: once the answers it gave run out, the service refuses people until it is back.
- Errors are not kept, so the service recovers as soon as Bastion does.
- Where an old answer won't do, such as before something which can't be undone, the service
  refreshes it first.

ogateway and otunnel keep answers if `role_cache` is set, and ask again before refusing anyone.

This replaces any longer-lived cache of accounts or grants in the service, such as bintainer's
account cache.

This asks about an *account*, not a *token*, on purpose. Bastion's introspection answers only about
tokens issued for the client which asks, and a person's token for the command line is issued to the
public `bintainer-cli` client, which cannot authenticate. Looking up by account also means the
service does not send people's bearer tokens anywhere.

### A public client may hold a service secret

A service wants one client for people in the browser and at the command line, and the command line
cannot keep a secret, so that client is public. It still has a server which must ask about its
people. A public client may therefore hold a **service secret**: a second credential which the
server alone keeps. It answers the question above, and with a person's token it lets the server
manage the client's trusted publishers for them (see [CLIENT_PUBLISHERS.md](CLIENT_PUBLISHERS.md)).

It is not OAuth client authentication. The client stays public, signing in is unchanged, and the
token, revocation and introspection endpoints never accept it, nor does it allow the client
credentials grant. Whoever holds it can read the grants and roles of any account in that one
client, which is what a confidential client's secret allows too. It changes nothing without the
token of a person who holds the `bastion:publishers` role.

```
POST   /api/clients/{client}/service-secret    make it, or replace it
DELETE /api/clients/{client}/service-secret
```

An administrator may do either, also from the client's page or with `bastion clients
service-secret <id> [--remove]`. A registrar may for its own clients if its ceiling says
`service_secret` (`bastion registrars create --service-secret`), since it opens people's access to
whoever holds the secret. Making the first needs only `register`, and replacing or removing it
needs `rotate_secret`. A client which registered itself may not have one. Enabling a disabled
client replaces it, unless told to keep it, as with a client secret.

A token for the person was considered instead: the server would forward it and ask about its
subject, with no secret at all. A browser session would then need to hold and refresh tokens.

### A token's scopes still narrow, and the service does that

A token which a person authorized for some scopes only may do what those allow, as well as what
their grants allow. That is each service's rule today (a scope ceiling), and stays where it is.
Scopes name actions, and grants name targets and actions, so Bastion cannot apply one to the other
without the service's help.

### Who may change them

Bastion administrators, through the API and Bastion's account pages, and nobody else. Bastion
records the change with what it was before and after, as it does for publishers, and refuses it if
it does not fit the schema. A registrar may not, for the reason in GRANTS.md: its ceiling is in
scopes.

Managing access to a service therefore needs a Bastion administrator, and there is no delegation to
a service's own administrators. For bintainer that means its pages for accounts and grants go away
(see below), and an administrator uses Bastion's. If that proves a burden, delegation can be added
later without changing what is stored.

### A role holds wherever its client is used

A client may serve several domains (it can have several redirect domains), and a record is for the
client, so a grant or role in it holds in all of them. That is the right size for bintainer's
administrator role: an administrator is one everywhere, and it is a role in the record for the
client, with no special case. Grants too are for the client, so separating staging from production
still needs them to be separate clients, as bintainer's plan has it (each domain its own audience).
An administrator for both is given the role on each client, which is a few records for a few people.

### Making an account is making its access

`POST /api/accounts` takes grants and roles for each client, so a person arrives with what they
were invited to have, and the registration link is how they claim it. This is what bintainer's
invitations are for. It replaces them for people who sign in through Bastion. An invitation
to an email address at some other identity provider has nothing to replace it.

## What it replaces

| In the service | In Bastion |
|---|---|
| Accounts keyed by (provider, sub) | The account, with its grants for the client |
| `role = admin` | A role from the client's schema |
| `disabled` | The account's status |
| Invitations | Grants given when the account is made |
| Admin pages for grants | Bastion's account pages |
| Per-domain grants | One record for each client |
| Grants "for every domain" | Not supported, as for publishers |

## Data

One table: `account_grants`, with `account_id`, `client_id`, `grants` and `roles` (JSON, as for
publishers), `updated_at` and `updated_by`, and the pair of ids unique. Deleting an account or a
client deletes its records. Changing a client's schema is refused if any record would stop fitting,
as it already is for publishers.

```
PUT    /api/accounts/{id}/grants/{client}      set the record
GET    /api/accounts/{id}/grants               every client's record
GET    /api/clients/{client}/grants            every account's, for the client
DELETE /api/accounts/{id}/grants/{client}
GET    /api/account/grants                     a person's own, read-only
GET    /api/clients/{client}/accounts/{id}/grants    the service's question (above)
```

## How a service moves

1. **Bastion first.** The store, the API, the schema's roles, and the question. Nothing
   reads them yet.
2. **Copy, then compare.** The service gets a command which writes its accounts into Bastion
   (grants and roles, one client for each domain). Then it asks Bastion on every authentication as
   well as using its own records, and logs where they differ. Nothing changes for anyone.
3. **Switch.** A setting says to believe Bastion for people. The service's own grants are
   ignored, and then deleted. They must not be unioned with
   Bastion's: a grant removed in Bastion would then still work.
4. **Remove the service's own account code.** For bintainer that is its accounts and invitations
   (and their storage, backup and restore), the pages and API which edit them, its admin bootstrap
   and recovery commands, its account cache, and sign-in through any provider but Bastion. Its tokens, hosts, repositories and audit of its own actions stay.

Each step can ship alone. Step 3 is the one to be careful with, and can be undone until step 4
deletes the data.

## What does not move

- **systowd.** It has no accounts: its agents read scopes from a token. Nothing moves.
- **Sessions.** A service's own browser session says who is signed in, and is unchanged. It asks
  the same question.

## Settled questions

- **Bintainer's recovery paths go away.** Bastion already has what it needs to make its first
  administrator, so bintainer's own (`bintainerd admin`, the claim code, and `admin_subjects` in
  config) are removed in step 4. We accept that bintainer is closed to people while Bastion is
  down, and do not keep a way in that bypasses Bastion.
- **Large numbers of accounts.** The question is cheap for one account, and SQLite makes it cheap
  to ask often. A page which lists many accounts (a repositories page for an administrator) uses
  the by-client listing, which is one request, and not one question for each.

## Out of scope

- **Requesting narrower grants in a token** (RFC 9396 in the authorization request) is the standard
  way for a client to ask for less than a person has, and could replace scope ceilings. It is
  mostly supported today, and is not part of this design.

See also [GRANTS.md](GRANTS.md), [SCOPES.md](SCOPES.md) and [API.md](API.md).

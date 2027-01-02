# One audit log for every service

**Status: Partly built.** The store, the endpoint and the client in `bastion-api` exist (steps 1 and 2
of the [order of work](#order-of-work)), the audit page says which service sent an entry and can be filtered.
Filtering by account, links to the page and `GET /api/audit` do not exist yet, and no service sends
entries.

A service sends its audit entries to Bastion, which keeps them beside its own. The service writes
each entry to a small **outbox** in its own database, in the transaction that makes the change, and
delivers it afterwards. Bastion being down never stops or loses an entry.

## Problem

Bastion says who a person is and what they may do in each service. What they then did is recorded
somewhere else, or nowhere:

- **Bintainer and sysdmon each have a log**, with a table, a page and a retention rule of their own.
  Their columns differ. Other services only write to the journal.
- **One question needs several places.** "What did this account do last week?" means visiting every
  service, and matching its identities by hand.
- **A service can rewrite its own history.** Whoever takes over a service also has its log.

## What belongs in it

An entry says that someone **changed something, or was refused**, where an administrator might later
ask who did it: a change to access, settings or hosts, a deployment, a deletion, a credential issued.

These stay where they are:

- **Reads and routine traffic.** Those are for traces and metrics.
- **Anything the service reads back to decide what to do**, such as a deployment history used for a
  rollback. That is the service's data. It may send an audit entry as well.

## Decisions

### An entry

```json
{
  "id": "0199...",
  "at": "2027-01-01T12:00:00Z",
  "actor": { "subject": "0198..." },
  "via": "session",
  "action": "host.promote",
  "target": "web-1 alexrudy/app",
  "detail": "promoted from the host's page",
  "before": { "version": "11005bc" },
  "after": { "version": "170f932" }
}
```

| Field | |
|---|---|
| `id` | A UUIDv7 which the service makes. Sending an entry twice records it once |
| `at` | When it happened, by the service's clock |
| `actor` | `{"subject"}`: the `sub` Bastion issued, which is an account id, `client:<id>`, `token:<id>` or `workload:<issuer>:<id>`. Or `{"name"}`: words, for something Bastion did not identify, such as a command run on the server |
| `via` | `session`, `bearer`, `local` or `system` |
| `action` | Lower-case dotted words, such as `host.promote`. Each service has its own vocabulary, and Bastion checks only the form |
| `target` | What it was done to, in words that make sense after it is gone |
| `detail`, `before`, `after` | Optional. `detail` is text, and the others are JSON |

Bastion adds three things which the service cannot set: the **client** which sent it, when it was
**received**, and a **label** for the subject, such as an account's email address. The label is
looked up once, on receipt, so that it outlives the account. A subject Bastion doesn't know is kept
as it is: the account may have been deleted before the entry arrived.

An entry never holds a secret. Neither side can check that, so it is a rule for whoever writes one.

### A service authenticates as it does to ask about a person

```
POST /api/clients/{client}/audit
{ "entries": [ ... ] }
```

It uses the client's secret, or a public client's
[service secret](PEOPLE_GRANTS.md#a-public-client-may-hold-a-service-secret), through the same
`ServiceClient` extractor. Services that use `PeopleClient` have this credential already. A client
may write only under its own id. There is no route to change or delete an entry.

The client also needs a new capability, `bastion:admin:audit:append`. Until now a service secret
only read, and this keeps it so for clients that nobody chose to let write. A registrar can declare
the capability if its [ceiling](REGISTRARS.md#ceilings-for-namespaces) has it, so no one has to edit
clients by hand.

The answer lists what happened to each entry:

- **`recorded`**, which is also the answer for an entry that was recorded earlier.
- **`refused`**, with a reason, for one which can never be accepted, such as a malformed action.

One bad entry therefore doesn't hold up those behind it. Any other failure is for the whole request,
and the service sends it again.

### The service keeps an outbox

Bintainer and sysdmon write an entry in the transaction that makes the change, so neither happens
without the other. Bintainer also records a deployment before it sends the command, and sends
nothing if it can't. A call to Bastion can't take part in a service's transaction, so replacing these
with one would lose something:

| | Bastion is down | The service stops after the change |
|---|---|---|
| Call Bastion, ignore a failure | The entry is lost | The entry is lost |
| Call Bastion, refuse the change on a failure | Nothing can be changed | The entry says it happened, or is missing |
| **Write to an outbox, deliver later** | **Delivered when it is back** | **Delivered at the next start** |

The outbox is one table, `(seq, id, entry JSON, refused)`. A row is deleted once Bastion has recorded
it. A refused row stays, with its reason, and is logged as an error. The outbox is a queue and not a
second log: no page shows it, except for how many entries are waiting.

Other processes can write to it too. A command-line tool which changes the service's database adds
its entry there, and the running server delivers it.

**A service with no database calls Bastion directly**, before it acts, and refuses to act if that
fails. Such services already ask Bastion what each caller may do, so they gain little by working
without it.

### `bastion-api` does the sending

- `AuditEntry` and its parts, in the crate which both ends already share.
- `PeopleClient::record_audit(&[AuditEntry])`, which sends one batch. It is the direct call for a
  service with no database.
- `client::audit::deliver(client, outbox, added)`, a task which sends what is waiting, oldest first. It runs when
  the service signals a new entry, and every 30 seconds for entries made by other processes. It waits
  longer after each failure.

`outbox` is a trait with three methods: read the oldest entries, remove the recorded ones, mark the
refused ones. The services use different database libraries, so each implements it, and adds to the
outbox with its own transaction type. That is a table and a few statements for each service, and it
keeps every database library out of `bastion-api`.

`record_audit` also logs each entry once it is recorded, without its `detail`, `before` and `after`.
The journal then has a second copy. It has the target, so a service names a person there by their
account id and not their email address.

### Bastion keeps them in the table it has

`audit_log` gains `client_id`, `entry_id`, `received_at`, `actor_subject`, `via`, `before` and
`after`. Bastion's own
entries have no `client_id`, so a service's `client.delete` can't pass for Bastion's. The pair
`(client_id, entry_id)` is unique. A client can't use up another's ids, which a unique `entry_id`
alone would allow.

Three things were fine for a small log and must change first:

- **`Audit::recent` loads the whole table** to show 200 rows. It has to become an indexed query with a
  cursor.
- **Every audit entry causes a backup.** [Backups](BACKUPS.md) watch for the newest row, and keep a
  full copy of the database for 90 days by default. A busy service would make one a minute. The
  newest entry *from a service* should count at most once an hour.
- **Nothing limits the size.** This database also signs people in, so a service in a loop must not
  fill the disk. An entry is at most 8 KiB and a request at most 100 entries. A client may record
  about 2,000 entries in 24 hours, then gets `429` with `Retry-After`, and the rest wait in its outbox. At worst
  that is 16 MB a day, which leaves time to notice. `bastion_audit_entries_total{client,result}`
  is what to alert on.

Entries are kept for a year from when they were *received*, as Bastion's own are today. A late entry,
or a wrong clock, can't then shorten or extend that. Bintainer never deletes its entries today, so
this shortens its history.

### Reading it

- **The audit page** shows every client's entries, ordered by `at`, with filters for service, actor,
  action, target and time. Actor and target match part of the words, which also finds those with no
  account. It says when an entry arrived long after it happened. An actor given in words is
  shown as the service's claim, apart from one Bastion looked up.
- **An account's page and a client's page** link to the log with that filter set.
- **`GET /api/audit`** has the same filters, and one for an account. It needs a new scope, `bastion:admin:audit:read`. The
  existing `:read` scopes don't include it, as the log says what people did in every service.

Only Bastion's administrators can read it. A service's own audit page is replaced by a link, so
someone who is an administrator of the service and not of Bastion loses that view. Nobody needs it
now. If someone does, a client could be allowed to read back its own entries.

## What it does and doesn't prove

- **A delivered entry is out of the service's reach.** Someone who takes over the service can't
  remove or change it.
- **They can still forge new ones, and hold back those not yet delivered.** An entry is the service's
  word that a subject acted. Bastion vouches only for which client said so.
- **Whoever controls Bastion controls the whole log.** They could already grant themselves access to
  every service, but separate logs would have kept a record of its use. The copies in the journal
  are what remains.
- **Losing Bastion's database can lose up to an hour of entries**, since a service deletes what was
  recorded. The journal has those too.

## Alternatives

- **Collect logs or traces and search them.** These are sampled, dropped and expired to suit
  debugging, and a log line isn't in the transaction with the change.
- **Have Bastion fetch entries from each service.** Each service would need an endpoint, and Bastion
  an address and a credential for it. An entry would also stay in the service's hands until fetched.
- **A separate audit service.** It would need Bastion's accounts for its labels, filters and sign-in,
  and is one more thing to run.
- **A separate database file in Bastion.** It would keep the sign-in database small, with its own
  backups, at the cost of a second set of migrations and a page which merges two sources. The limits
  above make it unnecessary for now. It is the next step if the log outgrows them.

## Order of work

1. **The store**: the new columns, paged queries, and the change to what causes a backup.
2. **The endpoint**, the capability, the limits and the metric, with the types and client in
   `bastion-api`.
3. **Reading**: filters on the page, the links, and `GET /api/audit`.
4. **Sysdmon**, which records only three actions, each in a transaction. It tests the outbox cheaply.
5. **Bintainer**, which uses the rest: `before` and `after`, intent and outcome, and entries from its
   command line. Its backups watch its audit table for changes, so they need another sign of change
   before that table goes.
6. **Services with no log today**, as each needs one.

Old entries are not imported. A service keeps its old table until nobody needs it.

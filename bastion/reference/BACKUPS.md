# Backups

The database holds what can't be made again: accounts and their passkeys, clients, registrars
and the keys which sign tokens and cookies. With `[database.backup]`, the running server keeps
compressed snapshots of it in object storage.

```toml
[database.backup]
storage = "b2-env"          # or any other storage backend, such as `{ local = { path = "…" } }`
bucket = "my-backups"
prefix = ".db-backups/bastion"   # one directory for each server
interval = "1d"
keep_for = "90d"
keep_at_least = 30
```

`storage`, `bucket` and nothing else are required. Without the section there are no backups.

A snapshot is made when the server starts, within about a minute of a change to accounts,
passkeys, clients or signing keys or of an audited action, and at least every `interval`.
Audit entries sent by other services cause at most one snapshot an hour.
Failures are logged as errors. Nothing watches for them otherwise, so check `bastion db list`
after turning backups on. No snapshot is made while there are no accounts, so that an empty
replacement for a lost database doesn't push the good snapshots out.

After each snapshot, those which are both older than `keep_for` and not among the newest
`keep_at_least` are deleted.

## Protecting the snapshots

**A snapshot is as sensitive as the server.** It holds the private signing and cookie keys, so
anyone who can read one can sign tokens and session cookies as this server. It also holds
email addresses, password hashes and the hashes of client secrets and API tokens. The snapshot
is compressed, **not encrypted** by Bastion.

- Use a private bucket which nothing else reads, with server-side encryption turned on.
- Give the server a key which reaches only that bucket, or only the backup directory.
- The server deletes old snapshots, so whoever takes its key can delete them all. Object
  versioning or object lock guards against that.
- If a snapshot may have been read, treat the signing and cookie keys as stolen.

## Restoring

Run these as the server's user, with its configuration and environment (the storage
credentials).

1. Stop the server, and whatever would start it again, such as its systemd socket. A server
   started without a database makes an empty one.
2. Move the database, with its `-wal` and `-shm` files, out of the way. Keep them: their
   `audit_log` table shows what changed after the snapshot.
3. `bastion --config config.toml db list`, and choose by date. Names are UTC times. After a
   database is lost, the newest snapshot may be of its partly refilled replacement.
4. `bastion --config config.toml db restore NAME`. It refuses a snapshot which fails SQLite's
   integrity check or was made by a newer build, and never overwrites a database.
5. Check the printed accounts, clients, registrars and tokens.
6. Start the server, and correct what the list shows before others can reach it.

What a restore does:

- **Removes** issued access and refresh tokens, registration and reset links, device codes and
  unfinished sign-ins, as some were spent or revoked after the snapshot. Applications have to
  sign in again, and pending invitations have to be sent again. Session cookies for accounts in
  the snapshot keep working.
- **Brings back** anything else revoked, removed or changed since the snapshot: disabled or
  deleted accounts and clients, removed passkeys, old passwords, grants, trusted publishers,
  API and client tokens and registrar credentials.
- **Forgets** what was made since: accounts, passkeys, clients and their secrets. A client
  secret rotated since the snapshot no longer works; rotate it again.
- Records itself in the audit log.

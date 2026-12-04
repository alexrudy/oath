# oath-e2e

Runs [Bastion](../bastion) (an identity provider) and [ott](../ott) (a relying party built
on `oath`) as real processes, wired together, so the whole login can be tried in a browser.
The in-process tests in `oath-interop` cover the protocol; this covers the real binaries,
command lines and configuration files.

```sh
just e2e          # start both and leave them running; Ctrl-C stops them
just e2e-watch    # as e2e, and restart Bastion each time it is rebuilt
just e2e-smoke    # start both, sign in over HTTP, and exit (non-zero if that fails)
```

`just e2e` prints what to open:

- ott, the relying party, at <http://127.0.0.1:3000>
- Bastion, the identity provider, at <http://localhost:3100>
- a user, `alice@example.com`, whose password is printed

Click **Sign in with Bastion** on ott, sign in to Bastion, approve ott on the consent page,
and you land on ott's profile page.

## What it does

1. Copies the static configuration, `config/bastion.toml` and `config/ott.toml`, into the work
   dir.
2. Starts Bastion, which writes a short-lived administrative token to `bastion.token` in the
   work dir (`[bootstrap]` in its configuration).
3. Sets Bastion up over its API with that token, using `bastion-api`'s client: a confidential
   client for ott, and the user's account, whose password registration it completes.
4. Starts ott, with the client secret that was just issued, and lets it discover Bastion's
   endpoints and keys.
5. For `up`, prints the banner and waits. For `smoke`, walks the login:
   sign in to Bastion, start at ott, consent, follow the callback, and check ott's profile
   page shows the user. A replayed callback must be refused. So must registering a client
   with no token (`401`) or with a token that only has `openid` (`403`).
   Then it walks signing in with Tailscale, against a stand-in `tailscaled` on a unix socket
   which this tool runs (there is no tailnet): an unlinked device is refused, the user links the
   device, the device signs in and is held to its own account, and unlinking ends it. `smoke`
   turns this on with `BASTION_TAILSCALE__ENABLED`; `up` leaves it off.

Bastion is killed when the tool stops, so it does not remove or revoke its token. The token
expires within an hour, and the next run clears the work dir (apart from the database).

## Configuration

The two files in `config/` are static: the default ports, origins, and the demo settings
(password accounts, no emailed codes, insecure cookies for plain `http`). Whatever differs
on a run is passed as an environment variable, which both servers apply over their file
(`__` separates nested keys):

| Variable | Why |
|---|---|
| `BASTION_DATABASE__PATH`, `BASTION_TRACING__FILE__DIRECTORY` | the run's work dir |
| `BASTION_SERVER__PORT`, `BASTION_SERVER__ORIGIN`, `BASTION_WEBAUTHN__ORIGIN`, `BASTION_OAUTH__ISSUER` | the ports in use |
| `OTT_PROVIDER__CLIENT_SECRET` | issued by Bastion during seeding |
| `OTT_PROVIDER__EXTERNAL_ORIGIN`, `OTT_PROVIDER__ENDPOINTS__ISSUER`, `OTT_SERVER__BIND_ADDR`, `OTT_TRACING__FILE__DIRECTORY` | the ports in use, the work dir |

Variables you set yourself reach the servers too, and win over the file, but not over the
ones above. For example, `BASTION_SITE__NAME="My IdP"` or `OTT_OATH__SCOPES="openid"`.
Some settings in the files are load-bearing: the tool needs the `[bootstrap]` token, in its
default place, and a password account.

## Trying a change

`just e2e-watch` (or `oath-e2e up --watch`) checks the `bastion` binary once a second. When a
build replaces it, the tool stops Bastion and starts the new one on the same port and database,
so a browser session carries on. ott is not restarted, and keeps its client secret. Build in
another terminal with `cargo build -p bastion`, or `cargo watch -x 'build -p bastion'`.

## Logging

Both servers log through their `[tracing]` configuration, to files, so the terminal stays
quiet: `target/e2e/bastion.log` and `target/e2e/ott.log`.

```sh
tail -f target/e2e/bastion.log target/e2e/ott.log
just e2e                      # or: oath-e2e up --log-filter debug
E2E_LOG=info,oath=trace just e2e
```

`--log-filter` (or `E2E_LOG`) sets the filter of both files, in `RUST_LOG` syntax. For one
server, set its own variable, such as `OTT_TRACING__FILE__FILTER=trace`; that beats the
default in the file. Anything the servers print outside tracing, such as a panic, goes to
`bastion.stderr` and `ott.stderr`. When a run fails, the tail of all four is printed.

Everything lives under `target/e2e/` and is recreated on each run, except for the Bastion database. If `bastion.db` is there, it is kept, so accounts and passkeys survive between runs, and the demo client gets a new secret. Changes made to that client are kept too, so if you changed its redirect domains, signing in through ott may fail. Delete `bastion.db*` to start fresh.

## Options

Each is a flag or an environment variable (`oath-e2e up --help`):

| Flag | Variable | Default |
|---|---|---|
| `--bastion-port` | `E2E_BASTION_PORT` | 3100 |
| `--ott-port` | `E2E_OTT_PORT` | 3000 |
| `--bin-dir` | `E2E_BIN` | the directory `oath-e2e` is in |
| `--work-dir` | `E2E_WORK` | `e2e/` beside that directory |
| `--log-filter` | `E2E_LOG` | from `config/*.toml` |

Bastion is `localhost` and ott is `127.0.0.1` on purpose: a browser shares cookies between
the ports of one host, so the two would overwrite each other's session cookies.

# oath-e2e

Runs [Bastion](../bastion) (an identity provider) and [ott](../ott) (a relying party built
on `oath`) as real processes, wired together, so the whole login can be tried in a browser.
The in-process tests in `oath-interop` cover the protocol; this covers the real binaries,
command lines and configuration files.

```sh
just e2e          # start both and leave them running; Ctrl-C stops them
just e2e-smoke    # start both, sign in over HTTP, and exit (non-zero if that fails)
```

`just e2e` prints what to open:

- ott, the relying party, at <http://127.0.0.1:3000>
- Bastion, the identity provider, at <http://localhost:3100>
- a user, `alice@example.com`, whose password is printed

Click **Sign in with Bastion** on ott, sign in to Bastion, approve ott on the consent page,
and you land on ott's profile page.

## What it does

1. Writes `bastion.toml` and seeds Bastion through its own CLI: a confidential client for
   ott, and a registration link for the user.
2. Starts Bastion, then completes the registration (over HTTP, as the page would).
3. Writes `ott.toml` from the client secret that was just issued and a new cookie key,
   starts ott, and lets it discover Bastion's endpoints and keys.
4. For `up`, prints the banner and waits. For `smoke`, walks the login:
   sign in to Bastion, start at ott, consent, follow the callback, and check ott's profile
   page shows the user. A replayed callback must be refused.

Everything it writes is under `target/e2e/` and is recreated on each run, along with
`bastion.log` and `ott.log`.

## Options

Each is a flag or an environment variable (`oath-e2e up --help`):

| Flag | Variable | Default |
|---|---|---|
| `--bastion-port` | `E2E_BASTION_PORT` | 3100 |
| `--ott-port` | `E2E_OTT_PORT` | 3000 |
| `--bin-dir` | `E2E_BIN` | the directory `oath-e2e` is in |
| `--work-dir` | `E2E_WORK` | `e2e/` beside that directory |

Bastion is `localhost` and ott is `127.0.0.1` on purpose: a browser shares cookies between
the ports of one host, so the two would overwrite each other's session cookies.

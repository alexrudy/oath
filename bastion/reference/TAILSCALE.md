# Signing in with Tailscale

**Status: Built, not yet tried against real Tailscale.** The `whois` client, both transports, the
session method, linked identities, the JSON routes, the login and account pages, and a smoke
test of the real Bastion against a stand-in `tailscaled` (`just e2e-smoke`). The pages' script
has been read, not run in a browser. Nothing here has met a real `tailscaled` or Tailscale app,
and the App Store app's `lsof` output is a guess at its shape.

## Problem

Someone on the same tailnet as Bastion has already proved who they are to Tailscale, with a
device key and their identity provider. Today they must still tap a passkey to use Bastion. For
a Bastion that is only reachable over a tailnet, that second step adds little. We want a
"Sign in with Tailscale" path that trusts Tailscale's answer to "who is the device at this
address?".

## How Tailscale answers

`tailscaled` has a LocalAPI on a unix socket. `GET /localapi/v0/whois?addr=<ip:port>` names the
node and user behind a tailnet address: the user's stable numeric `ID`, `LoginName`,
`DisplayName`, and the node's `Name` (which ends in the tailnet) and `Tags`. Tailscale's
`cmd/nginx-auth` is a small service that does this for nginx's `auth_request`. It takes the
client's address from `Remote-Addr` and `Remote-Port` headers, refuses tagged nodes (they have no
person), takes the tailnet from the node name, and can require an expected tailnet.

The LocalAPI is not a stable, documented interface. We depend on only the fields above, and test
against recorded responses.

## Decisions

### Bastion asks `whois` itself

Bastion looks up the peer address, rather than trusting headers a proxy set (`nginx-auth`'s
output, or the `Tailscale-User-Login` headers of `tailscale serve`). A header is only as
trustworthy as every path that can reach Bastion. A `whois` answer is only as trustworthy as the
client address we give it, and Bastion already has a rule for that: `bootstrap.client_addr`
(`ClientAddrConfig`) and `LocalPolicy` in `auth/local.rs`. We lift that into a shared resolver
and reuse it, with its existing property that forwarding headers are refused unless configured.

A loopback or unix-socket peer is not a tailnet identity. So `tailscale serve` in front of
Bastion works only if the proxy also forwards the real address through a configured source.

### Trying it on one machine

Browsing Bastion at `localhost` makes every request a loopback one, which `whois` knows nothing of.
There are two ways to try Tailscale on the machine you are on.

* **Browse at the machine's tailnet address**, its `100.x.y.z` or MagicDNS name, with Bastion
  listening on it. The peer address is then the machine's own tailnet address, and `tailscaled`
  answers `whois` for its own node like any other. This needs no setting, and is the way to
  check a real setup. Passkeys need a secure context, so sign in with a password (or use
  `tailscale serve` for HTTPS) to link.
* **`tailscale.loopback_is_this_node = true`** takes a direct request from loopback for this
  machine's node. Bastion asks `tailscaled` for the machine's own address (`/localapi/v0/status`)
  and runs `whois` on that. It is off by default and **not for production**: behind a reverse
  proxy on the same machine every request is from loopback, and this signs everyone in as the
  person who owns the node. It does not apply to a request with forwarding headers, and Bastion
  logs a warning at startup when it is on.

### It makes a limited session cookie, and nothing else

`POST /api/auth/tailscale` (whois, then the same `bastion-id` cookie a passkey login sets, with
`return_to` handled as for passkeys). Every extractor stays as it is: `cookie_user` remains the
one way a person is authenticated. We do not authenticate each request by address, as
`nginx-auth` does. That would make every route ambient-credential, with the CSRF and
audit-layer implications this repo has been careful to avoid.

The cookie's `Session` records how the person signed in: `passkey` or `tailscale`. A cookie
from before this change has no method and reads as `passkey`, so nobody is signed out. A
Tailscale session is a person acting for their own account, and no more:

| | Passkey session | Tailscale session |
|---|---|---|
| Approve an OAuth consent (authorization grant) | yes | yes |
| Own-account routes (`Account<S>`): list and revoke authorizations | yes | yes |
| Administrative routes (`Admin<S>`) | if an administrator | **no** |
| `RecentAdmin`: create an API token | if just signed in | **no** |
| Add or remove a passkey, change a password | yes | **no** |

An administrator who signs in with Tailscale holds a session with no administrative rights, and
signs in again with a passkey to use them. There is no `allow_admin` switch: the useful part of
this limit is that it has no exceptions. Enforcement is in the extractors (`Admin<S>`,
`RecentAdmin`, and the credential-changing routes), which check the method before the account's
rights, and a test per route class.

### Linked identities, not matching emails

A new table links an account to `(tailnet, tailscale_user_id)`. Matching `LoginName` to the
account's email is rejected: login names change, a tailnet's identity provider may not verify
email, and a shared-in node comes from someone else's tailnet. Linking is done by a person
who is already signed in with their account's own credential: "Link this Tailscale identity" calls
`whois` on that request, so it links the device they are using, to their own account and no other.
An administrator may unlink, but not link: the LocalAPI can name only the device in front of it, so
it cannot turn a login name into an identity. There is no auto-creation of accounts.

Refused, each as the same `401` so nothing is learned: a tagged node; a shared-in node (no
tailnet); a tailnet not in `allowed_tailnets`; an identity with no link; a disabled account.

### Configuration

```toml
[tailscale]
enabled = false                                  # off by default, like API tokens
transport = "socket"                             # or "macos"; see macOS below
socket = "/var/run/tailscale/tailscaled.sock"    # for transport = "socket"
allowed_tailnets = ["example.ts.net"]            # required when enabled; no default
client_addr = { kind = "connection" }            # as bootstrap.client_addr
# loopback_is_this_node = false                  # trying it on one machine only; see below
```

## Work

1. **Client address**: extract the resolver from `auth/local.rs`; `bootstrap` uses it unchanged.
2. **`whois` client**: a small `auth/tailscale.rs` behind a trait, with a unix-socket
   implementation (hyperdriver, which can connect to a unix socket) and a fake for tests. Parse into our own type with only the fields above.
3. **Session method**: add the method to the cookie `Session`; make `Admin<S>`, `RecentAdmin` and
   the credential routes refuse a Tailscale session.
4. **Storage**: a `tailscale_identities` table and repository (Toasty entity and migration).
5. **macOS transport**: `transport = "macos"` with the two discovery paths above, each tested
   against recorded files and `lsof` output, and the retry on a stale port or token.
6. **Endpoints**: sign in; link and unlink own identity; admin list and unlink. Add them to
   `API.md`, `bastion-api`, and the login page (`login.js`).
7. **Tests**: unit tests of each refusal against the fake; a test that a header cannot stand in
   for the peer address; `oath-e2e` against a fake LocalAPI socket.

## macOS

macOS has no single answer, because there are three ways to run Tailscale. Tailscale's own
client (`safesocket/safesocket_darwin.go`, `client/local/local.go`) tries them in this order, and
we would copy it:

1. **The App Store app** is sandboxed and serves the LocalAPI on a random `127.0.0.1` port.
   The port and a token are written to a file the app creates inside its sandbox container,
   named `.tailscale.ipn.macos/sameuserproof-<port>-<token>`. Tailscale finds it by running
   `lsof -n -a -u<uid> -c IPNExtension -F` and reading the port and token out of that
   file's name. The process must run as the same user as the app.
2. **The standalone (system extension) app** writes `/Library/Tailscale/ipnport`, a symlink
   whose target is the port, and `/Library/Tailscale/sameuserproof-<port>`, which holds the
   token. The file is root-owned and readable by group `admin`, so Bastion must run as an
   administrator user. The files can be stale, so Tailscale checks the port accepts a connection.
3. **Open-source `tailscaled`** (Homebrew, or built from source) uses a unix socket, the same as
   Linux. This needs nothing extra.

For 1 and 2, every request is plain HTTP to `127.0.0.1:<port>` with HTTP Basic auth: an empty
user name and the token as the password. The port and token change when the app restarts, so
Bastion reads them again after a failed request instead of caching them for good.

So support is a `transport` setting: `socket` (the default, covers Linux and 3), or `macos`,
which tries 1 then 2 and, if neither works, fails with a message that names both. All three are
in scope.

The `lsof` step in 1 is the fragile one: it parses a file name that Tailscale does not document
as a contract. We contain it:

- One function does the discovery, returning a port and a token, with the parsing tested against
  `lsof` output written in the shape Tailscale's client looks for. It has **not** been
  checked against a real App Store app: replace it with a recording when there is one. If
  Tailscale changes the name, that function and its test are all that change.
- The `lsof` path is `/usr/sbin/lsof`, not looked up on `PATH`, and it is run with no shell.
  The token is a credential: it is never logged, and the port is logged only at debug.
- `lsof -u<uid>` finds only the app of the user Bastion runs as. Bastion running as a
  different user from the logged-in one will not find it, and the error says so.
- The port is checked with a connection before it is used, as Tailscale does for 2, since the
  files can outlive the app.

## Registering clients from a tailnet

`[oauth.registration]` can let a client on the tailnet register itself (see
[DYNAMIC_REGISTRATION.md](DYNAMIC_REGISTRATION.md)):

```toml
[oauth.registration]
network = true                 # may be combined with token = true
allowed_cidrs = ["100.64.0.0/10", "fd7a:115c:a1e0::/48"]   # Tailscale's address ranges
tailscale = false      # true: also ask `whois`, and require a node of tailscale.allowed_tailnets
client_addr = { kind = "connection" }
```

The CIDR check is the one to rely on first: `whois` has only been tried against a stand-in
`tailscaled`. `tailscale = true` needs `tailscale.enabled`, and refuses tagged nodes and nodes shared
in from another tailnet, as signing in does.

Behind a reverse proxy the peer is the proxy, so the gate works only if `client_addr` names a header
that the proxy **replaces** with the address it saw. A header it appends to can be forged by the client.
Bastion refuses `connection` with a loopback range, and logs the gate it configured at startup, but
neither proves the proxy is set up right.

## Limits

- **A tailnet identity is a device, not a person.** Anyone using a linked person's laptop, or any
  process on it, can sign in as them. We accept this. The limited session above bounds the harm,
  and the operator documentation should say it plainly.
- **Windows** uses a named pipe and is not covered.

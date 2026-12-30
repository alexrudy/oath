# Signing in with Tailscale

**Status: Built.** The `whois` lookup has been tried against the real standalone macOS app. The
sign-in itself has only been tested against a stand-in `tailscaled` (`just e2e-smoke`), and the
pages' script has been read, not run in a browser. The App Store app and a real `tailscaled`
socket have not been tried, and the App Store app's `lsof` output is a guess at its shape.

## Problem

Someone on the same tailnet as Bastion has already proved who they are to Tailscale, with a
device key and their identity provider. Today they must still tap a passkey to use Bastion. For
a Bastion that is only reachable over a tailnet, that second step adds little. We want a
"Sign in with Tailscale" path that trusts Tailscale's answer to "who is the device at this
address?".

## How Tailscale answers

`tailscaled` has a LocalAPI on a unix socket. `GET /localapi/v0/whois?addr=<ip:port>` names the
node and user behind a tailnet address: the user's stable numeric `ID`, `LoginName`,
`DisplayName`, and the node's `StableID`, `Name` (which ends in the tailnet), `Tags` and whether
its key has `Expired`. Tailscale's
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
  `tailscale serve` for HTTPS) to approve the machine.
* **`tailscale.loopback_is_this_node = true`** takes a direct request from loopback for this
  machine's node. Bastion asks `tailscaled` for the machine's own address (`/localapi/v0/status`)
  and runs `whois` on that. It is off by default and **not for production**: behind a reverse
  proxy on the same machine every request is from loopback, and this signs everyone in as the
  person who owns the node. It does not apply to a request with forwarding headers, and Bastion
  logs a warning at startup when it is on.

### It makes a session cookie, and nothing else

`POST /api/auth/tailscale` (whois, then the same `bastion-id` cookie a passkey login sets, with
`return_to` handled as for passkeys). `cookie_user` remains the one way a person is authenticated.
We do not authenticate each request by address, as `nginx-auth` does. That would make every route
ambient-credential, with the CSRF and audit-layer implications this repo has been careful to avoid.

### Approved machines, with full sessions

A person signs in only from a machine they approved. Approving one is like adding a passkey: it is
done once, from the machine itself, by someone already signed in. After that the machine is a full
way to sign in. Its session can do whatever the account can, including administer and change how
the account is signed in to, and counts as a new sign-in for `prompt=login` and `max_age`.

These sessions used to be held to the person's own account, because any untagged machine logged in
to Tailscale as them could make one. That still let such a machine approve OAuth consents, and it
made every route care how a person signed in. Limiting the machines instead removes both problems.

- A machine is Tailscale's stable node ID, under the linked identity. The tailnet, the user and the
  node must all match. The machine's name is for display only.
- The node ID stays the same when a machine signs in to Tailscale again or is updated. We expect a
  machine that was removed from the tailnet, or reinstalled without its state, to have a new one,
  and so to need approving again.
- The session cookie names the approval, which is looked up on each request. Removing a machine, or
  unlinking its identity, ends its sessions at once. Approving it again does not bring them back.
- A machine that is tagged is refused. Logging in to it as a person removes the tags, and if its
  node ID is the same, the old approval counts again. Remove a machine you turn into a server.
- An identity linked before machines were approved has none, so it cannot sign in until the person
  approves one. Session cookies from then are refused.

### Linked identities, not matching emails

A new table links an account to `(tailnet, tailscale_user_id)`. Matching `LoginName` to the
account's email is rejected: login names change, a tailnet's identity provider may not verify
email, and a shared-in node comes from someone else's tailnet. The link is made
when a person who is already signed in approves their first machine: "Approve this machine" calls
`whois` on that request, so it approves the machine they are using, for their own account and no other.
An administrator may unlink an identity or remove a machine, but not approve one: the LocalAPI can
name only the machine in front of it, so it cannot turn a login name into an identity. There is no auto-creation of accounts.

Refused, each as the same `401` so nothing is learned: a tagged node; a node whose key has expired;
a shared-in node (no tailnet); a tailnet not in `allowed_tailnets`; an identity with no link; a
machine that is not approved; a disabled account.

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
3. **Session**: the cookie names the approved machine, and is refused once that is removed.
4. **Storage**: `tailscale_identities` and `tailscale_machines` tables and a repository (Toasty
   entities and migrations).
5. **macOS transport**: `transport = "macos"` with the two discovery paths above, each tested
   against recorded files and `lsof` output, and the retry on a stale port or token.
6. **Endpoints**: sign in; approve and remove own machines; unlink; admin list, remove and unlink. Add them to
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

- **A machine is not a person.** Anyone using an approved machine, or any process on it that can
  reach Bastion, can sign in as the person who approved it, with full access and no prompt. It could
  then create an API token, add a passkey or approve another machine, and removing the first machine
  does not undo those. We accept this for a person's own machines, and the account page says it
  plainly. Do not approve a shared machine or a server.
- **Windows** uses a named pipe and is not covered.

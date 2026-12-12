# Dynamic client registration

**Status: Built, except the optional `oath::server` provider mode.** RFC 7591 client registration in
Bastion, gated by network, and a registration client in `oath` (`oath::registration`). Not yet tried
through a real proxy or a real tailnet.

Where the build differs from the plan:

- The startup check refuses `client_addr.kind = "connection"` with an `allowed_cidrs` that **holds** a
  loopback address. The plan said "does not contain", which would refuse the plain tailnet setup; the
  fail-open it describes is the loopback one.
- A private-use redirect scheme must have an authority (`scheme://host/path`), because the URI type
  Bastion matches with cannot hold `scheme:/path`.
- `mode` is two independent switches, `token` and `network`, which may both be on. A request with a
  bearer token is judged by the token alone; one without is judged by the network.
- `client_addr` for the gate is `oauth.registration.client_addr`, not shared with `bootstrap` or
  `tailscale`.
- `ERRORS.md` is not a catalogue of Bastion's errors, so the codes are in `API.md`.

## Problem

Bastion advertises a `registration_endpoint` in discovery (`/api/client/register`), but it is not
RFC 7591. It is an alias of the administrator's `POST /api/clients`. It needs a session or a
`bastion:admin:clients` token, the caller picks the `client_id`, and the body is Bastion's own
(`domains`, `confidential`, `service_scopes`, `capabilities`). A client that finds the endpoint
through discovery, and sends the standard metadata, cannot register.

We want clients on a trusted network to register themselves, with no administrator and no
credential. The network is the gate: for example, only a tailnet.

## Decisions

### A new endpoint, and the old one stays

The RFC 7591 endpoint is `POST /api/oauth/register`. Discovery points at it. `/api/client/register`
and `/api/clients` keep their body and their administrator check, because provisioning scripts and
`API.md` depend on them. Discovery stops naming the alias.

### The wire types live in `oath-types`

Request, response and error types for RFC 7591 go in `oath-types`, behind the existing `utoipa`
feature. Bastion's handler and `oath`'s client use the same types, so the two cannot drift.
`bastion-api::RegisterClientRequest` is not extended to look like them: it is a different
contract.

### Redirects match exactly, for dynamic clients

Today `check_redirect` compares only the host of a redirect URI with the client's `domains`, and
lets a URI with no host through. That is fine for clients an administrator provisioned. It is not
fine for a client that named itself: any path on an allowed host would be a valid redirect.

A dynamic client stores its full `redirect_uris` and is matched exactly. Existing clients keep
the domain rule. Two details need a decision when this is built:

- **Loopback.** RFC 8252 lets a native client use a loopback address with any port. Match scheme,
  host and path, and ignore the port, for `127.0.0.1` and `[::1]` only.
- **Custom schemes.** Allow them for public clients, as RFC 8252 does. Refuse `javascript:`,
  `data:` and the like, and any URI with a fragment.

A URI with no host never passes for a dynamic client.

### Dynamic clients are public and limited

A dynamic client is public and uses PKCE. `token_endpoint_auth_method` must be `none`. A request
for `client_secret_basic` or `client_secret_post` is refused with `invalid_client_metadata`. A
secret would need an expiry and a way to rotate it that nobody has asked for.

A dynamic client never has `service_scopes`, never has the `bastion:admin:device` capability, and
never gets a reserved scope. Metadata that Bastion cannot honour is refused, not ignored:
`grant_types` other than `authorization_code` and `refresh_token`, `jwks`, `jwks_uri`, and
`software_statement`.

`client_name` is chosen by whoever registered. The consent page shows it as unverified, and the
client list marks the client as registered dynamically.

### The network is the gate

Registration needs no credential. A request is allowed only if its client address passes the
gate, which is configured as:

```toml
[oauth.registration]
token = false           # a bearer with bastion:admin:clients may register
network = false         # a request from allowed_cidrs may register, with no credential
allowed_cidrs = ["100.64.0.0/10"]
tailscale = false       # also require that Tailscale says the peer is on an allowed tailnet
```

- `off` is the default. The endpoint answers `404` and discovery does not advertise it.
- `token` requires a bearer with `bastion:admin:clients`, the "initial access token" of RFC 7591
  §3. It is the same check the administrator endpoints use.
- `network` requires the client address to be inside `allowed_cidrs`. With `tailscale = true` it
  also asks `whois` and requires a node on one of `tailscale.allowed_tailnets`, which can refuse
  tagged nodes.

The address comes from the existing resolver in `auth/client_addr.rs`, so forwarding headers are
refused unless `client_addr` is configured to trust them. If the address cannot be found, the
request is refused.

A request from outside the gate gets `403` with a plain message. The endpoint is still advertised
in discovery, so a client off the network is told why it failed.

### Behind a proxy, the gate can fail open

If Bastion sits behind a reverse proxy, the peer is the proxy. The gate then works only if
`client_addr` trusts a header, and the proxy replaces that header instead of appending to it. A
mistake here makes an endpoint with no credentials open to everyone.

So Bastion refuses to start in `network` mode when `client_addr.kind` is `connection` and
`allowed_cidrs` does not contain a loopback or unix-socket peer. It also logs the gate it
configured at startup. Neither check proves the setup is right. The documentation says what a
proxy must do.

### No rate limit and no expiry at first

Only addresses inside the gate can write rows, so a limit and a clean-up of unused clients are
deferred. Revisit them if `mode = "network"` is ever used with a wide range. Every registration is
audited (`AuditAction::ClientRegister`, with how it was registered).

## Bastion work

1. **Schema.** A Toasty migration adds `redirect_uris` (space-separated, like the other list
   columns) and `registered_via` (`admin` or `dynamic`) to `oauth_clients`. Existing rows read as
   `admin` with no `redirect_uris`.
2. **Types.** The `oath-types` module above, with the RFC's error codes: `invalid_redirect_uri`
   and `invalid_client_metadata`.
3. **Redirect check.** `check_redirect` uses `redirect_uris` for a client that has them, and
   `domains` for one that does not.
4. **Handler.** `oauth/register.rs`: authorize with the gate, validate the metadata, make a
   `client_id`, store the client, audit, and answer `201` with the metadata plus `client_id` and
   `client_id_issued_at`. It never sends a `client_secret`.
5. **Gate.** An extractor, `RegistrationGate`, over `ClientAddrSource` and `Tailscale`. The mode
   and the startup check live in `config.rs`.
6. **Discovery.** `registration_endpoint` points at the new route, and is left out when
   `mode = "off"`.
7. **Pages.** The consent page and the client list mark dynamic clients and their unverified name.
8. **Docs.** `API.md`, `ERRORS.md`, the OpenAPI document, and a section in `TAILSCALE.md` on the
   gate.

## Oath work

1. **Client.** A function in `oath` that posts a registration request to the
   `registration_endpoint` of a `ProviderMetadata`, through the same transport as
   `discovery::fetch_with_transport`, and returns the response. It takes an optional initial
   access token for `mode = "token"`.
2. **Endpoint.** A helper that builds a `TokenEndpoint` from the response and the metadata.
3. **Server feature, optional.** A provider mode in `oath::server` that registers at startup. The
   router knows its callback path, so it can name its `redirect_uris`. It needs somewhere to keep
   the issued `client_id`, and a rule for what to do when Bastion no longer knows it. This is the
   only part of the Oath work that is more than small, and it can follow later.

## Not in this plan

- **RFC 7592** (reading, changing and deleting a registration with a `registration_access_token`).
  A dynamic client cannot change or remove itself. An administrator can, with the existing
  `/api/clients` routes.
- **Confidential dynamic clients**, and secret expiry.
- **Software statements** and signed metadata.
- **Clean-up** of clients that are never used.
- **Clients that an application manages for itself**, with a secret, scopes and the device flow.
  That is [REGISTRARS.md](REGISTRARS.md).

## Open questions

- Does `allowed_cidrs` alone suffice for a tailnet, or should `tailscale = true` be the normal
  setting? `whois` has only been tried against a stand-in `tailscaled` (see `TAILSCALE.md`), so
  the CIDR check is the one to rely on first.
- Should existing clients be offered a way to move to `redirect_uris`? This plan leaves them on
  domains.

## Verification

Unit tests for the metadata rules and the redirect match. Router tests for the gate in each mode,
with and without a trusted header. An in-process test in `oath-interop` that registers from `oath`
and then runs the authorization code flow with the issued id. A manual run through a real proxy
and a real tailnet before `network` mode is used outside a test, because none of that has been
tried.

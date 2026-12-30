# Resource indicators (RFC 8707)

**Status: built.** The protocol is in [API.md](API.md#resource-indicators). This note keeps the
reasons.

## Problem

A client could not say which resource server a token is for. Bastion set a token's `aud` to the
client id, so `aud` named the client, not the service that reads the token. RFC 8707 adds a
`resource` parameter so that a client can ask for a token whose `aud` is a given service.

## Decisions

- **`aud` stays the client id when no `resource` is asked for.** Existing tokens and services keep
  working.
- **One resource per token.** A request with more than one `resource` is refused with
  `invalid_target`. A token that names several services can be used at each of them.
- **A client has an allow-list of resources.** A request for a resource that is not on it is
  refused with `invalid_target`. A client with an empty list can ask for none. The list is
  checked again when a code, device code or refresh token is redeemed, so taking a resource off it
  takes effect at once.
- **A resource is an absolute URI with no fragment.**
- **The client is named by its own claim.** A token has a `client_id` claim (as in RFC 9068), and
  everything that read `aud` as the client reads that instead. A token without the claim is read
  as if `client_id` were its `aud`, so tokens issued before it stay valid.
- **A refresh token stays the client's.** Its `aud` is the client and a `resource` claim says where
  its access tokens go. Putting the resource in `aud` would make a refresh token look like a token for
  the resource server, which accepts any token for it that is not marked as a refresh or ID token.
- **A person approves each resource.** An authorization records the scopes approved at each resource,
  and a request for a scope at a resource where it was not approved shows the consent page again.
  Approvals add up, so approving one resource does not forget another. An authorization from before
  this was recorded approves no resource, so its person is asked once more.
- **Token exchange is unchanged.** There, `resource` still picks the publisher's client (RFC 8693).
- **Bastion's own API refuses a token for another resource.** Such a token is that server's.
  A client which wants one for Bastion lists Bastion's issuer as a resource.
- **A registrar sets the list within its ceiling.** The ceiling has a `resources` list of exact
  URIs, as it has for service scopes, and a client's resources must all be in it. Without that a
  registrar could choose whose tokens its clients may ask for. An administrator sets any. A client
  which registered itself never has any.

## What was built

- The `client_id` and `resource` claims, and `invalid_target`.
- `resources` on a client, on the API (`POST`, `PUT`, `PATCH`, and in the details), on the client
  pages, and in the CLI (`bastion clients register --resource`, `bastion clients resources`).
- `resources` in a registrar's ceiling: in `GET /api/registrar`, on the registrar pages, and as
  `bastion registrars create --resource`. The ceiling is stored as JSON, so it needed no migration.
- `resource` at `/authorize`, the device authorization endpoint and the token endpoint, kept on the
  authorization code and device grant, and shown on the consent and device pages.
- Migration `0016`: `oauth_clients.resources`, and `resource` on the code and device grants.

Nothing looks up a token by its audience, so the token row has no new column: its `client_id`
column already held the client.

## Not done

- **A resource's scopes.** A client asks for scopes and a resource independently. Nothing says that
  a resource accepts only some scopes, or that some scopes belong to one resource.
- **More than one resource per token.**
- **Resources in discovery.** RFC 8707 defines no metadata for it.
- **Patterns in a ceiling.** Its resources are exact URIs. A registrar which needs a family of
  resources (one per namespace, say) lists each, as there is no `*.example.com` form as there is
  for redirect hosts.
- **Resource servers which introspect.** Introspection is for the client a token was issued to.
  A resource server verifies the token's signature and audience, as `oath-resource` does.

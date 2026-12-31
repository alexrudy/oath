Bastion is the service the CI job exchanges its identity with, the way PyPI and crates.io work. A CI job gets an OIDC token from its platform, such as GitHub Actions, and Bastion trades it for a short-lived Bastion token. Other registries then use short-lived token to verify the CI job's identity against the trusted publisher in Bastion.

```mermaid
sequenceDiagram
    participant CI as CI job
    participant IdP as CI platform (GitHub)
    participant B as Bastion
    participant R as Service being published to
    CI->>B: 1. GET audience
    CI->>IdP: 2. request OIDC token (audience = Bastion's)
    CI->>B: 3. exchange OIDC token for a Bastion token
    B->>IdP: fetch signing keys (outbound, cached)
    CI->>R: 4. publish with the Bastion token
    R->>B: verify token (keys or introspection)
    CI->>B: 5. revoke token when the job ends
```

## Called by the CI job (machine to machine, no login or CSRF)

| Endpoint | Purpose | Status |
|---|---|---|
| `GET /api/trusted-publishing/audience` | Returns the audience string the CI job must request in its OIDC token. | New |
| `POST /api/oauth/token` with the RFC 8693 token-exchange grant (`urn:ietf:params:oauth:grant-type:token-exchange`) | The core exchange: the external OIDC token goes in, a short-lived access token comes out, with no refresh token. | New grant on the existing endpoint |
| `POST /api/oauth/revoke` | The job revokes its token when it finishes. | Exists |
| `GET /.well-known/openid-configuration` and `/.well-known/oauth-authorization-server` | Advertise the new grant type and the audience. | Exist, need additions |

If CI tooling wants a simpler call, use a dedicated `POST /api/trusted-publishing/token` instead of the grant type. PyPI and crates.io do it that way. The tradeoff is standards compliance against ease of use for the tools that call it.

### Which publisher

The publisher is the one, of those of the client named by `resource`, whose claims the job's token
satisfies. If it satisfies several, the request's `scope` chooses between them: exactly one must
allow every scope asked for. So a job may read with one publisher and publish with another:

| Publisher | Claims | Scope |
|---|---|---|
| Read | `repository` | `crates:read` |
| Publish | `repository`, `environment` | `crates:publish` |

A job in the environment asks for `crates:read` or `crates:publish`, and gets that publisher's grants
alone. Any other job of the repository can only have the first.

- The scope is not what protects publishing, since the caller chooses it. The claims are: every
  publisher it can choose is one its token already satisfies.
- No `scope`, or one which several of the matching publishers allow, is `invalid_grant`, and is
  logged as an error. So the publishers must not share a scope a job asks for: the publish one above
  must not also have `crates:read`.
- A scope none of the matching publishers allows is `invalid_scope`. Two publishers are never
  combined.
- A job's token is good for one exchange, with any publisher of the client that it matches. A job which
  needs both asks its platform for two tokens.

## Called by whoever consumes the minted token

| Endpoint | Purpose | Status |
|---|---|---|
| `GET /.well-known/jwks.json` | Lets services verify the token offline. | Exists |
| `POST /api/oauth/introspect` (RFC 7662) | For services that can't verify JWTs, and for checking revocation. | New, optional |

## Configuration (humans, session cookie plus CSRF, as HTML pages and JSON)

Only admins may create / edit trusted publishers. Each publisher is associated with a client.

| Endpoint | Purpose |
|---|---|
| `GET/POST /api/clients/{client_id}/trusted-publishers` | List and create trust relationships. |
| `GET/PUT/DELETE /api/clients/{client_id}/trusted-publishers/{id}` | Inspect, change or remove one. |
| `/publishers` and htmx row actions | The HTML pages, matching the existing `/clients` and `/accounts` pages. |
| `GET /api/trusted-publishers/{id}/activity` | Exchange history: when it was used, from which repo or workflow, and rejections. Worth having, since this flow is a security boundary. |

A trusted publisher is a record with these parts:
- the external issuer;
- the claims that must match (repository, workflow, environment, ref);
- what the minted token may do (audience and scopes);
- its lifetime;
- who owns it.

# ott — OAuth Test Tool

A small axum web app that exercises the `oath` crate end-to-end. It
serves a "Sign in" page with a button per configured provider, walks
you through an OIDC provider, and shows the resulting user record on a
profile page.

```
  ┌─────────┐    GET /          ┌──────────┐    GET /auth/login    ┌──────────┐
  │ Browser │ ───────────────►  │   ott    │ ────────────────────► │ Provider │
  │         │ ◄────────────────  │          │ ◄──── callback ────── │          │
  └─────────┘    /profile        └──────────┘                       └──────────┘
                                       │
                                       └── keeps sessions and user records in the configured store
```

## Quick start (Google, discovery mode)

ott can discover the provider's endpoints from its
`.well-known/openid-configuration` document, so only the issuer is
needed.

1. Visit https://console.cloud.google.com/apis/credentials, create an
   OAuth 2.0 Client ID of type **Web application**.
2. Add an authorized redirect URI:
   `http://127.0.0.1:3000/auth/callback`.
3. Copy the client id and secret.
4. Generate a cookie key:
   ```sh
   openssl rand -base64 64 | tr -d '\n='
   ```
5. Run ott (or put the same settings in a TOML file, see
   [`ott.toml.example`](ott.toml.example)):
   ```sh
   export OTT_PROVIDER__CLIENT_ID="<your client id>"
   export OTT_PROVIDER__CLIENT_SECRET="<your client secret>"
   export OTT_PROVIDER__PROVIDER_NAME="Google"
   export OTT_PROVIDER__EXTERNAL_ORIGIN="http://127.0.0.1:3000"
   export OTT_PROVIDER__ENDPOINTS__ISSUER="https://accounts.google.com"
   export OTT_SESSIONS__KEY="<the openssl output>"
   export OTT_OATH__SECURE_COOKIES=false   # http://localhost is not https
   cargo run -p ott
   ```
6. Open http://127.0.0.1:3000 in a browser, click **Sign in with
   Google**, complete the consent screen. ott will redirect to
   `/profile` and show the record it stored.

The discovery fetch happens once, at startup. Providers are set up
concurrently with a 10-second limit each; one that fails is logged and
left off the sign-in page, and ott only refuses to start if every
provider fails. If a provider doesn't publish a discovery document, set
`…__ENDPOINTS__AUTH_URI`, `…__ENDPOINTS__TOKEN_URI` and
`…__ENDPOINTS__JWKS_URI` instead of `…__ENDPOINTS__ISSUER`. ott checks ID
tokens with the keys at the `jwks_uri`, so a provider without one is left
out, as one that fails is.

## Quick start (Okta)

1. Sign up for a free developer org at
   https://developer.okta.com/signup/.
2. Create a new **Web** application. Set the **Sign-in redirect URI**
   to `http://127.0.0.1:3000/auth/callback`.
3. Note the **Client ID** and **Client secret**, and use
   `https://<org>.okta.com/oauth2/default` as the issuer.
4. Run ott with those settings and a fresh `sessions.key`.

## Manual test plan

After signing in once, you should see:

- The profile page shows `Provider`, `Subject`, `Email`, `verified`
  badge, the timestamps, and a pretty-printed JSON of the stored record.
- Clicking **Sign out** redirects to `/`, deletes the session, and
  clears the `oath_session` cookie.
- Signing in again updates `last_login_at` (and currently
  `created_at` — see "Known issues" below).

## Configuration

ott uses the same configuration schema as `ogateway` and `otunnel`,
documented in [`otool/README.md`](../otool/README.md): `[provider]`,
`[providers.<id>]`, `default_provider`, `[oath]`, and `[sessions]`, plus
`[server] bind_addr` (default `127.0.0.1:3000`). It's loaded from:

1. A TOML file, if `--config <path>` (`-c`) is passed or `OTT_CONFIG` is
   set. See [`ott.toml.example`](ott.toml.example). Unknown keys are
   ignored with a warning, and `ott config check` lists them.
2. `OTT_*` environment variables, which override the file. Nested keys are
   separated by `__`: `OTT_PROVIDERS__GOOGLE__CLIENT_ID` is
   `providers.google.client_id`. With no file, they are the only source.

`RUST_LOG` sets log verbosity (default `info,ott=debug,tower_http=info`).

The redirect URI registered with each provider must exactly match
`<external_origin>/auth/callback` for `[provider]`, or
`<external_origin>/auth/<id>/callback` for a named provider. The home
page lists the exact URI for each configured provider; cross-check those
against the provider console if a callback comes back with
`redirect_uri_mismatch`.

## Architecture

- `src/config.rs` — the shared `otool` config shape plus ott's default
  bind address.
- `src/user.rs` — `AppUser` schema + the default identity resolver
  (parses the OIDC `id_token` claims, no signature verification).
- `src/templates.rs` — minijinja environment with three templates
  baked in via `include_str!`.
- `src/state.rs` — `AppState` cloned into every handler.
- `src/auth.rs` — `CurrentUser` / `OptionalCurrentUser` axum
  extractors wrapping `otool::auth`; they load ott's full `AppUser` and
  turn a missing session into `Redirect::to("/")`.
- `src/handlers.rs` — three handlers (home, profile, healthz).
- `src/main.rs` — builds the `OAuth2Router` with `otool::build_router_with`,
  merges it with ott's own routes, and serves.
- `templates/` — Jinja templates extending one Bootstrap-themed base.

The OAuth flow itself lives in `oath::server` — see `oath/README.md`
for the per-grant breakdown.

## Known issues / limitations

- **`created_at` is overwritten on every login.** The identity
  resolver doesn't (yet) look up the existing user before writing.
  Planned Phase C polish.
- **Sessions evaporate on restart.** `InMemorySessionStore` is exactly
  what it says on the tin. Swap in a durable `SessionStore`
  implementation for any real deployment.
- **Templates are baked into the binary.** During development, swap
  the `include_str!`s for `minijinja::path_loader` to hot-reload
  changes.
- **Only OIDC providers are supported.** The default identity resolver
  parses the `id_token`, which non-OIDC providers like GitHub don't
  issue. Adding a `/userinfo`-based resolver is straightforward; see
  `ott/PLAN.md` open question #3.

## Development

```sh
cargo test  -p ott    # unit tests covering config parse + template render
cargo clippy -p ott --all-targets -- -D warnings
cargo run   -p ott    # with env vars set as above
```

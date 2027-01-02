//! End-to-end integration tests that drive the full Bastion HTTP application
//! (router + real managers) over an in-memory database via `axum-test`.
//!
//! [`support::TestApp`] is the reusable scaffold: it builds an [`crate::server::AppState`]
//! backed by an in-memory database with freshly generated signing/cookie keys, then wraps the
//! application router in an `axum_test::TestServer` that persists cookies between requests
//! (so a login in one request authenticates the next).

mod account_grants;
pub(crate) mod support;

mod account;
mod admin_ui;
mod api_client;
mod api_tokens;
mod audit;
mod auth;
mod authorize;
mod bearer;
mod browser;
mod client_credentials;
mod client_grants;
mod client_grants_web;
mod client_tokens;
mod clients;
mod csrf;
mod device;
mod dynamic_registration;
mod expirations;
mod grants_web;
mod local_access;
mod oidc;
mod people_grants_web;
mod prompt;
mod publisher_ceiling_web;
mod publisher_managers;
mod registrar_keys;
mod registrars;
mod registrars_web;
mod resources;
mod serve;
mod service_audit;
mod service_secret;
mod tailscale;
mod telemetry;
mod trust;

//! OAuth module router
//!
//! This module provides router construction functions for all OAuth-related routes.
//! The routes are organized into API routes (which should be nested under `/api`) and
//! web routes (which are mounted at the root level).
//!
//! ## API Routes (for /api prefix)
//! - `/oauth/authorize` - OAuth2 authorization endpoint (requires authentication)
//! - `/oauth/token` - OAuth2 token endpoint
//! - `/oauth/revoke` - OAuth2 token revocation endpoint
//! - `/oauth/userinfo` - OAuth2 userinfo endpoint
//! - `/oauth/introspect` - OAuth2 token introspection endpoint
//! - `/trusted-publishing/audience` - Audience endpoint for trusted publishing
//!
//! ## Web Routes (root level)
//! - `/clients` - OAuth clients listing page (admin only)
//! - `/clients/register` - Client registration page and form handler (admin only)
//! - `/clients/{client_id}/` - View (and, via HTMX, delete) an OAuth client (admin only)
//! - `/clients/{client_id}/publishers/new` - Register a trusted publisher (admin only)
//! - `/clients/{client_id}/publishers/{publisher_id}` - Edit (and, via HTMX, delete) a
//!   trusted publisher (admin only)
//! - `/.well-known/jwks.json` - JSON Web Key Set endpoint
//!
//! ## Metadata Routes (root level)
//! - `/.well-known/oauth-authorization-server` - RFC 8414 metadata document
//! - `/.well-known/openid-configuration` - OpenID Connect Discovery document
//! - `/.well-known/jwks.json` - JSON Web Key Set
//!
//! ## Usage
//!
//! ```rust,ignore
//! use crate::oauth::{create_oauth_api_router, create_oauth_web_router};
//! use crate::server::AppState;
//! use axum::Router;
//!
//! let api_router = create_oauth_api_router();
//! let web_router = create_oauth_web_router();
//!
//! let app = Router::new()
//!     .nest("/api", api_router)  // API routes under /api
//!     .merge(web_router)         // Web routes at root level
//!     .with_state(app_state);
//! ```

use axum::{
    Router,
    routing::{get, post},
};

use crate::server::AppState;

use super::{
    audience, authorize, authorize_page, authorize_post, client_page, clients_page,
    create_publisher, delete_client, delete_publisher, edit_publisher, edit_publisher_form,
    get_client_details, get_publisher, get_publisher_activity, hx_delete_publisher,
    hx_revoke_client, introspect, jwks, list_clients, list_publishers, openid_configuration,
    publisher_activity, put_publisher, register_client, register_client_form,
    register_client_idempotent, register_client_page, register_publisher, register_publisher_form,
    revoke, rotate_client_secret, token, userinfo,
};

/// Create the OAuth API router
///
/// This router contains all OAuth protocol endpoints that should be nested under `/api`.
/// These include the core OAuth2 endpoints and the JWKS endpoint.
pub fn create_oauth_api_router() -> Router<AppState> {
    Router::new()
        // OAuth2 protocol endpoints
        .route("/oauth/authorize", get(authorize))
        .route("/oauth/token", post(token))
        .route("/oauth/revoke", post(revoke))
        .route("/oauth/introspect", post(introspect))
        // OIDC UserInfo endpoint
        .route("/oauth/userinfo", get(userinfo).post(userinfo))
        // Trusted publishing audience endpoint
        .route("/trusted-publishing/audience", get(audience))
        // OAuth client registration API
        .route("/client/register", post(register_client))
        .route("/clients", get(list_clients).post(register_client))
        .route(
            "/clients/{id}",
            get(get_client_details)
                .put(register_client_idempotent)
                .delete(delete_client),
        )
        .route("/clients/{id}/secret", post(rotate_client_secret))
        .route(
            "/clients/{id}/trusted-publishers",
            get(list_publishers).post(create_publisher),
        )
        .route(
            "/clients/{client_id}/trusted-publishers/{publisher_id}",
            get(get_publisher)
                .put(put_publisher)
                .delete(delete_publisher),
        )
        .route(
            "/clients/{client_id}/trusted-publishers/{publisher_id}/activity",
            get(publisher_activity),
        )
        .route(
            "/trusted-publishers/{publisher_id}/activity",
            get(get_publisher_activity),
        )
}

/// Create the OAuth web router
///
/// This router contains all OAuth client management web pages and HTMX endpoints
/// that should be mounted at the root level of the application.
pub fn create_oauth_web_router() -> Router<AppState> {
    Router::new()
        .route("/authorize", get(authorize_page).post(authorize_post))
        // OAuth client management web pages
        .route("/clients", get(clients_page))
        .route(
            "/clients/register",
            get(register_client_page).post(register_client_form),
        )
        // HTMX interactive endpoints
        .route(
            "/clients/{client_id}/",
            get(client_page).delete(hx_revoke_client),
        )
        .route(
            "/clients/{client_id}/publishers/new",
            get(register_publisher).post(register_publisher_form),
        )
        .route(
            "/clients/{client_id}/publishers/{publisher_id}",
            get(edit_publisher)
                .post(edit_publisher_form)
                .delete(hx_delete_publisher),
        )
}

/// Create the OAuth discovery metadata router
///
/// These endpoints must be served at the root of the issuer (not under `/api`)
/// so that clients can locate them at well-known paths derived from the issuer
/// URL per RFC 8414 and OpenID Connect Discovery 1.0.
pub fn create_oauth_metadata_router() -> Router<AppState> {
    Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(openid_configuration),
        )
        .route(
            "/.well-known/openid-configuration",
            get(openid_configuration),
        )
        .route("/.well-known/jwks.json", get(jwks))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_oauth_api_router_creation() {
        let router = create_oauth_api_router();
        // Router should be created successfully
        let _typed_router: Router<AppState> = router;
    }

    #[test]
    fn test_oauth_web_router_creation() {
        let router = create_oauth_web_router();
        // Router should be created successfully
        let _typed_router: Router<AppState> = router;
    }

    #[test]
    fn test_oauth_metadata_router_creation() {
        let router = create_oauth_metadata_router();
        let _typed_router: Router<AppState> = router;
    }

    #[test]
    fn test_router_has_correct_type() {
        // This test verifies that the router can be created without panicking
        // The actual route testing would require more complex setup with axum-test
        let _api_router = create_oauth_api_router();
        let _web_router = create_oauth_web_router();
        let _metadata_router = create_oauth_metadata_router();
    }
}

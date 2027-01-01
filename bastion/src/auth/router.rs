//! Authentication module router
//!
//! [`create_auth_api_router`] holds the JSON API routes, which are nested under `/api`.
//! Each is described by the OpenAPI document (see [`crate::openapi`]), which is
//! collected from this router, so add a route with `routes!` and annotate its handler.
//!
//! [`create_auth_web_router`] holds the HTML pages and HTMX actions, which are
//! mounted at the root and are not described.

use axum::Router;
use axum::routing::{delete, get, post};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::server::AppState;

use super::tailscale::handlers as tailscale;
use super::{
    account_page, accounts_page, api, api_token_handlers, delete_account_form, display_name_form,
    forgot_post, hx_revoke_authorization, hx_revoke_passkey, hx_revoke_password,
    hx_toggle_account_status, hx_toggle_account_status_detail, hx_toggle_admin_status,
    hx_toggle_admin_status_detail, login_page, logout_page, management, new_passkey, post_login,
    register_page, register_post, registration_link_page, reset_passkey_page, reset_password_page,
    set_password_page, set_password_post,
};

/// Create the authentication API router
///
/// Passkey ceremonies, registration, account self-service and account
/// administration. Nest it under `/api`.
pub fn create_auth_api_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        // Passkey ceremonies
        .routes(routes!(api::begin_authentication))
        .routes(routes!(api::finish_authentication))
        .routes(routes!(api::logout))
        // Signing in with Tailscale, and linking identities
        .merge(tailscale::router())
        .routes(routes!(api::begin_registration))
        .routes(routes!(api::finish_registration))
        // Password registration
        .routes(routes!(api::register))
        // Account self-service
        .routes(routes!(management::get_account_info))
        .routes(routes!(management::list_authorizations))
        .routes(routes!(management::list_passkeys))
        .routes(routes!(management::revoke_authorization))
        // Account administration
        .routes(routes!(
            api::list_accounts,
            api::create_account_registration
        ))
        .routes(routes!(api::get_account, api::delete_account))
        .routes(routes!(api::enable_account))
        .routes(routes!(api::disable_account))
        .routes(routes!(api::promote_account))
        .routes(routes!(api::demote_account))
        .routes(routes!(api::reset_account_credential))
        // Administrators' API tokens
        .routes(routes!(
            api_token_handlers::list_api_tokens,
            api_token_handlers::create_api_token
        ))
        .routes(routes!(api_token_handlers::revoke_api_token))
        .routes(routes!(api_token_handlers::revoke_current_api_token))
}

/// Create the authentication web router
///
/// This router contains all web pages and HTMX endpoints that should be mounted
/// at the root level of the application.
pub fn create_auth_web_router() -> Router<AppState> {
    let pages = Router::new()
        // Authentication web pages
        .route("/login", get(login_page).post(post_login))
        .route("/logout", get(logout_page))
        .route("/register/{token}", get(register_page).post(register_post))
        .route("/reset/passkey", post(reset_passkey_page))
        .route("/reset/password", post(reset_password_page))
        .route("/new-registration", post(registration_link_page))
        // Account management web pages
        .route("/account/{account}", get(account_page))
        .route(
            "/account/{account}/api-tokens",
            get(api_token_handlers::new_api_token_page)
                .post(api_token_handlers::create_api_token_page),
        )
        .route(
            "/account/{account}/api-tokens/{id}/revoke",
            post(api_token_handlers::revoke_api_token_page),
        )
        .route("/account/{account}/delete", post(delete_account_form))
        .route("/account/{account}/display-name", post(display_name_form))
        .route("/accounts", get(accounts_page))
        .route("/audit", get(super::audit::audit_page))
        .route("/expirations", get(super::expirations::expirations_page))
        .route("/new-passkey", get(new_passkey))
        .route(
            "/set-password",
            get(set_password_page).post(set_password_post),
        )
        .route("/forgot", post(forgot_post));

    let htmx = Router::new()
        // HTMX interactive endpoints
        .route(
            "/account/{account}/authorizations/{authorization_id}",
            delete(hx_revoke_authorization),
        )
        .route(
            "/account/{account}/passkeys/{passkey_id}",
            delete(hx_revoke_passkey),
        )
        // Account status management HTMX endpoints
        .route(
            "/account/{account}/toggle-status",
            post(hx_toggle_account_status),
        )
        .route(
            "/account/{account}/toggle-admin",
            post(hx_toggle_admin_status),
        )
        // Account detail page HTMX endpoints
        .route(
            "/account/{account}/detail/toggle-status",
            post(hx_toggle_account_status_detail),
        )
        .route(
            "/account/{account}/detail/toggle-admin",
            post(hx_toggle_admin_status_detail),
        )
        .route("/account/{account}/password", delete(hx_revoke_password));

    Router::new().merge(pages).merge(htmx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auth_api_router_creation() {
        let router = create_auth_api_router();
        // Router should be created successfully
        let _typed_router: OpenApiRouter<AppState> = router;
    }

    #[test]
    fn test_auth_web_router_creation() {
        let router = create_auth_web_router();
        // Router should be created successfully
        let _typed_router: Router<AppState> = router;
    }

    #[test]
    fn test_router_has_expected_routes() {
        // This test verifies that the router can be created without panicking
        // The actual route testing would require more complex setup with axum-test
        let _api_router = create_auth_api_router();
        let _web_router = create_auth_web_router();
    }
}

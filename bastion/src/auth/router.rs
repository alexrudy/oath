//! Authentication module router
//!
//! This module provides router construction functions for all authentication-related routes.
//! The routes are organized into API routes (which should be nested under `/api`) and
//! web routes (which are mounted at the root level).
//!
//! ## API Routes (for /api prefix)
//! - `/auth/begin` - Begin WebAuthn authentication
//! - `/auth/finish` - Finish WebAuthn authentication
//! - `/logout` - Logout (clear session)
//! - `/register/begin` - Begin WebAuthn registration
//! - `/register/finish` - Finish WebAuthn registration
//! - `/account/{account}/info` - Get account information
//! - `/account/authorizations` - List user's OAuth authorizations
//! - `/account/passkeys` - List user's passkeys
//! - `/account/{account}/authorizations/revoke` - Revoke OAuth authorization
//! - `/client/register` - Register OAuth client
//!
//! ## Web Routes (root level)
//! - `/login` - Login page
//! - `/logout` - Logout page (GET)
//! - `/register/{token}` - Registration page
//! - `/reset/passkey` - Reset passkey page
//! - `/reset/password` - Reset password page
//! - `/new-registration` - Create registration link page
//! - `/authorize` - OAuth2 consent page
//! - `/account/{account}` - Account management page
//! - `/accounts` - Admin accounts listing page
//! - `/new-passkey` - Add new passkey page
//! - `/set-password` - Set password page
//!
//! ## HTMX Routes (root level)
//! - `/account/{account}/authorizations/{authorization_id}` - Delete authorization
//! - `/account/{account}/passkeys/{passkey_id}` - Delete passkey
//!
//! ## Usage
//!
//! ```rust,ignore
//! use crate::auth::{create_auth_api_router, create_auth_web_router};
//! use crate::server::AppState;
//! use axum::Router;
//!
//! let api_router = create_auth_api_router();
//! let web_router = create_auth_web_router();
//!
//! let app = Router::new()
//!     .nest("/api", api_router)  // API routes under /api
//!     .merge(web_router)         // Web routes at root level
//!     .with_state(app_state);
//! ```

use axum::{
    Router,
    routing::{delete, get, post},
};

use crate::server::AppState;

use super::{
    account_page, accounts_page, begin_authentication, begin_registration,
    create_account_registration, delete_account, demote_account, disable_account, enable_account,
    finish_authentication, finish_registration, forgot_post, get_account, get_account_info,
    hx_revoke_authorization, hx_revoke_passkey, hx_revoke_password, hx_toggle_account_status,
    hx_toggle_account_status_detail, hx_toggle_admin_status, hx_toggle_admin_status_detail,
    list_accounts, list_authorizations, list_passkeys, login_page, logout, logout_page,
    new_passkey, post_login, promote_account, register, register_page, register_post,
    registration_link_page, reset_account_credential, reset_passkey_page, reset_password_page,
    revoke_authorization, set_password_page,
};

/// Create the authentication API router
///
/// This router contains all API endpoints that should be nested under `/api`.
/// These are typically JSON/REST endpoints for WebAuthn ceremonies and account management.
pub fn create_auth_api_router() -> Router<AppState> {
    Router::new()
        // WebAuthn authentication ceremony
        .route("/auth/begin", post(begin_authentication))
        .route("/auth/finish", post(finish_authentication))
        .route("/logout", post(logout))
        // WebAuthn registration ceremony
        .route("/register/begin", post(begin_registration))
        .route("/register/finish", post(finish_registration))
        .route("/register/{token}", post(register))
        // Account management API
        .route("/account/{account}/info", get(get_account_info))
        .route("/account/authorizations", get(list_authorizations))
        .route("/account/passkeys", get(list_passkeys))
        .route(
            "/account/{account}/authorizations/revoke",
            post(revoke_authorization),
        )
        // Account administration API
        .route(
            "/accounts",
            get(list_accounts).post(create_account_registration),
        )
        .route("/accounts/{id}", get(get_account).delete(delete_account))
        .route("/accounts/{id}/enable", post(enable_account))
        .route("/accounts/{id}/disable", post(disable_account))
        .route("/accounts/{id}/promote", post(promote_account))
        .route("/accounts/{id}/demote", post(demote_account))
        .route("/accounts/{id}/reset", post(reset_account_credential))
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
        .route("/accounts", get(accounts_page))
        .route("/new-passkey", get(new_passkey))
        .route("/set-password", get(set_password_page).post(register_post))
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
        let _typed_router: Router<AppState> = router;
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

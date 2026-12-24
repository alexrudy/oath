//! OAuth module router
//!
//! [`create_oauth_api_router`] holds the protocol and client administration routes,
//! which are nested under `/api`. [`create_oauth_metadata_router`] holds the
//! discovery documents, which are mounted at the root. Both are described by the
//! OpenAPI document (see [`crate::openapi`]), which is collected from them, so add a
//! route with `routes!` and annotate its handler.
//!
//! [`create_oauth_web_router`] holds the consent page and the client management
//! pages, which are mounted at the root and are not described.

use axum::Router;
use axum::routing::{get, post};
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{account_access_web, account_grants, ceiling_web, grants_web, registrar_web};
use crate::server::AppState;

use super::{
    api, authorize_page, authorize_post, client_form, client_page, clients_page,
    delete_service_secret_form, device_page, device_post, edit_publisher, edit_publisher_form,
    handlers, hx_delete_publisher, hx_revoke_client, metadata, publisher_activity_page,
    register_client_form, register_client_page, register_publisher, register_publisher_form,
    rotate_secret_form, service_secret_form,
};

/// Create the OAuth API router
///
/// The token, device authorization, revocation, introspection and UserInfo endpoints, the trusted
/// publishing audience, and client administration. Nest it under `/api`.
pub fn create_oauth_api_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        // OAuth2 protocol endpoints
        .routes(routes!(handlers::token))
        .routes(routes!(handlers::device_authorization))
        .routes(routes!(handlers::revoke))
        .routes(routes!(handlers::introspect))
        // OIDC UserInfo endpoint
        .routes(routes!(handlers::userinfo))
        // Trusted publishing audience endpoint
        .routes(routes!(handlers::audience))
        // Client administration
        .routes(routes!(
            api::clients::list_clients,
            api::clients::register_client
        ))
        .routes(routes!(
            api::clients::get_client_details,
            api::clients::register_client_idempotent,
            api::clients::patch_client,
            api::clients::delete_client
        ))
        .routes(routes!(api::clients::rotate_client_secret))
        .routes(routes!(
            api::clients::set_service_secret,
            api::clients::delete_service_secret
        ))
        .routes(routes!(api::registrar::get_registrar))
        // RFC 7591 registration, which discovery names. Gated by `oauth.registration`.
        .routes(routes!(super::register::register_oauth_client))
        // The administrator's alias of `POST /clients`, which discovery no longer names,
        // described by `crate::openapi`.
        .route("/client/register", post(api::clients::register_client))
        .routes(routes!(
            api::grants_schema::get_grants_schema,
            api::grants_schema::put_grants_schema
        ))
        // What people may do in each client
        .routes(routes!(
            account_grants::put_account_grants,
            account_grants::delete_account_grants
        ))
        .routes(routes!(account_grants::list_account_grants))
        .routes(routes!(account_grants::list_client_grants))
        .routes(routes!(account_grants::own_grants))
        .routes(routes!(account_grants::account_access))
        .routes(routes!(
            api::ceiling::get_publisher_ceiling,
            api::ceiling::put_publisher_ceiling,
            api::ceiling::delete_publisher_ceiling
        ))
        .routes(routes!(
            api::publishers::list_publishers,
            api::publishers::create_publisher
        ))
        .routes(routes!(
            api::publishers::get_publisher,
            api::publishers::put_publisher,
            api::publishers::delete_publisher
        ))
        .routes(routes!(api::publishers::publisher_activity))
        .routes(routes!(api::publishers::get_publisher_activity))
}

/// Create the OAuth web router
///
/// This router contains all OAuth client management web pages and HTMX endpoints
/// that should be mounted at the root level of the application.
pub fn create_oauth_web_router() -> Router<AppState> {
    Router::new()
        .route("/authorize", get(authorize_page).post(authorize_post))
        // The page a device's `verification_uri` names (RFC 8628)
        .route("/device", get(device_page).post(device_post))
        // OAuth client management web pages
        .route("/clients", get(clients_page))
        .route("/grants", get(grants_web::grants_page))
        // What people may do: their grants and roles in each client
        .route(
            "/account/{account}/access",
            get(account_access_web::account_access_page),
        )
        .route(
            "/account/{account}/access/{client_id}",
            get(account_access_web::edit_access_page).post(account_access_web::edit_access_form),
        )
        .route(
            "/account/{account}/access/{client_id}/delete",
            post(account_access_web::delete_access_form),
        )
        .route(
            "/clients/{client_id}/publisher-ceiling",
            get(ceiling_web::ceiling_page).post(ceiling_web::ceiling_form),
        )
        .route(
            "/clients/{client_id}/publisher-ceiling/delete",
            post(ceiling_web::delete_ceiling_form),
        )
        .route(
            "/clients/{client_id}/grants/row",
            get(grants_web::grant_row_fragment),
        )
        .route(
            "/clients/{client_id}/grants/actions",
            get(grants_web::grant_actions_fragment),
        )
        .route(
            "/clients/{client_id}/grants-schema/kind",
            get(grants_web::schema_kind_fragment),
        )
        .route(
            "/clients/{client_id}/grants-schema/action",
            get(grants_web::schema_action_fragment),
        )
        .route(
            "/clients/{client_id}/grants-schema",
            get(grants_web::grants_schema_page).post(grants_web::grants_schema_form),
        )
        .route(
            "/clients/register",
            get(register_client_page).post(register_client_form),
        )
        .route("/clients/{client_id}/secret", post(rotate_secret_form))
        .route(
            "/clients/{client_id}/service-secret",
            post(service_secret_form),
        )
        .route(
            "/clients/{client_id}/service-secret/delete",
            post(delete_service_secret_form),
        )
        .route(
            "/clients/{client_id}/enable",
            post(registrar_web::enable_client_form),
        )
        // Registrars
        .route("/registrars", get(registrar_web::registrars_page))
        .route(
            "/registrars/new",
            get(registrar_web::new_registrar_page).post(registrar_web::new_registrar_form),
        )
        .route("/registrars/{id}", get(registrar_web::registrar_page))
        .route(
            "/registrars/{id}/edit",
            get(registrar_web::edit_registrar_page).post(registrar_web::edit_registrar_form),
        )
        .route(
            "/registrars/{id}/credentials",
            post(registrar_web::add_credential_form),
        )
        .route(
            "/registrars/{id}/credentials/{credential}/revoke",
            post(registrar_web::revoke_credential_form),
        )
        .route(
            "/registrars/{id}/revoke",
            get(registrar_web::revoke_registrar_page).post(registrar_web::revoke_registrar_form),
        )
        .route(
            "/clients/{client_id}/publishers/{publisher_id}/activity",
            get(publisher_activity_page),
        )
        // HTMX interactive endpoints
        .route(
            "/clients/{client_id}/",
            get(client_page).post(client_form).delete(hx_revoke_client),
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
/// The provider metadata and the JSON Web Key Set.
///
/// These endpoints must be served at the root of the issuer (not under `/api`)
/// so that clients can locate them at well-known paths derived from the issuer
/// URL per RFC 8414 and OpenID Connect Discovery 1.0.
pub fn create_oauth_metadata_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(metadata::openid_configuration))
        // RFC 8414's name for the same document, described by `crate::openapi`.
        .route(
            "/.well-known/oauth-authorization-server",
            get(metadata::openid_configuration),
        )
        .routes(routes!(handlers::jwks))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_oauth_api_router_creation() {
        let router = create_oauth_api_router();
        // Router should be created successfully
        let _typed_router: OpenApiRouter<AppState> = router;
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
        let _typed_router: OpenApiRouter<AppState> = router;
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

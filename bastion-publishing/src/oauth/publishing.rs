//! Trusted publishing: its routes and pages, and the state they need.

use std::sync::Arc;

use axum::Router;
use axum::extract::FromRef;
use axum::routing::{get, post};
use utoipa_axum::{router::OpenApiRouter, routes};

use super::api::{audience, ceiling, client_grants, client_tokens, grants_schema, publishers};
use super::publishers::PublisherRegistry;
use super::{ceiling_web, client_grants_web, grants_web, publisher_web};
use crate::auth::audit::AuditLog;
use crate::auth::state::AccessState;
use crate::clients::ClientRegistry;
use crate::config::{ClientTokensConfig, TrustedPublishingConfig};
use crate::csrf::CsrfManager;
use crate::db::Database;
use crate::templates::Render;

/// What the trusted publishing routes and pages use.
#[derive(Debug, Clone)]
pub struct PublishingState {
    pub(super) db: Database,
    /// Looks clients up, and forgets what it cached of one that changed.
    pub(super) clients: ClientRegistry,
    pub(super) publishers: PublisherRegistry,
    pub(super) trusted: Arc<TrustedPublishingConfig>,
    pub(super) client_tokens: ClientTokensConfig,
    /// The `aud` an external token must carry.
    pub(super) audience: String,
    pub(super) audit: AuditLog,
    pub(super) templates: Arc<Render>,
}

impl PublishingState {
    /// Gather what the routes need.
    pub fn new(
        db: Database,
        clients: ClientRegistry,
        publishers: PublisherRegistry,
        trusted: TrustedPublishingConfig,
        client_tokens: ClientTokensConfig,
        audience: String,
        templates: Arc<Render>,
    ) -> Self {
        Self {
            audit: AuditLog::new(db.clone()),
            trusted: Arc::new(trusted),
            client_tokens,
            db,
            clients,
            publishers,
            audience,
            templates,
        }
    }
}

/// The API for a client's trusted publishers, their ceiling and their grants schema, for its
/// tokens and for what other clients may do in it, and the audience endpoint.
///
/// It works under any application state which can produce what it uses.
pub fn api_router<S>() -> OpenApiRouter<S>
where
    S: Clone + Send + Sync + 'static,
    PublishingState: FromRef<S>,
    AccessState: FromRef<S>,
    ClientRegistry: FromRef<S>,
{
    OpenApiRouter::new()
        .routes(routes!(audience::audience))
        .routes(routes!(client_grants::list_client_subject_grants))
        .routes(routes!(
            client_grants::put_client_grants,
            client_grants::delete_client_grants
        ))
        .routes(routes!(client_grants::client_access))
        .routes(routes!(
            client_tokens::list_client_tokens,
            client_tokens::create_client_token
        ))
        .routes(routes!(client_tokens::revoke_client_token))
        .routes(routes!(client_tokens::revoke_current_client_token))
        .routes(routes!(client_tokens::check_client_token))
        .routes(routes!(
            grants_schema::get_grants_schema,
            grants_schema::put_grants_schema
        ))
        .routes(routes!(
            ceiling::get_publisher_ceiling,
            ceiling::put_publisher_ceiling,
            ceiling::delete_publisher_ceiling
        ))
        .routes(routes!(
            publishers::list_publishers,
            publishers::create_publisher
        ))
        .routes(routes!(
            publishers::get_publisher,
            publishers::put_publisher,
            publishers::delete_publisher
        ))
        .routes(routes!(publishers::publisher_activity))
        .routes(routes!(publishers::get_publisher_activity))
}

/// The pages of trusted publishing.
pub fn web_router<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    PublishingState: FromRef<S>,
    AccessState: FromRef<S>,
    CsrfManager: FromRef<S>,
{
    Router::new()
        .route("/grants", get(grants_web::grants_page))
        .route(
            "/clients/{client_id}/publisher-ceiling",
            get(ceiling_web::ceiling_page).post(ceiling_web::ceiling_form),
        )
        .route(
            "/clients/{client_id}/publisher-ceiling/delete",
            post(ceiling_web::delete_ceiling_form),
        )
        .route(
            "/clients/{client_id}/client-grants",
            get(client_grants_web::choose_client_page),
        )
        .route(
            "/clients/{client_id}/client-grants/{subject}",
            get(client_grants_web::edit_client_grants_page)
                .post(client_grants_web::edit_client_grants_form),
        )
        .route(
            "/clients/{client_id}/client-grants/{subject}/delete",
            post(client_grants_web::delete_client_grants_form),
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
            "/clients/{client_id}/publishers/{publisher_id}/activity",
            get(publisher_web::publisher_activity_page),
        )
        .route(
            "/clients/{client_id}/publishers/new",
            get(publisher_web::register_publisher).post(publisher_web::register_publisher_form),
        )
        .route(
            "/clients/{client_id}/publishers/{publisher_id}",
            get(publisher_web::edit_publisher)
                .post(publisher_web::edit_publisher_form)
                .delete(publisher_web::hx_delete_publisher),
        )
}

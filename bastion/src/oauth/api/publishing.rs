//! The trusted publishing routes, and the state they need.

use std::sync::Arc;

use axum::extract::FromRef;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{ceiling, grants_schema, publishers};
use crate::auth::audit::AuditLog;
use crate::auth::state::AccessState;
use crate::clients::ClientRegistry;
use crate::config::TrustedPublishingConfig;
use crate::db::Database;
use crate::oauth::publishers::PublisherRegistry;

/// What the trusted publishing routes use.
#[derive(Debug, Clone)]
pub struct PublishingState {
    pub(super) db: Database,
    /// Looks clients up, and forgets what it cached of one that changed.
    pub(super) clients: ClientRegistry,
    pub(super) publishers: PublisherRegistry,
    pub(super) trusted: Arc<TrustedPublishingConfig>,
    pub(super) audit: AuditLog,
}

impl PublishingState {
    /// Gather what the routes need.
    pub fn new(
        db: Database,
        clients: ClientRegistry,
        publishers: PublisherRegistry,
        trusted: TrustedPublishingConfig,
    ) -> Self {
        Self {
            audit: AuditLog::new(db.clone()),
            trusted: Arc::new(trusted),
            db,
            clients,
            publishers,
        }
    }
}

/// The routes for a client's trusted publishers, their ceiling and their grants schema.
///
/// They work under any application state which can produce what they use.
pub fn router<S>() -> OpenApiRouter<S>
where
    S: Clone + Send + Sync + 'static,
    PublishingState: FromRef<S>,
    AccessState: FromRef<S>,
{
    OpenApiRouter::new()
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

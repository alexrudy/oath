//! What people may do in each client: the routes for it, and the state they need.

use std::sync::Arc;

use axum::Router;
use axum::extract::FromRef;
use axum::routing::{get, post};
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{account_access_web, account_grants};
use crate::auth::audit::AuditLog;
use crate::auth::state::AccessState;
use crate::clients::ClientRegistry;
use crate::csrf::CsrfManager;
use crate::db::Database;
use crate::templates::Render;

/// What the account grants routes and pages use.
#[derive(Debug, Clone)]
pub struct PeopleState {
    pub(super) db: Database,
    pub(super) audit: AuditLog,
    pub(super) templates: Arc<Render>,
}

impl PeopleState {
    /// Gather what the routes need.
    pub fn new(db: Database, templates: Arc<Render>) -> Self {
        Self {
            audit: AuditLog::new(db.clone()),
            db,
            templates,
        }
    }
}

/// The account grants API.
///
/// It works under any application state which can produce what it uses.
pub fn api_router<S>() -> OpenApiRouter<S>
where
    S: Clone + Send + Sync + 'static,
    PeopleState: FromRef<S>,
    AccessState: FromRef<S>,
    ClientRegistry: FromRef<S>,
{
    OpenApiRouter::new()
        .routes(routes!(
            account_grants::put_account_grants,
            account_grants::delete_account_grants
        ))
        .routes(routes!(account_grants::list_account_grants))
        .routes(routes!(account_grants::list_client_grants))
        .routes(routes!(account_grants::own_grants))
        .routes(routes!(account_grants::account_access))
}

/// The pages of what each account may do.
pub fn web_router<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    PeopleState: FromRef<S>,
    AccessState: FromRef<S>,
    CsrfManager: FromRef<S>,
{
    Router::new()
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
}

//! General application router

use super::web::index_page;
use crate::server::AppState;
use crate::r#static::Static;
use axum::routing::get;
use tower_embed::EmbedServer;
use utoipa_axum::{router::OpenApiRouter, routes};

/// Create general application routes
pub fn create_general_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        // General web routes
        .route("/", get(index_page))
        .routes(routes!(crate::handlers::web::health_check))
        // Static file serving
        .route_service(
            "/static/{*path}",
            EmbedServer::<Static>::with_prefix("static/"),
        )
        // Bootstrap and htmx, which the shared page layout loads
        .merge(web_templates::assets().into())
}

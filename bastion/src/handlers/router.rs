//! General application router

use super::web::{health_check, index_page};
use crate::embed::EmbedServer;
use crate::server::AppState;
use crate::r#static::Static;
use axum::{Router, routing::get};

/// Create general application routes
pub fn create_general_router() -> Router<AppState> {
    Router::new()
        // General web routes
        .route("/", get(index_page))
        .route("/health", get(health_check))
        // Static file serving
        .route_service(
            "/static/{*path}",
            EmbedServer::<Static>::with_prefix("static/"),
        )
}

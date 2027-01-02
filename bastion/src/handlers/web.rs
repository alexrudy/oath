//! HTML page handlers

use crate::auth::middleware::AuthenticatedUser;
use crate::error::Result;
use crate::server::AppState;
use crate::views::general::IndexView;
use axum::extract::State;
use axum::response::Html;

/// Home/index page
pub async fn index_page(
    State(state): State<AppState>,
    user: Option<AuthenticatedUser>,
) -> Result<Html<String>> {
    state.templates.view(&IndexView {
        user: user.as_ref(),
    })
}

/// Liveness check
#[utoipa::path(
    get,
    path = "/healthz",
    tag = "health",
    responses(
        (status = 200, description = "The server is up", body = str),
    ),
)]
pub async fn health_check() -> &'static str {
    "OK"
}

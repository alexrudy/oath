//! HTML page handlers

use crate::auth::middleware::AuthenticatedUser;
use crate::error::Result;
use crate::server::AppState;
use crate::views::IndexView;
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

/// Health check endpoint
pub async fn health_check() -> &'static str {
    "OK"
}

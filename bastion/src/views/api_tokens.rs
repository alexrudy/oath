//! Administrators' API tokens.

use serde::Serialize;

use crate::auth::middleware::AdminUser;
use crate::models::ApiTokenInfo;
use crate::templates::View;

/// The API tokens part of an account page, as an administrator sees it
/// (`api-tokens-section.html`).
#[derive(Debug, Serialize)]
pub struct ApiTokensSection {
    /// Whether these are the signed-in administrator's own, who alone may add to them.
    pub own: bool,
    /// The tokens which still work.
    pub tokens: Vec<ApiTokenInfo>,
    pub enabled: bool,
    pub signed_in_recently: bool,
    pub default_ttl: String,
    pub max_ttl: String,
}

/// A new API token, shown once (`api-token.html`).
#[derive(Debug, Serialize)]
pub struct ApiTokenView<'a> {
    pub token: &'a str,
    pub info: &'a ApiTokenInfo,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for ApiTokenView<'_> {
    const TEMPLATE: &'static str = "api-token.html";
}

//! The home, error and not found pages.

use std::borrow::Cow;

use serde::Serialize;

use crate::auth::middleware::AuthenticatedUser;
use crate::templates::View;

/// Generic error page (`error.html`).
///
/// Rendered by the error-handling middleware for terminal/unexpected errors and
/// directly by handlers for expected, content-specific failures (e.g. an
/// invalid registration link) that want a tailored description and navbar.
#[derive(Debug, Serialize)]
pub struct ErrorView<'a> {
    /// Short error title.
    pub error: Cow<'a, str>,
    /// Optional longer description. Absent when `None` so the template's
    /// `{% if error_description is defined %}` guard behaves as before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_description: Option<Cow<'a, str>>,
    /// Authenticated user, when known, so the page renders the nav bar.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<&'a AuthenticatedUser>,
}

impl View for ErrorView<'_> {
    const TEMPLATE: &'static str = "error.html";
}

/// Not found page (`404.html`).
#[derive(Debug, Serialize)]
pub struct NotFoundView<'a> {
    /// What went wrong.
    #[serde(flatten)]
    pub error: ErrorView<'a>,
}

impl View for NotFoundView<'_> {
    const TEMPLATE: &'static str = "404.html";
}

/// Home page (`index.html`).
#[derive(Debug, Serialize)]
pub struct IndexView<'a> {
    /// The signed-in person, if any.
    pub user: Option<&'a AuthenticatedUser>,
}

impl View for IndexView<'_> {
    const TEMPLATE: &'static str = "index.html";
}

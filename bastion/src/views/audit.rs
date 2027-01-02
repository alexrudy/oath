//! The audit log.

use serde::Serialize;

use crate::auth::middleware::AdminUser;
use crate::templates::View;

/// The audit log (`audit.html`).
#[derive(Debug, Serialize)]
pub struct AuditView<'a> {
    /// Some entries, newest first.
    pub events: Vec<crate::models::AuditEvent>,
    /// What to ask for to see the entries before these, if there are any.
    pub older: Option<String>,
    /// Whether these are the newest entries.
    pub newest: bool,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for AuditView<'_> {
    const TEMPLATE: &'static str = "audit.html";
}

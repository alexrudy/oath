//! The audit log.

use serde::Serialize;

use crate::auth::middleware::AdminUser;
use crate::templates::View;

/// The audit log (`audit.html`).
#[derive(Debug, Serialize)]
pub struct AuditView<'a> {
    /// The newest entries, newest first.
    pub events: Vec<crate::models::AuditEvent>,
    /// How many entries are on record, which may be more than are listed.
    pub total: usize,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for AuditView<'_> {
    const TEMPLATE: &'static str = "audit.html";
}

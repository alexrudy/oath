//! The audit log, as the application's state writes it, and the page which shows it.

use axum::extract::State;
use axum::response::Html;

use super::access::Caller;
use super::middleware::AdminUser;
use crate::error::Result;
use crate::models::{AccountId, AuditAction};
use crate::server::AppState;
use crate::views::audit::AuditView;

/// The most entries the audit page lists.
const AUDIT_LIMIT: usize = 200;

impl AppState {
    /// [`bastion_web::auth::audit::AuditLog::record`].
    pub async fn audit(
        &self,
        caller: &Caller,
        action: AuditAction,
        target: impl Into<String>,
        detail: Option<String>,
    ) {
        self.access
            .audit_log()
            .record(caller, action, target, detail)
            .await;
    }

    /// [`bastion_web::auth::audit::AuditLog::account_label`].
    pub async fn account_label(&self, id: AccountId) -> String {
        self.access.audit_log().account_label(id).await
    }
}

/// The audit page: the newest entries of the log.
pub async fn audit_page(State(state): State<AppState>, user: AdminUser) -> Result<Html<String>> {
    let (events, total) = state.db.audit().recent(AUDIT_LIMIT).await?;
    state.templates.view(&AuditView {
        events,
        total,
        user: &user,
        page: "audit",
    })
}

//! The audit log, as the application's state writes it, and the page which shows it.

use axum::extract::{Query, State};
use axum::response::Html;
use serde::Deserialize;

use super::access::Caller;
use super::middleware::AdminUser;
use crate::error::{Error, Result};
use crate::models::{AccountId, AuditAction, AuditCursor};
use crate::server::AppState;
use crate::views::audit::{AuditDay, AuditView};

/// The most entries the audit page lists at a time.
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

/// Which part of the log to show.
#[derive(Debug, Deserialize)]
pub struct AuditParams {
    /// Show the entries older than this, an [`AuditCursor`], and not the newest.
    before: Option<String>,
}

/// The audit page: the newest entries of the log, and links back through the rest.
pub async fn audit_page(
    State(state): State<AppState>,
    user: AdminUser,
    Query(params): Query<AuditParams>,
) -> Result<Html<String>> {
    let before = params
        .before
        .map(|text| text.parse::<AuditCursor>())
        .transpose()
        .map_err(|error| Error::invalid_request(error.to_string()))?;
    let page = state.db.audit().page(before, AUDIT_LIMIT).await?;
    state.templates.view(&AuditView {
        days: AuditDay::group(page.events),
        older: page.older.map(|cursor| cursor.to_string()),
        newest: before.is_none(),
        user: &user,
        page: "audit",
    })
}

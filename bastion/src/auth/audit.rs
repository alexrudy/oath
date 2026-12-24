//! Recording administrative actions in the audit log, and showing the log.

use axum::extract::State;
use axum::response::Html;

use super::access::Caller;
use super::middleware::AdminUser;
use crate::db::Database;
use crate::error::Result;
use crate::models::{AccountId, AuditAction, NewAuditEvent};
use crate::server::AppState;
use crate::views::audit::AuditView;

/// The most entries the audit page lists.
const AUDIT_LIMIT: usize = 200;

/// The log of administrative actions.
#[derive(Debug, Clone)]
pub struct AuditLog {
    db: Database,
}

impl AuditLog {
    /// The log kept in `db`.
    pub fn new(db: Database) -> Self {
        Self { db }
    }

    /// Record an administrative action, once it has happened.
    ///
    /// The log is best-effort: if the entry can't be written, the failure is logged and
    /// the action stands. An outage of the log then can't stop an administrator from,
    /// say, disabling a compromised account.
    pub async fn record(
        &self,
        caller: &Caller,
        action: AuditAction,
        target: impl Into<String>,
        detail: Option<String>,
    ) {
        let (actor_account, actor) = match caller {
            Caller::Session { account } => (Some(*account), self.account_label(*account).await),
            Caller::ApiToken { account, token } => (
                Some(*account),
                format!("{} (API token {token})", self.account_label(*account).await),
            ),
            Caller::Local { token } => (None, format!("local token {token}")),
            Caller::Manager { account } => (
                Some(*account),
                format!("{} (publisher manager)", self.account_label(*account).await),
            ),
            Caller::Registrar {
                name, namespace, ..
            } => (None, format!("registrar {name} (namespace {namespace})")),
        };
        let event = NewAuditEvent {
            actor_account,
            actor,
            action,
            target: target.into(),
            detail,
        };
        if let Err(error) = self.db.audit().record(&event).await {
            tracing::error!(%error, action = action.as_str(), "Failed to write the audit log");
        }
    }

    /// An account as the audit log names it: its email address, or its id if the
    /// account is gone or can't be read.
    pub async fn account_label(&self, id: AccountId) -> String {
        match self.db.accounts().get_by_id(id).await {
            Ok(Some(account)) => account.email,
            _ => id.to_string(),
        }
    }
}

impl AppState {
    /// [`AuditLog::record`].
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

    /// [`AuditLog::account_label`].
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

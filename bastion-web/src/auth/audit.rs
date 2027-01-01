//! Recording administrative actions in the audit log.

use super::access::Caller;
use crate::db::Database;
use crate::models::{AccountId, AuditAction, NewAuditEvent};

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
                name,
                namespace,
                key,
                ..
            } => {
                let key = key
                    .as_ref()
                    .map_or_else(String::new, |key| format!(", key {key}"));
                (
                    None,
                    format!("registrar {name} (namespace {namespace}{key})"),
                )
            }
        };
        self.record_as(actor_account, actor, action, target, detail)
            .await;
    }

    /// [`record`](Self::record) an action of something which is not a [`Caller`], named in
    /// words which will still make sense after it is gone.
    pub async fn record_as(
        &self,
        actor_account: Option<AccountId>,
        actor: String,
        action: AuditAction,
        target: impl Into<String>,
        detail: Option<String>,
    ) {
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

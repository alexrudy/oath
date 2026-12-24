//! The audit log: a record of administrative actions.

use jiff::Timestamp;
use uuid::Uuid;

use super::AccountId;

/// What was done. Stored as its dotted name, so the log stays readable if a variant is
/// later renamed or removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditAction {
    AccountEnable,
    AccountDisable,
    AccountPromote,
    AccountDemote,
    AccountDelete,
    AccountInvite,
    CredentialReset,
    ClientRegister,
    ClientDelete,
    ClientUpdate,
    ClientSecretRotate,
    /// A public client's service secret was made or rotated.
    ServiceSecretSet,
    ServiceSecretDelete,
    PublisherRegister,
    PublisherUpdate,
    PublisherDelete,
    GrantsSchemaSet,
    PublisherCeilingSet,
    AccountGrantsSet,
    AccountGrantsDelete,
    ApiTokenCreate,
    ApiTokenRevoke,
    RegistrarCreate,
    RegistrarUpdate,
    RegistrarRevoke,
    RegistrarRejected,
    CredentialCreate,
    CredentialRevoke,
    ClientEnable,
}

impl AuditAction {
    /// The name stored in the log.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AccountEnable => "account.enable",
            Self::AccountDisable => "account.disable",
            Self::AccountPromote => "account.promote",
            Self::AccountDemote => "account.demote",
            Self::AccountDelete => "account.delete",
            Self::AccountInvite => "account.invite",
            Self::CredentialReset => "account.credential_reset",
            Self::ClientRegister => "client.register",
            Self::ClientDelete => "client.delete",
            Self::ClientUpdate => "client.update",
            Self::ClientSecretRotate => "client.rotate_secret",
            Self::ServiceSecretSet => "client.service_secret_set",
            Self::ServiceSecretDelete => "client.service_secret_delete",
            Self::PublisherRegister => "publisher.register",
            Self::PublisherUpdate => "publisher.update",
            Self::PublisherDelete => "publisher.delete",
            Self::GrantsSchemaSet => "client.grants_schema",
            Self::PublisherCeilingSet => "client.publisher_ceiling",
            Self::AccountGrantsSet => "account.grants_set",
            Self::AccountGrantsDelete => "account.grants_delete",
            Self::ApiTokenCreate => "api_token.create",
            Self::ApiTokenRevoke => "api_token.revoke",
            Self::RegistrarCreate => "registrar.create",
            Self::RegistrarUpdate => "registrar.update",
            Self::RegistrarRevoke => "registrar.revoke",
            Self::RegistrarRejected => "registrar.rejected",
            Self::CredentialCreate => "registrar.credential_create",
            Self::CredentialRevoke => "registrar.credential_revoke",
            Self::ClientEnable => "client.enable",
        }
    }
}

/// An action to record.
#[derive(Debug, Clone)]
pub struct NewAuditEvent {
    /// The account which acted, if an account did.
    pub actor_account: Option<AccountId>,
    /// Who acted, in words which will still make sense after they are gone.
    pub actor: String,
    pub action: AuditAction,
    /// What it was done to, in words.
    pub target: String,
    pub detail: Option<String>,
}

/// A recorded action.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AuditEvent {
    pub id: Uuid,
    pub at: Timestamp,
    pub actor_account: Option<Uuid>,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: Option<String>,
}

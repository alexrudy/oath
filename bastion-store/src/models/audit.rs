//! The audit log: a record of administrative actions.

use std::fmt;
use std::str::FromStr;

use jiff::Timestamp;
use uuid::Uuid;

use super::AccountId;

/// What was done. Stored as its dotted name, so the log stays readable if a variant is
/// later renamed or removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditAction {
    /// An account was enabled.
    AccountEnable,
    /// An account was disabled.
    AccountDisable,
    /// An account was made an administrator.
    AccountPromote,
    /// An account stopped being an administrator.
    AccountDemote,
    /// An account was deleted.
    AccountDelete,
    /// A new account was invited.
    AccountInvite,
    /// A person's passkey or password was reset.
    CredentialReset,
    /// A client was registered.
    ClientRegister,
    /// A client was deleted.
    ClientDelete,
    /// A client's settings were changed.
    ClientUpdate,
    /// A client's secret was replaced.
    ClientSecretRotate,
    /// A public client's service secret was made or rotated.
    ServiceSecretSet,
    /// A public client's service secret was removed.
    ServiceSecretDelete,
    /// A trusted publisher was registered.
    PublisherRegister,
    /// A trusted publisher was changed.
    PublisherUpdate,
    /// A trusted publisher was deleted.
    PublisherDelete,
    /// A client's grants schema was changed.
    GrantsSchemaSet,
    /// A client's publisher ceiling was changed.
    PublisherCeilingSet,
    /// An account's access to a client was set.
    AccountGrantsSet,
    /// An account's access to a client was removed.
    AccountGrantsDelete,
    /// A client's access to another client was set.
    ClientGrantsSet,
    /// A client's access to another client was removed.
    ClientGrantsDelete,
    /// An API token was created.
    ApiTokenCreate,
    /// An API token was revoked.
    ApiTokenRevoke,
    /// A client token was created.
    ClientTokenCreate,
    /// A client token was revoked.
    ClientTokenRevoke,
    /// A registrar was created.
    RegistrarCreate,
    /// A registrar was changed.
    RegistrarUpdate,
    /// A registrar was revoked.
    RegistrarRevoke,
    /// A registrar asked for something it may not do.
    RegistrarRejected,
    /// A registrar was given a new credential.
    CredentialCreate,
    /// A registrar's credential was revoked.
    CredentialRevoke,
    /// The database was restored from a backup.
    DatabaseRestore,
    /// A client was disabled.
    ClientDisable,
    /// A disabled client was enabled.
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
            Self::ClientGrantsSet => "client.grants_set",
            Self::ClientGrantsDelete => "client.grants_delete",
            Self::ApiTokenCreate => "api_token.create",
            Self::ApiTokenRevoke => "api_token.revoke",
            Self::ClientTokenCreate => "client_token.create",
            Self::ClientTokenRevoke => "client_token.revoke",
            Self::RegistrarCreate => "registrar.create",
            Self::RegistrarUpdate => "registrar.update",
            Self::RegistrarRevoke => "registrar.revoke",
            Self::RegistrarRejected => "registrar.rejected",
            Self::CredentialCreate => "registrar.credential_create",
            Self::CredentialRevoke => "registrar.credential_revoke",
            Self::DatabaseRestore => "database.restore",
            Self::ClientDisable => "client.disable",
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
    /// What was done.
    pub action: AuditAction,
    /// What it was done to, in words.
    pub target: String,
    /// Anything more worth knowing about it.
    pub detail: Option<String>,
}

/// An entry from a service, ready to record.
#[derive(Debug, Clone)]
pub struct ReceivedAuditEntry {
    /// What the service sent.
    pub entry: bastion_api::AuditEntry,
    /// The account which acted, if Bastion knows it.
    pub actor_account: Option<AccountId>,
    /// Who acted, in words which will still make sense after they are gone.
    pub actor: String,
}

/// A recorded action.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AuditEvent {
    /// Names this entry.
    pub id: Uuid,
    /// When the action happened.
    pub at: Timestamp,
    /// The account which acted, if a person did.
    pub actor_account: Option<Uuid>,
    /// Who acted, in words.
    pub actor: String,
    /// Whether `actor` is only what a service said, and not someone Bastion identified.
    pub actor_claimed: bool,
    /// The stored name of the action: see [`AuditAction::as_str`]. A service has its own.
    pub action: String,
    /// What it was done to, in words.
    pub target: String,
    /// Anything more worth knowing about it.
    pub detail: Option<String>,
    /// The client whose service sent the entry. `None` for Bastion's own.
    pub client_id: Option<String>,
    /// When it arrived, if a service sent it. `at` is then by the service's clock.
    pub received_at: Option<Timestamp>,
    /// Whether it arrived more than a minute after it happened.
    pub arrived_late: bool,
    /// How the actor had authenticated to the service.
    pub via: Option<String>,
    /// The value before, as JSON.
    pub before: Option<String>,
    /// The value after, as JSON.
    pub after: Option<String>,
}

/// Which entries of the log to read. Every condition which is set has to hold.
#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    /// Who the entries came from.
    pub service: Option<AuditSource>,
    /// Part of who acted, ignoring ASCII case.
    pub actor: Option<String>,
    /// The start of the action's name, such as `client.`.
    pub action: Option<String>,
    /// Part of what it was done to, ignoring ASCII case.
    pub target: Option<String>,
    /// Only what happened at this time or later.
    pub since: Option<Timestamp>,
    /// Only what happened before this time.
    pub until: Option<Timestamp>,
}

/// Where an entry came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditSource {
    /// Bastion itself.
    Bastion,
    /// The service of the client with this id.
    Client(String),
}

/// Some of the log, newest first.
#[derive(Debug, Clone)]
pub struct AuditPage {
    /// The entries.
    pub events: Vec<AuditEvent>,
    /// Where the older ones begin, if there are any.
    pub older: Option<AuditCursor>,
}

/// A place in the log, just after an entry. It still works once that entry has expired.
///
/// As text it is fit for a URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditCursor {
    /// When the entry happened, in Unix milliseconds.
    pub(crate) at: i64,
    /// The entry.
    pub(crate) id: Uuid,
}

impl fmt::Display for AuditCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}_{}", self.at, self.id)
    }
}

/// The text is not an [`AuditCursor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not a place in the audit log")]
pub struct InvalidAuditCursor;

impl FromStr for AuditCursor {
    type Err = InvalidAuditCursor;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (at, id) = text.split_once('_').ok_or(InvalidAuditCursor)?;
        Ok(Self {
            at: at.parse().map_err(|_| InvalidAuditCursor)?,
            id: id.parse().map_err(|_| InvalidAuditCursor)?,
        })
    }
}

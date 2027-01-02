use uuid::Uuid;

/// One entry of the audit log: an administrative action somebody took, in Bastion or in a
/// service which sent it here.
///
/// Entries are append-only and keep what they need to be read on their own. The actor
/// and target are not relations, so an entry outlives the account or client it names.
#[derive(Debug, toasty::Model)]
#[table = "audit_log"]
#[unique(client_id, entry_id)]
pub struct AuditRow {
    #[key]
    pub id: Uuid,

    /// When it happened.
    #[index]
    pub at: i64,

    /// The account which acted, if it was one. Not a Toasty relation.
    pub actor_account: Option<Uuid>,

    /// Who acted, as it read at the time: an email address, or a description of the
    /// token.
    pub actor: String,

    /// What was done, such as `account.disable`.
    pub action: String,

    /// What it was done to, as it read at the time.
    pub target: String,

    /// Anything else worth knowing.
    pub detail: Option<String>,

    /// The `sub` which a service gave for the actor, if it gave one. `actor` is then who
    /// Bastion found it to be, and otherwise the service's own words.
    pub actor_subject: Option<String>,

    /// The client whose service sent this entry. `None` for Bastion's own.
    pub client_id: Option<String>,

    /// The service's own id for the entry, so that sending it again adds nothing. `None` for
    /// Bastion's own.
    pub entry_id: Option<Uuid>,

    /// When the entry arrived, by Bastion's clock. `at` is by the service's. `None` for
    /// Bastion's own.
    #[index]
    pub received_at: Option<i64>,

    /// How the actor had authenticated to the service.
    pub via: Option<String>,

    /// The value before, as JSON.
    pub before: Option<String>,

    /// The value after, as JSON.
    pub after: Option<String>,
}

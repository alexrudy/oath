use uuid::Uuid;

/// One entry of the audit log: an administrative action somebody took.
///
/// Entries are append-only and keep what they need to be read on their own. The actor
/// and target are not relations, so an entry outlives the account or client it names.
#[derive(Debug, toasty::Model)]
#[table = "audit_log"]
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
}

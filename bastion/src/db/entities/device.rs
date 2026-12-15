use uuid::Uuid;

/// A device's request for access, until a person answers it and the device collects the
/// tokens.
#[derive(Debug, toasty::Model)]
#[table = "device_grants"]
pub struct DeviceGrantRow {
    /// A hash of the device code, which only the device holds. See
    /// [`crate::models::device::hash_device_code`].
    #[key]
    pub device_code_hash: String,

    /// What the person types, without a separator. No two live grants share one.
    #[unique]
    pub user_code: String,

    pub client_id: String,

    pub scope: Option<String>,

    /// The resources (RFC 8707) the device asked for, if it did: space-separated, as in
    /// the authorization grant.
    pub resource: Option<String>,

    /// `pending`, `approved` or `denied`.
    pub status: String,

    /// The account which approved. Not a Toasty relation: a grant that outlives its
    /// account is refused when the account is looked up.
    pub account_id: Option<Uuid>,

    pub created_at: i64,

    #[index]
    pub expires_at: i64,

    /// The least time between polls, in milliseconds.
    pub interval_ms: i64,

    pub last_polled_at: Option<i64>,
}

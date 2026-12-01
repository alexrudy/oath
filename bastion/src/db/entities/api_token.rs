use uuid::Uuid;

/// An administrator's API token. The token itself is not stored, only its hash.
#[derive(Debug, toasty::Model)]
#[table = "api_tokens"]
pub struct ApiTokenRow {
    #[key]
    pub id: Uuid,

    /// The account the token acts for. Not a Toasty relation: the row is kept as a
    /// record after the account is deleted.
    #[index]
    pub account_id: Uuid,

    /// The person's label.
    pub name: String,

    /// SHA-256 of the whole token, in hex.
    #[unique]
    pub hash: String,

    /// Space-separated.
    pub scope: String,

    pub created_at: i64,

    #[index]
    pub expires_at: i64,

    pub last_used_at: Option<i64>,

    pub revoked_at: Option<i64>,
}

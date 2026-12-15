use uuid::Uuid;

/// A signed access or refresh token which Bastion has issued, identified by its
/// `jti`. A token without a row here is not accepted.
#[derive(Debug, toasty::Model)]
#[table = "tokens"]
pub struct TokenRow {
    #[key]
    pub jti: Uuid,

    /// Access or refresh, as the token type URN.
    pub kind: String,

    pub subject: String,

    /// The account the token acts for, if it acts for a person. Not a Toasty
    /// relation: a token that outlives its account is refused when the account is
    /// looked up.
    #[index]
    pub account_id: Option<Uuid>,

    /// The client the token was issued to. Not always its audience: a token for a resource
    /// (RFC 8707) has the resource as its audience.
    #[index]
    pub client_id: String,

    /// Shared by the tokens issued together, and by every token refreshed from them.
    #[index]
    pub grant_id: Uuid,

    pub scopes: Vec<String>,

    pub issued_at: i64,

    #[index]
    pub expires_at: i64,

    pub revoked_at: Option<i64>,
}

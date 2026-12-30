use uuid::Uuid;

/// A short-lived, single-use OAuth authorization code.
#[derive(Debug, toasty::Model)]
#[table = "authorization_grants"]
pub struct AuthorizationGrantRow {
    #[key]
    pub code: String,

    /// The account the code was issued to. Not a Toasty relation: a code that
    /// outlives its account is refused when the account is looked up.
    pub account_id: Uuid,

    pub client_id: String,

    pub redirect_uri: String,

    pub scope: Option<String>,

    /// The resources (RFC 8707) the authorization request asked for, if it did: space-separated
    /// (a resource is a URI with no space in it). The column is named for when it held one.
    pub resource: Option<String>,

    pub nonce: Option<String>,

    pub code_challenge: Option<String>,

    pub code_challenge_method: Option<String>,

    /// When the person signed in, if that is to be told to the client.
    pub auth_time: Option<i64>,

    pub created_at: i64,

    #[index]
    pub expires_at: i64,
}

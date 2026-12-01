/// A registered OAuth client.
#[derive(Debug, toasty::Model)]
#[table = "oauth_clients"]
pub struct OAuthClientRow {
    #[key]
    pub client_id: String,

    /// Approved hostname for OAuth redirects.
    pub domain: String,

    /// User-facing name.
    pub name: String,

    /// PHC-format hash of the secret for confidential clients; `NULL` for
    /// public clients. See `PasswordHash::as_phc` and `PasswordHash::from_phc`.
    pub client_secret: Option<String>,

    pub created_at: i64,

    /// Space-separated scopes the client may get for itself with the client
    /// credentials grant. Empty if it may not use that grant.
    pub service_scopes: String,
}

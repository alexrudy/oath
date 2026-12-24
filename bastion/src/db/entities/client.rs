/// A registered OAuth client.
#[derive(Debug, toasty::Model)]
#[table = "oauth_clients"]
pub struct OAuthClientRow {
    #[key]
    pub client_id: String,

    /// Approved hostnames for OAuth redirects, separated by spaces. A hostname has no
    /// spaces, and a column that held one hostname still reads as a list of one.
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

    /// Space-separated resources (RFC 8707) the client may ask for tokens for. A resource is
    /// an absolute URI with no spaces. Empty if it may ask for none.
    pub resources: String,

    /// Space-separated capabilities an administrator gave the client, such as
    /// `bastion:admin:device`. Empty if it has none.
    pub capabilities: String,

    /// Space-separated redirect URIs, matched exactly. Empty for a client that is matched by
    /// `domain` instead.
    pub redirect_uris: String,

    /// How the client was registered: `admin` or `dynamic`.
    pub registered_via: String,
    /// The namespace of a client a registrar made. Empty for any other.
    pub namespace: String,

    /// The registrar that made the client, if one did.
    #[index]
    pub registrar_id: Option<uuid::Uuid>,

    /// When the secret was last made or rotated. `NULL` for a public client, and for a
    /// confidential one whose secret was made before this was recorded.
    pub secret_set_at: Option<i64>,

    /// PHC-format hash of the secret with which a public client's service asks about its
    /// accounts. `NULL` if it has none.
    pub service_secret: Option<String>,

    /// When the service secret was last made or rotated.
    pub service_secret_set_at: Option<i64>,

    /// What the managers of the client may configure for its trusted publishers, as JSON
    /// (`bastion_api::PublisherCeiling`). `NULL` if they may do nothing.
    pub publisher_ceiling: Option<String>,

    /// When the client was disabled, if it is.
    pub disabled_at: Option<i64>,

    /// Why it was disabled.
    pub disabled_reason: Option<String>,
}

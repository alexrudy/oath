use oath_grants::Detail;
use toasty::Json;
use uuid::Uuid;

/// A bearer token for one client, with scopes and grants of its own. The token itself is not
/// stored, only its hash.
#[derive(Debug, toasty::Model)]
#[table = "client_tokens"]
pub struct ClientTokenRow {
    #[key]
    pub id: Uuid,

    /// The client the token is for. Not a Toasty relation; deleting a client deletes its
    /// tokens (see the clients repository).
    #[index]
    pub client_id: String,

    /// The administrator who created the token. Not a Toasty relation: the token outlives the
    /// account.
    #[index]
    pub created_by: Uuid,

    /// The person's label.
    pub name: String,

    /// SHA-256 of the whole token, in hex.
    #[unique]
    pub hash: String,

    /// Space-separated.
    pub scope: String,

    /// The grants, checked against the client's schema when the token was created.
    #[column(type = text)]
    pub grants: Json<Vec<Detail>>,

    pub created_at: i64,

    #[index]
    pub expires_at: i64,

    pub last_used_at: Option<i64>,

    pub revoked_at: Option<i64>,
}

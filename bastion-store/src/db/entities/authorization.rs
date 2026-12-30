use std::collections::BTreeMap;

use oath_types::ScopeSet;
use toasty::{Deferred, Json};
use uuid::Uuid;

use super::AccountRow;

/// A user's grant of access to a client application.
///
/// There is at most one authorization per account and client.
#[derive(Debug, toasty::Model)]
#[table = "authorizations"]
#[unique(account_id, client_id)]
pub struct AuthorizationRow {
    #[key]
    pub id: Uuid,

    #[index]
    pub account_id: Uuid,

    #[belongs_to]
    pub account: Deferred<AccountRow>,

    /// The authorized client. Not a Toasty relation; instead deleting a client
    /// deletes its authorizations (see the clients repository).
    #[index]
    pub client_id: String,

    pub scopes: Vec<String>,

    pub granted_at: i64,

    pub last_used: i64,

    /// The scopes approved at each resource. `None` in a row from before they were recorded,
    /// which approves no resource.
    #[column(type = text)]
    pub resources: Option<Json<BTreeMap<String, ScopeSet>>>,
}

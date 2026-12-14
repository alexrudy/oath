use toasty::Deferred;
use uuid::Uuid;

use super::{AuthorizationRow, PasskeyRow, TailscaleIdentityRow};

/// A user account.
///
/// Passkeys and authorizations live in their own tables and are attached to the
/// domain [`Account`](crate::models::Account) when it is loaded. Deleting an
/// account cascades to all of them (Toasty deletes `has_many` children).
///
/// Load the relations with `.include(AccountRow::fields().passkeys())`; reading
/// an un-included relation with `.get()` panics.
#[derive(Debug, toasty::Model)]
#[table = "accounts"]
pub struct AccountRow {
    #[key]
    pub id: Uuid,

    /// Always stored lower-cased; see the accounts repository.
    #[unique]
    pub email: String,

    /// `active` or `disabled`.
    pub status: String,

    pub admin: bool,

    /// What the person calls themselves; `NULL` when never set. Not unique and
    /// not an identifier.
    pub display_name: Option<String>,

    /// PHC-format password hash (`$argon2id$...`); `NULL` when no password is
    /// set. See `PasswordHash::as_phc` and `PasswordHash::from_phc`.
    pub password: Option<String>,

    pub created_at: i64,

    #[has_many(pair = account)]
    pub passkeys: Deferred<Vec<PasskeyRow>>,

    #[has_many(pair = account)]
    pub authorizations: Deferred<Vec<AuthorizationRow>>,

    #[has_many(pair = account)]
    pub tailscale_identities: Deferred<Vec<TailscaleIdentityRow>>,
}

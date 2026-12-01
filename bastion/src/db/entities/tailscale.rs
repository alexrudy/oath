use toasty::Deferred;
use uuid::Uuid;

use super::AccountRow;

/// A person's Tailscale identity, linked to their account.
///
/// A tailnet's user is linked to at most one account, so that a sign-in finds one account.
/// An account may link more than one identity (a person may belong to more than one
/// tailnet). Deleting an account deletes its links.
#[derive(Debug, toasty::Model)]
#[table = "tailscale_identities"]
#[unique(tailnet, tailscale_user)]
pub struct TailscaleIdentityRow {
    #[key]
    pub id: Uuid,

    #[index]
    pub account_id: Uuid,

    #[belongs_to]
    pub account: Deferred<AccountRow>,

    /// The tailnet, lower-cased: `example.ts.net`.
    pub tailnet: String,

    /// Tailscale's id for the user, which stays the same when their login name changes.
    pub tailscale_user: i64,

    /// The login name when the identity was linked. For display only: it is never checked.
    pub login_name: String,

    pub created_at: i64,
}

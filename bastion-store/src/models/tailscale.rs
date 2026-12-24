//! A Tailscale identity linked to an account.

use jiff::Timestamp;
use serde::Serialize;
use uuid::Uuid;

use super::AccountId;

/// A person's Tailscale identity, which signs in to one account.
///
/// It is the tailnet and Tailscale's id for the user, and not their login name, which can
/// change and which a tailnet's identity provider may not have verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TailscaleLink {
    /// Names the link, to unlink it.
    pub id: Uuid,

    /// The account the person signs in to.
    pub account: AccountId,

    /// The tailnet, such as `example.ts.net`.
    pub tailnet: String,

    /// Tailscale's id for the user.
    pub user: i64,

    /// The person's login name when they linked, for display only.
    pub login_name: String,

    /// When the account was linked.
    pub created_at: Timestamp,
}

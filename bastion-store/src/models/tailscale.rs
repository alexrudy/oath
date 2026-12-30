//! A Tailscale identity linked to an account, and the machines it signs in from.

use jiff::Timestamp;
use serde::Serialize;
use uuid::Uuid;

use super::AccountId;

/// A person's Tailscale identity, which signs in to one account.
///
/// It is the tailnet and Tailscale's id for the user, and not their login name, which can
/// change and which a tailnet's identity provider may not have verified. It signs in only from
/// the machines the person approved.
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

    /// The machines it may sign in from, oldest first. There may be none.
    pub machines: Vec<TailscaleMachine>,
}

/// A machine which a person approved to sign in as them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TailscaleMachine {
    /// Names the approval, to remove it. Approving the machine again after that makes
    /// another.
    pub id: Uuid,

    /// Tailscale's stable id for the machine.
    pub node: String,

    /// The machine's name when it was last approved, for display only.
    pub name: String,

    /// When the machine was approved.
    pub created_at: Timestamp,
}

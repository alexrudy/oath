//! What a person may do in a service: `/api/accounts/{id}/grants` and its relations.
//!
//! A record holds one account's grants, and the roles it has, for one client. The client's
//! grants schema checks it, the same schema its trusted publishers' grants fit.

use jiff::Timestamp;
use oath_grants::Detail;
use serde::{Deserialize, Serialize};

use crate::ids::AccountId;

/// What an account may do in one client, as an administrator sets it. The body of
/// `PUT /api/accounts/{id}/grants/{client}`, and the part of `POST /api/accounts` for each client.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AccountGrants {
    /// What the account may do, as grants. They are checked against the client's grants schema.
    #[serde(default)]
    pub grants: Vec<Detail>,

    /// The roles the account has. Each is a role in the client's grants schema. Bastion keeps
    /// the names: the client decides what a role allows.
    #[serde(default)]
    pub roles: Vec<String>,
}

/// An account's record for a client, as it is stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AccountGrantsRecord {
    /// The account.
    pub account: AccountId,

    /// The client.
    pub client: String,

    /// What the account may do.
    pub grants: Vec<Detail>,

    /// The roles the account has.
    pub roles: Vec<String>,

    /// When the record was last set.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub updated_at: Timestamp,

    /// Who set it last, in words.
    pub updated_by: String,
}

/// The answer to a client's question about an account: `GET
/// /api/clients/{client}/accounts/{account}/grants`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AccountAccess {
    /// Whether the account exists and is not disabled. If not, the client treats the caller as
    /// nobody, whatever else is here.
    pub active: bool,

    /// What the account may do in the client. Empty if it is not active.
    pub grants: Vec<Detail>,

    /// The roles it has in the client. Empty if it is not active.
    pub roles: Vec<String>,
}

impl AccountAccess {
    /// The answer for an account which is not active, or does not exist.
    pub fn inactive() -> Self {
        Self {
            active: false,
            grants: Vec::new(),
            roles: Vec::new(),
        }
    }

    /// Whether the account is active and has `role` in the client.
    pub fn has_role(&self, role: &str) -> bool {
        self.active && self.roles.iter().any(|held| held == role)
    }
}

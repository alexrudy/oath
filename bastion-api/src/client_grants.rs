//! What one client may do in another: `/api/clients/{client}/client-grants` and its relations.
//!
//! A service which acts as itself, with the client credentials grant, has a token which says
//! who it is and carries no grants. The client it calls asks Bastion what it may do there, as
//! it does for a person. A record holds one such client's grants, checked against the grants
//! schema of the client they are in.

use jiff::Timestamp;
use oath_grants::Detail;
use serde::{Deserialize, Serialize};

/// The body of `PUT /api/clients/{client}/client-grants/{subject}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ClientGrants {
    /// What the client may do, as grants. They are checked against the grants schema.
    #[serde(default)]
    pub grants: Vec<Detail>,
}

/// One client's record in another, as it is stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ClientGrantsRecord {
    /// The client the grants are in.
    pub client: String,

    /// The client which holds them.
    pub subject: String,

    /// What the subject may do.
    pub grants: Vec<Detail>,

    /// When the record was last set.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub updated_at: Timestamp,

    /// Who set it last, in words.
    pub updated_by: String,
}

/// The answer to a client's question about another: `GET
/// /api/clients/{client}/clients/{subject}/grants`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SubjectAccess {
    /// Whether the subject exists, is not disabled and is confidential. If not, the client
    /// treats the caller as nobody, whatever else is here.
    pub active: bool,

    /// What the subject may do in the client. Empty if it is not active.
    pub grants: Vec<Detail>,
}

impl SubjectAccess {
    /// The answer for a client which is not active, or does not exist.
    pub fn inactive() -> Self {
        Self {
            active: false,
            grants: Vec::new(),
        }
    }
}

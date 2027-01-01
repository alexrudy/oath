//! Client tokens: bearer credentials for one client, with scopes and grants of their own.
//! `/api/clients/{client}/tokens` and its relations.
//!
//! An administrator creates one for a script. The script sends it to the client's service,
//! which asks Bastion about it, or exchanges it for a short-lived JWT. See
//! `bastion/reference/CLIENT_TOKENS.md`.

use jiff::Timestamp;
use oath_grants::Detail;
use oath_types::ScopeSet;
use secret::Secret;
use serde::{Deserialize, Serialize};

use crate::ids::{AccountId, TokenId};

/// What every client token begins with. A service which is sent a bearer value with it asks
/// Bastion about it, and verifies any other as a JWT.
pub const CLIENT_TOKEN_PREFIX: &str = "bastion_client_";

/// The body of `POST /api/clients/{client}/tokens`. A token needs a scope or a grant.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateClientTokenRequest {
    /// A label, for people to tell tokens apart.
    pub name: String,

    /// The token's scopes, in the client's own vocabulary, separated by spaces.
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub scope: ScopeSet,

    /// What the token may do, as grants. They are checked against the client's grants schema.
    #[serde(default)]
    pub grants: Vec<Detail>,

    /// How long the token lasts, such as `90d`. The server chooses if this is left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<String>,
}

/// A new client token. This is the only time the token itself is sent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateClientTokenResponse {
    /// The bearer token.
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub token: Secret,

    /// What Bastion keeps of it.
    #[serde(flatten)]
    pub info: ClientTokenInfo,
}

/// What Bastion records of a client token. The token itself is not kept.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ClientTokenInfo {
    /// What names the token.
    pub id: TokenId,

    /// The client the token is for.
    pub client: String,

    /// The administrator who created it. The token does not act for them, and keeps working
    /// without them.
    pub created_by: AccountId,

    /// The label it was given.
    pub name: String,

    /// Its scopes.
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub scope: ScopeSet,

    /// What it may do.
    pub grants: Vec<Detail>,

    /// When it was created.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub created_at: Timestamp,

    /// When it stops working.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub expires_at: Timestamp,

    /// When Bastion was last asked about it or exchanged it, to within a minute.
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub last_used_at: Option<Timestamp>,

    /// When it was revoked, if it was.
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub revoked_at: Option<Timestamp>,
}

impl ClientTokenInfo {
    /// The `sub` of the JWTs made from the token with this id. It names no account, client or
    /// publisher, so it is never mistaken for one of theirs.
    pub fn subject_of(id: TokenId) -> String {
        format!("token:{id}")
    }

    /// Whether the token is neither revoked nor expired at `now`.
    pub fn works_at(&self, now: Timestamp) -> bool {
        self.revoked_at.is_none() && now < self.expires_at
    }
}

/// The body of `POST /api/clients/{client}/tokens/check`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CheckClientTokenRequest {
    /// The token the service was sent.
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub token: Secret,
}

/// The answer to a service's question about a client token.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TokenAccess {
    /// Whether the token works, in the client which asked. If not, the service treats the
    /// caller as nobody, and nothing else is said.
    pub active: bool,

    /// What the token may do. Absent if it is not active.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub token: Option<ActiveToken>,
}

/// A client token which works.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ActiveToken {
    /// What names the token, for logs and for recording who did something.
    pub id: TokenId,

    /// The label it was given.
    pub name: String,

    /// Its scopes.
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub scope: ScopeSet,

    /// What it may do.
    pub grants: Vec<Detail>,

    /// When it stops working.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub expires_at: Timestamp,
}

impl TokenAccess {
    /// The answer for a token which does not work, or is not this client's.
    pub fn inactive() -> Self {
        Self {
            active: false,
            token: None,
        }
    }
}

impl From<ClientTokenInfo> for TokenAccess {
    fn from(info: ClientTokenInfo) -> Self {
        Self {
            active: true,
            token: Some(ActiveToken {
                id: info.id,
                name: info.name,
                scope: info.scope,
                grants: info.grants,
                expires_at: info.expires_at,
            }),
        }
    }
}

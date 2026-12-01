//! Administrator API tokens: `/api/api-tokens`.

use jiff::Timestamp;
use oath_types::ScopeSet;
use secret::Secret;
use serde::{Deserialize, Serialize};

use crate::ids::{AccountId, TokenId};

/// The body of `POST /api/api-tokens`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateApiTokenRequest {
    /// A label, for the person to tell their tokens apart.
    pub name: String,

    /// What the token may do: administrative scopes, separated by spaces.
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub scope: ScopeSet,

    /// How long the token lasts, such as `30d`. The server chooses if this is left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<String>,
}

/// A new API token. This is the only time the token itself is sent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateApiTokenResponse {
    /// What names the token, to revoke it by.
    pub id: TokenId,

    /// The bearer token.
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub token: Secret,

    /// What the token may do.
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub scope: ScopeSet,

    /// When the token stops working.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub expires_at: Timestamp,
}

/// What Bastion records of an API token. The token itself is not kept.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ApiTokenInfo {
    /// What names the token.
    pub id: TokenId,

    /// The administrator the token acts for.
    pub account: AccountId,

    /// The label it was given.
    pub name: String,

    /// What the token may do.
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub scope: ScopeSet,

    /// When it was created.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub created_at: Timestamp,

    /// When it stops working.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub expires_at: Timestamp,

    /// When it was last used, to within a minute.
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub last_used_at: Option<Timestamp>,

    /// When it was revoked, if it was.
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub revoked_at: Option<Timestamp>,
}

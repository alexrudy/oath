//! What a person may do with their own account: `/api/account`.

use oath_types::ScopeSet;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::accounts::PasskeyInfo;
use crate::ids::AccountId;

/// The registered passkeys
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ListPasskeysResponse {
    /// Every passkey of the account
    pub passkeys: Vec<PasskeyInfo>,
}

/// Response containing list of authorized applications
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ListAuthorizationsResponse {
    /// List of authorized applications
    pub authorizations: Vec<AuthorizationInfo>,
}

/// Information about an authorized application
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AuthorizationInfo {
    /// Unique ID for this authorization
    pub id: Uuid,
    /// Client ID of the application
    pub client_id: String,
    /// When authorization was granted
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub granted_at: String,
    /// When authorization was last used
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub last_used: String,
    /// Scopes granted
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub scopes: ScopeSet,
}

/// Request to revoke an authorization
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RevokeAuthorizationRequest {
    /// ID of the authorization to revoke
    pub authorization_id: Uuid,
}

/// Response after revoking authorization
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RevokeAuthorizationResponse {
    /// Whether revocation was successful
    pub success: bool,
    /// Message describing the result
    pub message: String,
}

/// A summary of an account
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AccountInfoResponse {
    /// The account's id
    pub id: AccountId,
    /// Email address of the account
    pub email: String,
    /// Number of registered passkeys
    pub passkey_count: usize,
    /// Number of authorized applications
    pub authorization_count: usize,
}

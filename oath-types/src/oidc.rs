//! OIDC Endpoint types

use serde::{Deserialize, Serialize};

/// OIDC UserInfo response
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfo {
    /// Subject — the stable account identifier (UUID), matching the ID token `sub`
    pub sub: String,
    /// End-user's email (when the `email` scope was granted)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Whether the email is verified
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    /// End-user's display name (when the `profile` scope was granted and one is set)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

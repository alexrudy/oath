use serde::{Deserialize, Serialize};

/// OpenID Connect ID token claims
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityClaims {
    /// Subject (stable account identifier — the account UUID)
    pub sub: String,

    /// Audience (client_id)
    pub aud: String,

    /// Time of end-user authentication (Unix timestamp), when known
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>,

    /// Value from the authentication request, echoed back to mitigate replay
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,

    /// End-user's email address (when the `email` scope was granted)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,

    /// Whether the email address has been verified
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
}

impl IdentityClaims {
    /// Create new ID token claims.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        sub: String,
        client_id: String,
        nonce: Option<String>,
        auth_time: Option<i64>,
        email: Option<String>,
        email_verified: Option<bool>,
    ) -> Self {
        Self {
            sub,
            aud: client_id,
            auth_time,
            nonce,
            email,
            email_verified,
        }
    }
}

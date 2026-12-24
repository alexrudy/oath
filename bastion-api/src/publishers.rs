//! Trusted publishers: `/api/clients/{id}/trusted-publishers`.
//!
//! Bastion also stores [`OidcTokenInfo`] and [`RequestInfo`] in its database as JSON, so a
//! change to how either serializes changes what existing rows must be read as.

use jiff::Timestamp;
use oath_grants::Detail;
use oath_types::ScopeSet;
use oath_types::token::{OAuthClaims, TokenClaims};
use serde::{Deserialize, Serialize};

use crate::ids::PublisherId;
use crate::trust::TrustedIssuer;

/// A claim which a token must carry, and the value it must have.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ClaimRule {
    /// The claim's name.
    pub key: String,

    /// The value it must have.
    pub value: String,
}

impl ClaimRule {
    /// A rule that the claim `key` is `value`.
    pub fn new(key: String, value: String) -> Self {
        Self { key, value }
    }
}

/// A trusted publisher. `scope` is separated by spaces and `lifetime` is in seconds.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PublisherDetail {
    /// The publisher's id.
    pub id: PublisherId,

    /// The issuer whose tokens the publisher trusts.
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub issuer: TrustedIssuer,

    /// The claims a token must carry to be this publisher's.
    pub claims: Vec<ClaimRule>,

    /// The scopes of the minted token, separated by spaces.
    pub scope: String,

    /// What the minted token may do, as grants. They are checked against the client's grants
    /// schema, so the client must have one. The token carries them as `authorization_details`,
    /// next to the scopes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<Detail>,

    /// The lifetime of the minted token, in seconds.
    pub lifetime: u64,

    /// What puts the publisher over its client's publisher ceiling, if it is. A ceiling is
    /// checked when a manager writes, so one lowered since leaves publishers above it. It is
    /// absent if the publisher is within it, or the client has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub over_ceiling: Option<String>,
}

/// The body of `POST /api/clients/{id}/trusted-publishers`, with fields shaped
/// as they are in the responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreatePublisherRequest {
    /// Optional, but if given it must agree with the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,

    /// The issuer whose tokens the publisher trusts.
    pub issuer: String,

    /// The claims a token must carry to be this publisher's.
    pub claims: Vec<ClaimRule>,

    /// The scopes of the minted token, separated by spaces.
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub scope: ScopeSet,

    /// What the minted token may do, as grants. They are checked against the client's grants
    /// schema, so the client must have one. The token carries them as `authorization_details`,
    /// next to the scopes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<Detail>,

    /// The lifetime of the minted token, in seconds.
    pub lifetime: u64,
}

/// The body of `PUT /api/clients/{client_id}/trusted-publishers/{publisher_id}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PutPublisher {
    /// Optional, but if given it must agree with the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<PublisherId>,

    /// Optional, but if given it must agree with the path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,

    /// The issuer whose tokens the publisher trusts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,

    /// The claims a token must carry to be this publisher's.
    #[serde(default)]
    pub claims: Vec<ClaimRule>,

    /// The scopes of the minted token, separated by spaces.
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub scope: ScopeSet,

    /// What the minted token may do, as grants. They are checked against the client's grants
    /// schema, so the client must have one. The token carries them as `authorization_details`,
    /// next to the scopes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<Detail>,

    /// The lifetime of the minted token, in seconds.
    pub lifetime: u64,
}

/// One recorded exchange of an external token
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TrustedTokenInfo {
    /// The publisher that issued the token.
    pub publisher: PublisherId,

    /// The external token identifier presented.
    pub jti: String,

    /// The issued at timestamp of the token.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub issued_at: Timestamp,

    /// When this record expires
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub expires_at: Timestamp,

    /// Info about the contents of the token minted.
    pub minted: Option<TokenClaims<OAuthClaims>>,

    /// Info about the OIDC claims presented.
    pub presented: OidcTokenInfo,

    /// Info about the request that generated this token.
    pub request: RequestInfo,
}

/// What is kept of an OIDC token which was presented for exchange.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OidcTokenInfo {
    /// The token's `jti`.
    pub jti: String,

    /// The token's `sub`.
    pub subject: String,

    /// The token's `exp`.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub expires_at: Timestamp,

    /// The SHA-256, in hex, of the presented token's signed content. The token
    /// itself is not kept.
    pub token: String,
}

/// What is kept of the request which presented a token.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RequestInfo {
    /// The address the request came from, if known.
    pub remote_ip: Option<String>,
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    /// Reading and writing `stored` gives it back.
    fn is_kept<T: Serialize + serde::de::DeserializeOwned>(stored: Value) {
        let read: T = serde_json::from_value(stored.clone()).unwrap();
        assert_eq!(serde_json::to_value(read).unwrap(), stored);
    }

    #[test]
    fn what_the_database_holds_is_still_read_and_written_the_same_way() {
        is_kept::<OidcTokenInfo>(json!({
            "jti": "j",
            "subject": "repo:me/repo",
            "expires_at": "2026-01-02T03:04:05Z",
            "token": "sha256",
        }));
        is_kept::<RequestInfo>(json!({"remote_ip": "192.0.2.1"}));
        is_kept::<RequestInfo>(json!({"remote_ip": null}));
    }
}

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{ScopeSet, grant::ClientCredentials};

use super::Audience;

/// Query parameters for the token introspection request.
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenQuery {
    /// The token to introspect.
    pub token: String,

    /// The token type hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_type_hint: Option<String>,

    /// The client credentials.
    #[serde(flatten, default, skip_serializing_if = "Option::is_none")]
    pub client: Option<ClientCredentials>,
}

/// Information about the validated claims of an active token.
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimInformation {
    /// The scope of the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub scope: Option<ScopeSet>,

    /// The client ID of the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,

    /// The username associated with the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,

    /// The token type of the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,

    /// The expiration time of the token.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "jaws::claims::jiff_jwt_serde::opt"
    )]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<i64>))]
    pub exp: Option<Timestamp>,

    /// The time the token was issued.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "jaws::claims::jiff_jwt_serde::opt"
    )]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<i64>))]
    pub iat: Option<Timestamp>,

    /// The time the token is not valid before.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "jaws::claims::jiff_jwt_serde::opt"
    )]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<i64>))]
    pub nbf: Option<Timestamp>,

    /// The subject of the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,

    /// The audience of the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<Audience>,
    /// The issuer of the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,

    /// The JWT ID of the token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
}

/// The information about a token.
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenInformation {
    /// Whether the token is active.
    pub active: bool,

    /// The claims of the token.
    #[serde(flatten)]
    pub token: ClaimInformation,
}

impl TokenInformation {
    /// The answer for a token which is not active.
    pub fn inactive() -> Self {
        Self {
            active: false,
            token: ClaimInformation::default(),
        }
    }
}

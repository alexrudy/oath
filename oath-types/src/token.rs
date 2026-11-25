//! OAuth2 token types.
//!
//! - [`TokenResponse`] models the wire shape returned by an OAuth2 token
//!   endpoint (RFC 6749 §5.1).
//! - [`TokenType`] is the `token_type` field of a token response.
//! - [`TokenErrorResponse`] models the wire shape returned by an OAuth2 token
//!   endpoint when an error occurs (RFC 6749 §5.2).
//! - [`TokenErrorCode`] is the `error` field of a token error response.

use std::{collections::BTreeMap, fmt};

use secret::Secret;
use serde::{Deserialize, Serialize};

use crate::scopes::ScopeSet;

/// The `token_type` field of an OAuth2 token response (RFC 6749 §7.1).
///
/// `oath` only supports `Bearer` semantics today; unknown types are
/// recorded but treated like `Bearer` when used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenType {
    /// `Bearer` per RFC 6750.
    Bearer,
    /// Any token type not recognized by this crate.
    Other(String),
}

impl<'de> Deserialize<'de> for TokenType {
    fn deserialize<D>(de: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(de)?;
        Ok(if raw.eq_ignore_ascii_case("bearer") {
            TokenType::Bearer
        } else {
            TokenType::Other(raw)
        })
    }
}

impl Serialize for TokenType {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        match self {
            TokenType::Bearer => ser.serialize_str("Bearer"),
            TokenType::Other(s) => ser.serialize_str(s),
        }
    }
}

/// A token endpoint response (RFC 6749 §5.1).
///
/// Unknown fields are captured in [`TokenResponse::extra`] so
/// provider-specific extensions remain inspectable.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TokenResponse {
    /// The access token issued by the server.
    pub access_token: Secret,

    /// The type of the token (`Bearer` by convention).
    pub token_type: TokenType,

    /// Lifetime of the access token in seconds.
    #[serde(default)]
    pub expires_in: Option<u64>,

    /// A refresh token that can be used to obtain new access tokens.
    #[serde(default)]
    pub refresh_token: Option<Secret>,

    /// The scopes actually granted, as a space-separated string.
    #[serde(default)]
    pub scope: Option<ScopeSet>,

    /// An OIDC ID token, if returned. Not validated by this crate.
    #[serde(default)]
    pub id_token: Option<String>,

    /// Any additional fields returned by the server.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// An OAuth2 error response body (RFC 6749 §5.2).
///
/// The `error` field carries one of the well-known codes, with a free-form
/// `Other` variant for forward compatibility with provider-specific codes.
#[derive(Debug, Clone, Deserialize, thiserror::Error)]
pub struct TokenErrorResponse {
    /// The error code returned by the server.
    #[serde(rename = "error")]
    pub code: TokenErrorCode,

    /// Optional human-readable description.
    #[serde(default)]
    pub error_description: Option<String>,

    /// Optional URI pointing to a page with more information about the error.
    #[serde(default)]
    pub error_uri: Option<String>,
}

impl fmt::Display for TokenErrorResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code)?;
        if let Some(desc) = &self.error_description {
            write!(f, ": {desc}")?;
        }
        Ok(())
    }
}

/// OAuth2 token error codes defined in RFC 6749 §5.2, plus an `Other`
/// variant for codes not enumerated by the spec.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(from = "String")]
pub enum TokenErrorCode {
    /// `invalid_request`
    InvalidRequest,
    /// `invalid_client`
    InvalidClient,
    /// `invalid_grant`
    InvalidGrant,
    /// `unauthorized_client`
    UnauthorizedClient,
    /// `unsupported_grant_type`
    UnsupportedGrantType,
    /// `invalid_scope`
    InvalidScope,
    /// Any error code not recognized by this crate.
    Other(String),
}

impl From<String> for TokenErrorCode {
    fn from(value: String) -> Self {
        match value.as_str() {
            "invalid_request" => Self::InvalidRequest,
            "invalid_client" => Self::InvalidClient,
            "invalid_grant" => Self::InvalidGrant,
            "unauthorized_client" => Self::UnauthorizedClient,
            "unsupported_grant_type" => Self::UnsupportedGrantType,
            "invalid_scope" => Self::InvalidScope,
            _ => Self::Other(value),
        }
    }
}

impl fmt::Display for TokenErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidClient => "invalid_client",
            Self::InvalidGrant => "invalid_grant",
            Self::UnauthorizedClient => "unauthorized_client",
            Self::UnsupportedGrantType => "unsupported_grant_type",
            Self::InvalidScope => "invalid_scope",
            Self::Other(s) => s,
        };
        f.write_str(s)
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn token_type_bearer_case_insensitive() {
        let bearer: TokenType = serde_json::from_str("\"Bearer\"").unwrap();
        assert_eq!(bearer, TokenType::Bearer);
        let lowercase: TokenType = serde_json::from_str("\"bearer\"").unwrap();
        assert_eq!(lowercase, TokenType::Bearer);
    }

    #[test]
    fn token_type_unknown_falls_into_other() {
        let other: TokenType = serde_json::from_str("\"MAC\"").unwrap();
        assert_eq!(other, TokenType::Other("MAC".into()));
    }

    #[test]
    fn token_response_minimal() {
        let body = r#"{
            "access_token": "abc",
            "token_type": "Bearer"
        }"#;
        let resp: TokenResponse = serde_json::from_str(body).unwrap();
        assert_eq!(resp.access_token.revealed(), "abc");
        assert_eq!(resp.token_type, TokenType::Bearer);
        assert!(resp.expires_in.is_none());
        assert!(resp.refresh_token.is_none());
        assert!(resp.scope.is_none());
        assert!(resp.id_token.is_none());
        assert!(resp.extra.is_empty());
    }

    #[test]
    fn token_response_full() {
        let body = r#"{
            "access_token": "atok",
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": "rtok",
            "scope": "read write",
            "id_token": "header.payload.sig",
            "vendor_field": "vendor_value"
        }"#;
        let resp: TokenResponse = serde_json::from_str(body).unwrap();
        assert_eq!(resp.access_token.revealed(), "atok");
        assert_eq!(resp.expires_in, Some(3600));
        assert_eq!(resp.refresh_token.unwrap().revealed(), "rtok");
        assert_eq!(resp.scope.unwrap().to_string(), "read write");
        assert_eq!(resp.id_token.as_deref(), Some("header.payload.sig"));
        assert_eq!(
            resp.extra.get("vendor_field"),
            Some(&serde_json::Value::String("vendor_value".into())),
        );
    }

    #[test]
    fn deserialize_known_codes() {
        for (s, expected) in [
            ("invalid_request", TokenErrorCode::InvalidRequest),
            ("invalid_client", TokenErrorCode::InvalidClient),
            ("invalid_grant", TokenErrorCode::InvalidGrant),
            ("unauthorized_client", TokenErrorCode::UnauthorizedClient),
            (
                "unsupported_grant_type",
                TokenErrorCode::UnsupportedGrantType,
            ),
            ("invalid_scope", TokenErrorCode::InvalidScope),
        ] {
            let json = format!("\"{s}\"");
            let parsed: TokenErrorCode = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, expected);
        }
    }

    #[test]
    fn deserialize_unknown_code_falls_into_other() {
        let parsed: TokenErrorCode = serde_json::from_str("\"vendor_specific_error\"").unwrap();
        assert_eq!(
            parsed,
            TokenErrorCode::Other("vendor_specific_error".into())
        );
    }

    #[test]
    fn deserialize_full_response() {
        let body = r#"{
            "error": "invalid_grant",
            "error_description": "refresh token expired",
            "error_uri": "https://example.com/docs/errors#invalid_grant"
        }"#;
        let parsed: TokenErrorResponse = serde_json::from_str(body).unwrap();
        assert_eq!(parsed.code, TokenErrorCode::InvalidGrant);
        assert_eq!(
            parsed.error_description.as_deref(),
            Some("refresh token expired")
        );
        assert_eq!(
            parsed.error_uri.as_deref(),
            Some("https://example.com/docs/errors#invalid_grant"),
        );
    }

    #[test]
    fn deserialize_minimal_response() {
        let parsed: TokenErrorResponse =
            serde_json::from_str(r#"{"error":"invalid_scope"}"#).unwrap();
        assert_eq!(parsed.code, TokenErrorCode::InvalidScope);
        assert!(parsed.error_description.is_none());
        assert!(parsed.error_uri.is_none());
    }

    #[test]
    fn display_includes_description_when_present() {
        let resp = TokenErrorResponse {
            code: TokenErrorCode::InvalidGrant,
            error_description: Some("token expired".into()),
            error_uri: None,
        };
        assert_eq!(resp.to_string(), "invalid_grant: token expired");
    }

    #[test]
    fn display_without_description() {
        let resp = TokenErrorResponse {
            code: TokenErrorCode::InvalidGrant,
            error_description: None,
            error_uri: None,
        };
        assert_eq!(resp.to_string(), "invalid_grant");
    }
}

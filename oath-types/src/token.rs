//! OAuth2 token types.
//!
//! - [`TokenResponse`] models the wire shape returned by an OAuth2 token
//!   endpoint (RFC 6749 §5.1).
//! - [`TokenType`] is the `token_type` field of a token response.

use std::collections::BTreeMap;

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
}

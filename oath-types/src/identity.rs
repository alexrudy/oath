//! Validates identity claims from OpenID Connect tokens.
//!
//! Includes signature validation of the token against the provider's public key.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The audience of the token, either a single string or a list of strings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    /// A single audience string.
    One(String),

    /// A list of audience strings.
    Many(Vec<String>),
}

impl Audience {
    /// Converts the audience to a vector of strings.
    pub fn into_vec(self) -> Vec<String> {
        match self {
            Audience::One(s) => vec![s],
            Audience::Many(v) => v,
        }
    }
}

/// A minimal subset of OIDC ID Token claims.
///
/// Unknown claims are captured in [`IdClaims::extra`] so
/// provider-specific fields remain inspectable.
///
/// This object is only available when the OIDC ID token
/// has been validated against the provider's public key.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct IdClaims {
    /// Subject — the stable per-provider user identifier.
    #[serde(default)]
    pub sub: String,

    /// The expiration time of the token.
    #[serde(default, with = "jaws::claims::jiff_jwt_serde::opt")]
    pub exp: Option<jiff::Timestamp>,

    /// The issuer of the token.
    #[serde(default)]
    pub iss: Option<String>,

    /// The audience of the token.
    #[serde(default)]
    pub aud: Option<Audience>,

    /// The authorized party of the token.
    #[serde(default)]
    pub azp: Option<String>,

    /// The nonce of the token.
    #[serde(default)]
    pub nonce: Option<String>,

    /// User's email address, if disclosed.
    #[serde(default)]
    pub email: Option<String>,

    /// Whether the email has been verified by the provider.
    #[serde(default)]
    pub email_verified: Option<bool>,

    /// User's display name.
    #[serde(default)]
    pub name: Option<String>,

    /// Provider's notion of a shorter username (e.g., GitHub login).
    #[serde(default)]
    pub preferred_username: Option<String>,

    /// URL to a profile picture.
    #[serde(default)]
    pub picture: Option<String>,

    /// Any additional claims the provider returned.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

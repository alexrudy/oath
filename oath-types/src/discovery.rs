//! OIDC Discovery 1.0 / RFC 8414 metadata.
//!
//! [`ProviderMetadata`] models the JSON document a provider publishes
//! at `<issuer>/.well-known/openid-configuration`.

use http::Uri;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::uri::{InvalidUri, opt_uri, parse_uri};

/// A subset of the OIDC Discovery / RFC 8414 metadata document.
///
/// Fields the spec marks REQUIRED — `issuer` and `token_endpoint` —
/// fail deserialization when absent. Everything else is `Option`-typed
/// or defaults empty. Provider-specific extras land in [`extra`](Self::extra).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderMetadata {
    /// The issuer identifier the provider asserts. Required by OIDC.
    pub issuer: String,

    /// `/authorize` URL. REQUIRED for the authorization-code flow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint: Option<String>,

    /// `/token` URL. REQUIRED for every grant except implicit.
    pub token_endpoint: String,

    /// RFC 8628 device authorization endpoint, if the provider supports
    /// the device-code grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_authorization_endpoint: Option<String>,

    /// `/userinfo` URL. Useful for non-id_token-bearing flows or to
    /// fetch claims beyond what the id_token carries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo_endpoint: Option<String>,

    /// `/introspect` URL. Useful for verifying the validity of an access token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introspection_endpoint: Option<String>,

    /// `/register` URL. Useful for registering a new client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_endpoint: Option<String>,

    /// JWKS URL — required for id_token signature verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,

    /// RFC 7009 token revocation endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_endpoint: Option<String>,

    /// OIDC end-session endpoint, used by RP-initiated logout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_session_endpoint: Option<String>,

    /// Scopes the provider advertises support for.
    #[serde(default)]
    pub scopes_supported: Vec<String>,

    /// `response_type` values the provider supports.
    #[serde(default)]
    pub response_types_supported: Vec<String>,

    /// `grant_type` values the provider supports.
    #[serde(default)]
    pub grant_types_supported: Vec<String>,

    /// `subject_type` values the provider supports.
    #[serde(default)]
    pub subject_types_supported: Vec<String>,

    /// JWS algorithms supported by the provider for ID Tokens.
    #[serde(default)]
    pub id_token_signing_alg_values_supported: Vec<String>,

    /// PKCE `code_challenge_method` values supported. `oath`'s
    /// authorization-code flow defaults to `S256`.
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,

    /// Client authentication methods supported at the token endpoint.
    /// Common values: `client_secret_basic`, `client_secret_post`,
    /// `none`.
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Vec<String>,

    /// Client authentication methods supported at the revocation endpoint.
    /// Common values: `client_secret_basic`, `client_secret_post`,
    /// `none`.
    #[serde(default)]
    pub revocation_endpoint_auth_methods_supported: Vec<String>,

    /// Client authentication methods supported at the introspection endpoint.
    /// Common values: `client_secret_basic`, `client_secret_post`,
    /// `none`.
    #[serde(default)]
    pub introspection_endpoint_auth_methods_supported: Vec<String>,

    /// RFC 9207: whether the provider includes an `iss` parameter in
    /// authorization responses. When `true`, clients must reject
    /// responses without one.
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: bool,

    /// Claims supported by the provider.
    #[serde(default)]
    pub claims_supported: Vec<String>,

    /// Any additional fields the provider returned.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl ProviderMetadata {
    /// Compute the OIDC well-known URL for an issuer:
    /// `<issuer>/.well-known/openid-configuration`.
    ///
    /// Per OIDC Discovery 1.0 §4 the path is appended to the issuer
    /// URL as-is (the issuer may itself contain a path, e.g.
    /// `https://example.com/realms/foo`).
    pub fn well_known_url(issuer: &Uri) -> Uri {
        let s = issuer.to_string();
        let trimmed = s.trim_end_matches('/');
        format!("{trimmed}/.well-known/openid-configuration")
            .parse()
            .expect("issuer Uri + known path is a valid Uri")
    }

    /// Parse the `issuer` field as a [`Uri`].
    pub fn issuer_uri(&self) -> Result<Uri, InvalidUri> {
        parse_uri(&self.issuer, "issuer")
    }

    /// Parse `token_endpoint` as a [`Uri`].
    pub fn token_uri(&self) -> Result<Uri, InvalidUri> {
        parse_uri(&self.token_endpoint, "token_endpoint")
    }

    /// Parse `authorization_endpoint` as a [`Uri`], if present.
    pub fn authorization_uri(&self) -> Result<Option<Uri>, InvalidUri> {
        opt_uri(&self.authorization_endpoint, "authorization_endpoint")
    }

    /// Parse `device_authorization_endpoint` as a [`Uri`], if present.
    pub fn device_authorization_uri(&self) -> Result<Option<Uri>, InvalidUri> {
        opt_uri(
            &self.device_authorization_endpoint,
            "device_authorization_endpoint",
        )
    }

    /// Parse `introspection_endpoint` as a [`Uri`], if present.
    pub fn introspection_uri(&self) -> Result<Option<Uri>, InvalidUri> {
        opt_uri(&self.introspection_endpoint, "introspection_endpoint")
    }

    /// Parse `userinfo_endpoint` as a [`Uri`], if present.
    pub fn userinfo_uri(&self) -> Result<Option<Uri>, InvalidUri> {
        opt_uri(&self.userinfo_endpoint, "userinfo_endpoint")
    }

    /// Returns `true` if the provider supports ID tokens in any of the response types.
    pub fn supports_id_token(&self) -> bool {
        self.response_types_supported
            .iter()
            .flat_map(|response| response.split_whitespace())
            .any(|t| t == "id_token")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn well_known_url_appends_path() {
        let issuer: Uri = "https://accounts.google.com".parse().unwrap();
        assert_eq!(
            ProviderMetadata::well_known_url(&issuer).to_string(),
            "https://accounts.google.com/.well-known/openid-configuration",
        );
    }

    #[test]
    fn well_known_url_strips_trailing_slash() {
        let issuer: Uri = "https://accounts.google.com/".parse().unwrap();
        assert_eq!(
            ProviderMetadata::well_known_url(&issuer).to_string(),
            "https://accounts.google.com/.well-known/openid-configuration",
        );
    }

    #[test]
    fn well_known_url_preserves_issuer_path() {
        let issuer: Uri = "https://example.com/realms/main".parse().unwrap();
        assert_eq!(
            ProviderMetadata::well_known_url(&issuer).to_string(),
            "https://example.com/realms/main/.well-known/openid-configuration",
        );
    }

    #[test]
    fn deserializes_google_shaped_metadata() {
        // Trimmed real-shape response.
        let body = r#"{
            "issuer": "https://accounts.google.com",
            "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
            "device_authorization_endpoint": "https://oauth2.googleapis.com/device/code",
            "token_endpoint": "https://oauth2.googleapis.com/token",
            "userinfo_endpoint": "https://openidconnect.googleapis.com/v1/userinfo",
            "revocation_endpoint": "https://oauth2.googleapis.com/revoke",
            "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
            "response_types_supported": ["code", "token", "id_token"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "scopes_supported": ["openid", "email", "profile"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
            "code_challenge_methods_supported": ["plain", "S256"],
            "claims_supported": ["sub", "email", "name"],
            "google_specific_field": "some value"
        }"#;
        let metadata: ProviderMetadata = serde_json::from_str(body).unwrap();
        assert_eq!(metadata.issuer, "https://accounts.google.com");
        assert_eq!(
            metadata.token_endpoint,
            "https://oauth2.googleapis.com/token",
        );
        assert_eq!(
            metadata.authorization_uri().unwrap().unwrap().to_string(),
            "https://accounts.google.com/o/oauth2/v2/auth",
        );
        assert_eq!(
            metadata
                .device_authorization_uri()
                .unwrap()
                .unwrap()
                .to_string(),
            "https://oauth2.googleapis.com/device/code",
        );
        assert!(
            metadata
                .code_challenge_methods_supported
                .iter()
                .any(|m| m == "S256"),
        );
        // Unknown fields land in `extra`.
        assert!(metadata.extra.contains_key("google_specific_field"));
    }

    #[test]
    fn missing_token_endpoint_fails_parse() {
        let body = r#"{"issuer":"https://x"}"#;
        let err = serde_json::from_str::<ProviderMetadata>(body).unwrap_err();
        assert!(err.to_string().contains("token_endpoint"));
    }
}

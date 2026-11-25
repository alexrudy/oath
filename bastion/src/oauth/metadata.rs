//! OAuth 2.0 Authorization Server Metadata (RFC 8414) and OpenID Connect
//! Discovery 1.0 endpoints.
//!
//! These documents describe the authorization server's endpoints and
//! capabilities so that clients can configure themselves automatically.

use axum::{Json, extract::State};
use serde::Serialize;

use crate::server::AppState;
use oath_types::Scope;

/// The set of scopes interpreted by Bastion.
pub const SUPPORTED: [Scope; 2] = [Scope::OPENID, Scope::EMAIL];

// ============================================================================
// OpenID Connect Discovery
// ============================================================================

/// Authorization server metadata document.
///
/// Fields follow RFC 8414 and the overlapping subset of OpenID Connect
/// Discovery 1.0. Optional fields that are not supported by this server are
/// omitted from the serialized output.
#[derive(Debug, Serialize)]
pub struct OpenIdConfiguration {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub revocation_endpoint: String,
    pub introspection_endpoint: String,
    pub registration_endpoint: String,
    pub jwks_uri: String,
    pub response_types_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    pub subject_types_supported: Vec<String>,
    pub id_token_signing_alg_values_supported: Vec<String>,
    pub scopes_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub revocation_endpoint_auth_methods_supported: Vec<String>,
    pub introspection_endpoint_auth_methods_supported: Vec<String>,
    pub code_challenge_methods_supported: Vec<String>,
    pub claims_supported: Vec<String>,
}

impl OpenIdConfiguration {
    pub fn build(issuer: &str) -> Self {
        let issuer = issuer.trim_end_matches('/').to_string();
        OpenIdConfiguration {
            authorization_endpoint: format!("{issuer}/authorize"),
            token_endpoint: format!("{issuer}/api/oauth/token"),
            revocation_endpoint: format!("{issuer}/api/oauth/revoke"),
            introspection_endpoint: format!("{issuer}/api/oauth/introspect"),
            registration_endpoint: format!("{issuer}/api/client/register"),
            userinfo_endpoint: format!("{issuer}/api/oauth/userinfo"),
            jwks_uri: format!("{issuer}/.well-known/jwks.json"),
            response_types_supported: vec!["code".to_string()],
            grant_types_supported: vec![
                "authorization_code".to_string(),
                "refresh_token".to_string(),
            ],
            subject_types_supported: vec!["public".to_string()],
            id_token_signing_alg_values_supported: vec!["RS256".to_string()],
            // Only the scopes Bastion interprets. Others pass through it (see
            // `crate::scope`), but they belong to the services that consume tokens.
            scopes_supported: SUPPORTED.iter().map(|s| s.to_string()).collect(),
            token_endpoint_auth_methods_supported: vec![
                "client_secret_basic".to_string(),
                "client_secret_post".to_string(),
                "none".to_string(),
            ],
            revocation_endpoint_auth_methods_supported: vec!["none".to_string()],
            introspection_endpoint_auth_methods_supported: vec!["client_secret_basic".to_string()],
            code_challenge_methods_supported: vec!["S256".to_string(), "plain".to_string()],
            claims_supported: vec![
                "sub".to_string(),
                "iss".to_string(),
                "aud".to_string(),
                "exp".to_string(),
                "iat".to_string(),
                "auth_time".to_string(),
                "nonce".to_string(),
                "email".to_string(),
                "email_verified".to_string(),
            ],
            issuer,
        }
    }
}

/// OpenID Connect discovery document (`/.well-known/openid-configuration`).
#[tracing::instrument(skip(state))]
pub async fn openid_configuration(State(state): State<AppState>) -> Json<OpenIdConfiguration> {
    Json(OpenIdConfiguration::build(&state.config.oauth.issuer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_endpoints_from_issuer() {
        let meta = OpenIdConfiguration::build("https://auth.example.com");

        assert_eq!(meta.issuer, "https://auth.example.com");
        assert_eq!(
            meta.authorization_endpoint,
            "https://auth.example.com/authorize"
        );
        assert_eq!(
            meta.token_endpoint,
            "https://auth.example.com/api/oauth/token"
        );
        assert_eq!(
            meta.revocation_endpoint,
            "https://auth.example.com/api/oauth/revoke"
        );
        assert_eq!(
            meta.registration_endpoint,
            "https://auth.example.com/api/client/register"
        );
        assert_eq!(
            meta.jwks_uri,
            "https://auth.example.com/.well-known/jwks.json"
        );
    }

    #[test]
    fn trims_trailing_slash_from_issuer() {
        let meta = OpenIdConfiguration::build("https://auth.example.com/");
        assert_eq!(meta.issuer, "https://auth.example.com");
        assert_eq!(
            meta.token_endpoint,
            "https://auth.example.com/api/oauth/token"
        );
    }

    #[test]
    fn advertises_supported_capabilities() {
        let meta = OpenIdConfiguration::build("https://auth.example.com");

        assert!(meta.response_types_supported.contains(&"code".to_string()));
        assert!(
            meta.grant_types_supported
                .contains(&"authorization_code".to_string())
        );
        assert!(
            meta.grant_types_supported
                .contains(&"refresh_token".to_string())
        );
        assert!(meta.scopes_supported.contains(&"openid".to_string()));
        assert_eq!(
            meta.scopes_supported,
            SUPPORTED.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            "discovery advertises exactly the scopes Bastion interprets"
        );
        assert_eq!(
            meta.introspection_endpoint,
            "https://auth.example.com/api/oauth/introspect"
        );
        assert_eq!(
            meta.introspection_endpoint_auth_methods_supported,
            ["client_secret_basic"]
        );
        assert!(
            meta.id_token_signing_alg_values_supported
                .contains(&"RS256".to_string())
        );
    }

    #[test]
    fn serializes_to_json_with_expected_fields() {
        let meta = OpenIdConfiguration::build("https://auth.example.com");
        let json = serde_json::to_value(&meta).unwrap();

        assert!(json.get("issuer").is_some());
        assert!(json.get("authorization_endpoint").is_some());
        assert!(json.get("token_endpoint").is_some());
        assert!(json.get("jwks_uri").is_some());
        assert!(json.get("scopes_supported").is_some());
    }
}

//! OAuth 2.0 Authorization Server Metadata (RFC 8414) and OpenID Connect
//! Discovery 1.0 endpoints.
//!
//! These documents describe the authorization server's endpoints and
//! capabilities so that clients can configure themselves automatically.

use axum::{Json, extract::State};
use oath_types::discovery::ProviderEndpoints;

use crate::server::AppState;
use oath_types::ProviderMetadata;
use oath_types::Scope;

/// The set of scopes interpreted by Bastion.
pub const SUPPORTED: [Scope; 3] = [Scope::OPENID, Scope::EMAIL, Scope::PROFILE];

// ============================================================================
// OpenID Connect Discovery
// ============================================================================

/// Builds an OpenID Connect discovery document for the given issuer
/// hosted on Bastion.
///
/// This method is not inherent to the `ProviderMetadata` type
/// since it depends on the shape of the router and endpoints
/// that Bastion provides.
fn build_provider_metadata(issuer: &str, registration: bool) -> ProviderMetadata {
    let issuer = issuer.trim_end_matches('/').to_string();
    ProviderMetadata {
        endpoints: ProviderEndpoints {
            authorization_endpoint: Some(format!("{issuer}/authorize")),
            token_endpoint: format!("{issuer}/api/oauth/token"),
            revocation_endpoint: Some(format!("{issuer}/api/oauth/revoke")),
            introspection_endpoint: Some(format!("{issuer}/api/oauth/introspect")),
            registration_endpoint: registration.then(|| format!("{issuer}/api/oauth/register")),
            userinfo_endpoint: Some(format!("{issuer}/api/oauth/userinfo")),
            device_authorization_endpoint: Some(format!("{issuer}/api/oauth/device_authorization")),
            end_session_endpoint: None,
            jwks_uri: Some(format!("{issuer}/.well-known/jwks.json")),
            discovery_endpoint: Some(format!("{issuer}/.well-known/openid-configuration")),
        },
        response_types_supported: vec!["code".to_string()],
        grant_types_supported: vec![
            "authorization_code".to_string(),
            "refresh_token".to_string(),
            "client_credentials".to_string(),
            "urn:ietf:params:oauth:grant-type:device_code".to_string(),
            "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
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
        revocation_endpoint_auth_methods_supported: vec![
            "client_secret_basic".to_string(),
            "client_secret_post".to_string(),
            "none".to_string(),
        ],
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
            "name".to_string(),
        ],
        authorization_response_iss_parameter_supported: false,
        issuer,
    }
}

/// Provider metadata
///
/// OpenID Connect Discovery 1.0 and RFC 8414 metadata.
#[utoipa::path(
    get,
    path = "/.well-known/openid-configuration",
    tag = "discovery",
    responses(
        (status = 200, description = "The metadata", body = ProviderMetadata),
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn openid_configuration(State(state): State<AppState>) -> Json<ProviderMetadata> {
    Json(build_provider_metadata(
        &state.config.oauth.issuer,
        state.registration_policy.is_enabled(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_endpoints_from_issuer() {
        let meta = build_provider_metadata("https://auth.example.com", true);

        assert_eq!(meta.issuer, "https://auth.example.com");
        assert_eq!(
            meta.endpoints.authorization_endpoint.as_deref(),
            Some("https://auth.example.com/authorize")
        );
        assert_eq!(
            meta.endpoints.token_endpoint,
            "https://auth.example.com/api/oauth/token"
        );
        assert_eq!(
            meta.endpoints.revocation_endpoint.as_deref(),
            Some("https://auth.example.com/api/oauth/revoke")
        );
        assert_eq!(
            meta.endpoints.registration_endpoint.as_deref(),
            Some("https://auth.example.com/api/oauth/register")
        );
        assert_eq!(
            meta.endpoints.jwks_uri.as_deref(),
            Some("https://auth.example.com/.well-known/jwks.json")
        );
    }

    #[test]
    fn registration_is_advertised_only_when_it_is_on() {
        let meta = build_provider_metadata("https://auth.example.com", false);
        assert_eq!(meta.endpoints.registration_endpoint, None);
        let json = serde_json::to_value(&meta).unwrap();
        assert!(json.get("registration_endpoint").is_none());
    }

    #[test]
    fn advertises_the_device_flow() {
        let meta = build_provider_metadata("https://auth.example.com/", true);

        assert_eq!(
            meta.endpoints.device_authorization_endpoint.as_deref(),
            Some("https://auth.example.com/api/oauth/device_authorization")
        );
        assert!(
            meta.grant_types_supported
                .contains(&"urn:ietf:params:oauth:grant-type:device_code".to_string())
        );
        let json = serde_json::to_value(&meta).unwrap();
        assert_eq!(
            json["device_authorization_endpoint"],
            "https://auth.example.com/api/oauth/device_authorization"
        );
    }

    #[test]
    fn trims_trailing_slash_from_issuer() {
        let meta = build_provider_metadata("https://auth.example.com/", true);
        assert_eq!(meta.issuer, "https://auth.example.com");
        assert_eq!(
            meta.endpoints.token_endpoint,
            "https://auth.example.com/api/oauth/token"
        );
    }

    #[test]
    fn advertises_supported_capabilities() {
        let meta = build_provider_metadata("https://auth.example.com", true);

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
            meta.endpoints.introspection_endpoint.as_deref(),
            Some("https://auth.example.com/api/oauth/introspect")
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
    fn advertises_what_the_endpoints_accept() {
        let meta = build_provider_metadata("https://auth.example.com", true);

        assert!(
            meta.grant_types_supported
                .contains(&"urn:ietf:params:oauth:grant-type:token-exchange".to_string())
        );
        assert_eq!(
            meta.revocation_endpoint_auth_methods_supported,
            ["client_secret_basic", "client_secret_post", "none"]
        );
        assert!(
            meta.claims_supported.contains(&"auth_time".to_string()),
            "ID tokens from a code exchange carry auth_time"
        );
    }

    #[test]
    fn serializes_to_json_with_expected_fields() {
        let meta = build_provider_metadata("https://auth.example.com", true);
        let json = serde_json::to_value(&meta).unwrap();

        assert!(json.get("issuer").is_some());
        assert!(json.get("authorization_endpoint").is_some());
        assert!(json.get("token_endpoint").is_some());
        assert!(json.get("jwks_uri").is_some());
        assert!(json.get("scopes_supported").is_some());
    }
}

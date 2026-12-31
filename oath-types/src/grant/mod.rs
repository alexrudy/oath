//! OAuth2 grant request/response types

use secret::Secret;
use std::fmt;

use http::Uri;
use oath_pkce::PkceVerifier;
use percent_encoding::NON_ALPHANUMERIC;
use serde::{Deserialize, Serialize};

use crate::ScopeSet;
use crate::token::OAuthErrorCode;

mod authorization_code;
mod client_credentials;
mod device_code;
mod exchange;
mod refresh;

pub use self::authorization_code::AuthorizationCodeRequest;
pub use self::client_credentials::ClientCredentials;
pub use self::client_credentials::ClientCredentialsRequest;
pub use self::device_code::{
    DeviceAuthorizationRequest, DeviceAuthorizationResponse, DeviceCodeRequest,
};
pub use self::exchange::TokenExchangeGrantRequest;
pub use self::refresh::RefreshRequest;

/// Trait for types that can be converted into a list of fields for use in an OAuth2 request.
pub trait IntoFields {
    /// Converts the type into a list of fields for form/url encoding.
    fn into_fields(self) -> Vec<(&'static str, String)>;
}

/// A token request, before validating and turning into
/// one of the supported grant types.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TokenRequest {
    /// Authorization code for the authorization code grant type.
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub code: Option<Secret>,

    /// Code verifier for the PKCE flow.
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub code_verifier: Option<PkceVerifier>,

    /// Redirect URI for the authorization code grant type.
    pub redirect_uri: Option<String>,

    /// Refresh token for the refresh token grant type.
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub refresh_token: Option<Secret>,

    /// Device code for the device authorization grant type (RFC 8628 §3.4).
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub device_code: Option<Secret>,

    /// Grant type for the token request.
    pub grant_type: String,

    /// Resource for the token request.
    pub resource: Option<String>,

    /// Audience for the token request.
    pub audience: Option<String>,

    /// Scope for the token request.
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub scope: Option<ScopeSet>,

    /// Subject token for the token request.
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub subject_token: Option<Secret>,

    /// Subject token type for the token request.
    pub subject_token_type: Option<String>,

    /// Actor token for the token request.
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub actor_token: Option<Secret>,

    /// Actor token type for the token request.
    pub actor_token_type: Option<String>,

    /// Client ID for the token request.
    pub client_id: Option<String>,

    /// Client secret for the token request.
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub client_secret: Option<Secret>,
}

impl TokenRequest {
    /// Validates the token request and returns a [`GrantRequest`] if valid.
    pub fn validate(self) -> Result<GrantRequest, TokenRequestError> {
        match self.grant_type.as_str() {
            "client_credentials" => Ok(GrantRequest::ClientCredentials(ClientCredentialsRequest {
                scope: self.scope,
                resources: self.resource.into_iter().collect(),
                // Usually only in the Authorization header (RFC 6749 section 2.3.1).
                client_credentials: self.client_id.map(|client_id| ClientCredentials {
                    client_id,
                    client_secret: self.client_secret,
                }),
            })),
            "authorization_code" => Ok(GrantRequest::AuthorizationCode(AuthorizationCodeRequest {
                code: self.code.ok_or("authorization_code: code is required")?,
                code_verifier: self.code_verifier,
                resources: self.resource.into_iter().collect(),
                redirect_uri: Some(
                    self.redirect_uri
                        .ok_or("authorization_code: redirect_uri is required")
                        .and_then(|r| {
                            r.parse()
                                .map_err(|_| "authorization_code: redirect_uri is invalid")
                        })?,
                ),
                // A client that authenticates with HTTP Basic doesn't repeat its id in the
                // body (RFC 6749 section 3.2.1), so the credentials may come from elsewhere.
                client_credentials: self.client_id.map(|client_id| ClientCredentials {
                    client_id,
                    client_secret: self.client_secret,
                }),
            })),
            "refresh_token" => Ok(GrantRequest::Refresh(RefreshRequest {
                refresh_token: self
                    .refresh_token
                    .ok_or("refresh_token: refresh_token is required")?,
                scope: self.scope,
                resources: self.resource.into_iter().collect(),
                client_credentials: self.client_id.map(|cid| ClientCredentials {
                    client_id: cid,
                    client_secret: self.client_secret,
                }),
            })),
            "urn:ietf:params:oauth:grant-type:device_code" => {
                Ok(GrantRequest::DeviceCode(DeviceCodeRequest {
                    device_code: self
                        .device_code
                        .ok_or("device_code: device_code is required")?,
                    client_credentials: self.client_id.map(|client_id| ClientCredentials {
                        client_id,
                        client_secret: self.client_secret,
                    }),
                }))
            }
            "urn:ietf:params:oauth:grant-type:token-exchange" | "token-exchange" => {
                Ok(GrantRequest::TokenExchange(TokenExchangeGrantRequest {
                    resource: self.resource,
                    audience: self.audience,
                    scope: self.scope,
                    subject_token: self
                        .subject_token
                        .ok_or("token-exchange: subject_token is required")?,
                    subject_token_type: self
                        .subject_token_type
                        .ok_or("token-exchange: subject_token_type is required")?
                        .parse()
                        .map_err(|_| "token-exchange: subject_token_type is invalid")?,
                }))
            }
            "" => Err("grant_type is required".into()),
            _ => Err(TokenRequestError::UnsupportedGrantType(self.grant_type)),
        }
    }
}

/// Why a [`TokenRequest`] is not a usable [`GrantRequest`].
///
/// The two are different OAuth errors (RFC 6749 section 5.2): `unsupported_grant_type` and
/// `invalid_request`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TokenRequestError {
    /// The `grant_type` is not one this library knows.
    #[error("unsupported grant type: {0}")]
    UnsupportedGrantType(String),

    /// The grant type is known, but the request is missing or mangling a parameter.
    #[error("{0}")]
    Invalid(String),
}

impl From<&str> for TokenRequestError {
    fn from(message: &str) -> Self {
        Self::Invalid(message.to_owned())
    }
}

impl From<String> for TokenRequestError {
    fn from(message: String) -> Self {
        Self::Invalid(message)
    }
}

/// The grant type for a token request.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub enum GrantType {
    /// Client Credentials grant (RFC 6749 §4.4).
    ClientCredentials,

    /// Authorization Code grant (RFC 6749 §4.1.3), optionally with PKCE.
    AuthorizationCode,

    /// Refresh Token grant (RFC 6749 §6).
    Refresh,

    /// Device Authorization grant (RFC 8628 §3.4).
    DeviceCode,

    /// Token Exchange grant (RFC 8693 §4).
    TokenExchange,
}

impl fmt::Display for GrantType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GrantType::ClientCredentials => write!(f, "client_credentials"),
            GrantType::AuthorizationCode => write!(f, "authorization_code"),
            GrantType::Refresh => write!(f, "refresh_token"),
            GrantType::DeviceCode => write!(f, "device_code"),
            GrantType::TokenExchange => write!(f, "token_exchange"),
        }
    }
}

/// A token-endpoint request, dispatching to one of the supported grants.
///
/// Use the [`From`] impls on the inner grant types to construct.
#[derive(Debug, Clone)]
pub enum GrantRequest {
    /// Client Credentials grant (RFC 6749 §4.4).
    ClientCredentials(ClientCredentialsRequest),
    /// Authorization Code grant (RFC 6749 §4.1.3), optionally with PKCE.
    AuthorizationCode(AuthorizationCodeRequest),
    /// Refresh Token grant (RFC 6749 §6).
    Refresh(RefreshRequest),
    /// Device Authorization grant (RFC 8628 §3.4).
    DeviceCode(DeviceCodeRequest),
    /// Token Exchange grant (RFC 8693 §4).
    TokenExchange(TokenExchangeGrantRequest),
}

impl GrantRequest {
    /// Returns the grant type of this request.
    pub fn grant_type(&self) -> GrantType {
        match self {
            Self::ClientCredentials(_) => GrantType::ClientCredentials,
            Self::AuthorizationCode(_) => GrantType::AuthorizationCode,
            Self::Refresh(_) => GrantType::Refresh,
            Self::DeviceCode(_) => GrantType::DeviceCode,
            Self::TokenExchange(_) => GrantType::TokenExchange,
        }
    }

    /// Returns the client credentials of this request, if available.
    pub fn client_credentials(&self) -> Option<&ClientCredentials> {
        match self {
            Self::ClientCredentials(r) => r.client_credentials.as_ref(),
            Self::AuthorizationCode(r) => r.client_credentials.as_ref(),
            Self::Refresh(r) => r.client_credentials.as_ref(),
            Self::DeviceCode(r) => r.client_credentials.as_ref(),
            _ => None,
        }
    }

    /// Build the grant-specific form fields. `endpoint_redirect` is the
    /// `redirect_uri` configured on the token endpoint; the
    /// `authorization_code` grant uses it when present, unless the
    /// request carries its own override.
    pub fn build_fields(self, endpoint_redirect: Option<&Uri>) -> Vec<(&'static str, String)> {
        match self {
            Self::ClientCredentials(r) => r.into_fields(),
            Self::AuthorizationCode(r) => {
                let redirect = r.redirect_uri.clone();
                let mut fields = r.into_fields();
                if let Some(uri) = redirect.as_ref().or(endpoint_redirect) {
                    fields.push(("redirect_uri", uri.to_string()));
                }
                fields
            }
            Self::Refresh(r) => r.into_fields(),
            Self::DeviceCode(r) => r.into_fields(),
            Self::TokenExchange(r) => r.into_fields(),
        }
    }
}

impl From<ClientCredentialsRequest> for GrantRequest {
    fn from(r: ClientCredentialsRequest) -> Self {
        Self::ClientCredentials(r)
    }
}

impl From<AuthorizationCodeRequest> for GrantRequest {
    fn from(r: AuthorizationCodeRequest) -> Self {
        Self::AuthorizationCode(r)
    }
}

impl From<RefreshRequest> for GrantRequest {
    fn from(r: RefreshRequest) -> Self {
        Self::Refresh(r)
    }
}

impl From<DeviceCodeRequest> for GrantRequest {
    fn from(r: DeviceCodeRequest) -> Self {
        Self::DeviceCode(r)
    }
}

impl From<TokenExchangeGrantRequest> for GrantRequest {
    fn from(r: TokenExchangeGrantRequest) -> Self {
        Self::TokenExchange(r)
    }
}

/// OAuth2 authorization request parameters
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    /// Client identifier
    pub client_id: String,

    /// Redirect URI
    pub redirect_uri: String,

    /// Response type (must be "code")
    pub response_type: String,

    /// State for CSRF protection
    pub state: Option<String>,

    /// Requested scopes (space-delimited)
    pub scope: Option<ScopeSet>,

    /// The resource server the tokens are for (RFC 8707)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,

    /// OIDC nonce, echoed into the issued ID token
    pub nonce: Option<String>,

    /// PKCE code challenge
    pub code_challenge: Option<String>,

    /// PKCE code challenge method ("S256" or "plain")
    pub code_challenge_method: Option<String>,

    /// OIDC `prompt`: which pages to show, space-delimited
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,

    /// OIDC `max_age`: how long ago the person may have signed in, in seconds
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age: Option<u64>,
}

impl AuthorizationRequest {
    /// Validate the authorization request
    pub fn validate(&self) -> Result<(), String> {
        // Ensure response_type is "code"
        if self.response_type != "code" {
            return Err("Invalid response_type. Only 'code' is supported.".to_string());
        }

        // Validate client_id is not empty
        if self.client_id.is_empty() {
            return Err("client_id is required".to_string());
        }

        // Validate redirect_uri is not empty
        if self.redirect_uri.is_empty() {
            return Err("redirect_uri is required".to_string());
        }

        // Only an absolute URI is needed here. Which schemes a client may be sent to is decided
        // by its registered redirect URIs, or its domains for a client matched by host.
        let is_absolute = self
            .redirect_uri
            .parse::<Uri>()
            .is_ok_and(|uri| uri.scheme_str().is_some());
        if !is_absolute {
            return Err("redirect_uri must be an absolute URI".to_string());
        }

        Ok(())
    }

    /// Build authorization response URL
    ///
    /// The parameters are added to the redirect URI's own query, if it has one.
    pub fn build_response_url(&self, code: &str) -> String {
        let mut params = vec![("code", code)];
        if let Some(state) = &self.state {
            params.push(("state", state));
        }
        append_query(&self.redirect_uri, &params)
    }

    /// Build error response URL
    ///
    /// The parameters are added to the redirect URI's own query, if it has one.
    pub fn build_error_url(&self, error: &OAuthErrorCode, description: Option<&str>) -> String {
        let mut params = vec![("error", error.as_str())];
        if let Some(desc) = description {
            params.push(("error_description", desc));
        }
        if let Some(state) = &self.state {
            params.push(("state", state));
        }
        append_query(&self.redirect_uri, &params)
    }
}

/// Everything but the unreserved characters of RFC 3986 is escaped.
const QUERY_VALUE: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Add `params` to the query of `uri`, keeping whatever query it already has (RFC 6749
/// section 3.1.2: the redirection endpoint may include a query component, which must be
/// retained) and placing them ahead of any fragment. Values are percent-encoded.
fn append_query(uri: &str, params: &[(&str, &str)]) -> String {
    let (base, fragment) = match uri.split_once('#') {
        Some((base, fragment)) => (base, Some(fragment)),
        None => (uri, None),
    };

    let mut url = base.to_owned();
    let mut separator = if !url.contains('?') {
        '?'
    } else if url.ends_with('?') || url.ends_with('&') {
        '\0'
    } else {
        '&'
    };
    for (key, value) in params {
        if separator != '\0' {
            url.push(separator);
        }
        url.push_str(key);
        url.push('=');
        url.extend(percent_encoding::utf8_percent_encode(value, QUERY_VALUE));
        separator = '&';
    }

    if let Some(fragment) = fragment {
        url.push('#');
        url.push_str(fragment);
    }
    url
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::TokenKind;

    fn device_request(grant_type: &str) -> TokenRequest {
        TokenRequest {
            grant_type: grant_type.into(),
            device_code: Some("dev-abc".into()),
            client_id: Some("cli".into()),
            ..TokenRequest::default()
        }
    }

    #[test]
    fn a_device_code_request_is_read_from_the_form() {
        let GrantRequest::DeviceCode(request) =
            device_request("urn:ietf:params:oauth:grant-type:device_code")
                .validate()
                .unwrap()
        else {
            panic!("not a device code grant");
        };
        assert_eq!(request.device_code.revealed(), "dev-abc");
        let credentials = request.client_credentials.unwrap();
        assert_eq!(credentials.client_id, "cli");
        assert!(credentials.client_secret.is_none());
    }

    /// RFC 8628 names the grant by its URN alone.
    #[test]
    fn a_device_code_request_needs_the_urn_grant_type() {
        assert!(matches!(
            device_request("device_code").validate(),
            Err(TokenRequestError::UnsupportedGrantType(_))
        ));
    }

    #[test]
    fn a_device_code_request_needs_its_code() {
        let request = TokenRequest {
            device_code: None,
            ..device_request("urn:ietf:params:oauth:grant-type:device_code")
        };
        assert!(matches!(
            request.validate(),
            Err(TokenRequestError::Invalid(_))
        ));
    }

    #[test]
    fn a_device_code_request_may_leave_the_client_to_the_header() {
        let request = TokenRequest {
            client_id: None,
            ..device_request("urn:ietf:params:oauth:grant-type:device_code")
        };
        let grant = request.validate().unwrap();
        assert!(grant.client_credentials().is_none());
        assert!(matches!(grant.grant_type(), GrantType::DeviceCode));
    }

    #[test]
    fn a_device_code_request_sends_the_grant_type_and_code() {
        let fields = GrantRequest::from(DeviceCodeRequest::new("dev-abc")).build_fields(None);
        assert_eq!(
            fields,
            [
                (
                    "grant_type",
                    "urn:ietf:params:oauth:grant-type:device_code".to_owned()
                ),
                ("device_code", "dev-abc".to_owned()),
            ]
        );
    }

    #[test]
    fn a_token_exchange_request_sends_only_what_is_set() {
        let request = TokenExchangeGrantRequest {
            resource: None,
            audience: None,
            scope: None,
            subject_token: "subject".into(),
            subject_token_type: TokenKind::Generic,
        };
        let fields = GrantRequest::from(request).build_fields(None);
        assert_eq!(
            fields,
            [
                (
                    "grant_type",
                    "urn:ietf:params:oauth:grant-type:token-exchange".to_owned()
                ),
                ("subject_token", "subject".to_owned()),
                (
                    "subject_token_type",
                    "urn:ietf:params:oauth:token-type:jwt".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn a_token_exchange_request_is_read_back_from_its_own_form() {
        let request = TokenExchangeGrantRequest {
            resource: Some("client".into()),
            audience: Some("audience".into()),
            scope: Some("read".parse().unwrap()),
            subject_token: "subject".into(),
            subject_token_type: TokenKind::IdToken,
        };
        let fields = GrantRequest::from(request).build_fields(None);
        let form: serde_json::Map<String, serde_json::Value> = fields
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.into()))
            .collect();

        let GrantRequest::TokenExchange(read) = serde_json::from_value::<TokenRequest>(form.into())
            .unwrap()
            .validate()
            .unwrap()
        else {
            panic!("not a token exchange grant");
        };
        assert_eq!(read.resource.as_deref(), Some("client"));
        assert_eq!(read.audience.as_deref(), Some("audience"));
        assert_eq!(read.scope, Some("read".parse().unwrap()));
        assert_eq!(read.subject_token.revealed(), "subject");
        assert_eq!(read.subject_token_type, TokenKind::IdToken);
    }

    #[test]
    fn test_authorization_request_validation() {
        let valid_req = AuthorizationRequest {
            resource: None,
            client_id: "my-app".to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            response_type: "code".to_string(),
            state: Some("xyz".to_string()),
            scope: None,
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            prompt: None,
            max_age: None,
        };

        assert!(valid_req.validate().is_ok());

        // Invalid response_type
        let invalid_req = AuthorizationRequest {
            response_type: "token".to_string(),
            ..valid_req.clone()
        };
        assert!(invalid_req.validate().is_err());

        // Empty client_id
        let invalid_req = AuthorizationRequest {
            client_id: "".to_string(),
            ..valid_req.clone()
        };
        assert!(invalid_req.validate().is_err());
    }

    #[test]
    fn a_redirect_uri_needs_a_scheme_whatever_the_scheme_is() {
        for uri in [
            "https://app.example.com/callback",
            "com.example.app://callback/done",
            "javascript://app.example.com/%0aalert(1)",
        ] {
            assert!(request(uri, None).validate().is_ok(), "{uri}");
        }
        for uri in [
            "/callback",
            "app.example.com/callback",
            "//app.example.com/cb",
        ] {
            assert!(request(uri, None).validate().is_err(), "{uri}");
        }
    }

    #[test]
    fn test_build_response_url() {
        let req = AuthorizationRequest {
            resource: None,
            client_id: "my-app".to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            response_type: "code".to_string(),
            state: Some("xyz".to_string()),
            scope: None,
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            prompt: None,
            max_age: None,
        };

        let url = req.build_response_url("auth_code_123");
        assert!(url.contains("code=auth_code_123"));
        assert!(url.contains("state=xyz"));
    }

    #[test]
    fn test_build_error_url() {
        let req = AuthorizationRequest {
            resource: None,
            client_id: "my-app".to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            response_type: "code".to_string(),
            state: Some("xyz".to_string()),
            scope: None,
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            prompt: None,
            max_age: None,
        };

        let url = req.build_error_url(&OAuthErrorCode::AccessDenied, Some("User denied access"));
        assert!(url.contains("error=access_denied"));
        assert!(url.contains("error_description="));
        assert!(url.contains("state=xyz"));
    }

    #[test]
    fn test_token_request_validation() {
        // Valid authorization_code request
        let valid_req = TokenRequest {
            grant_type: "authorization_code".to_string(),
            code: Some("code123".into()),
            redirect_uri: Some("https://app.example.com/callback".to_string()),
            refresh_token: None,
            code_verifier: None,

            client_id: Some("my-app".to_string()),
            client_secret: None,
            ..Default::default()
        };
        assert!(valid_req.validate().is_ok());

        // Valid refresh_token request
        let valid_req = TokenRequest {
            grant_type: "refresh_token".to_string(),
            code: None,
            redirect_uri: None,
            refresh_token: Some("refresh123".into()),
            code_verifier: None,
            client_id: Some("my-app".to_string()),
            client_secret: None,
            ..Default::default()
        };
        assert!(valid_req.validate().is_ok());

        // Invalid grant_type
        let invalid_req = TokenRequest {
            grant_type: "refresh_token".to_string(),
            code: None,
            redirect_uri: None,
            refresh_token: None,
            code_verifier: None,
            client_id: Some("my-app".to_string()),
            client_secret: None,
            ..Default::default()
        };
        assert!(invalid_req.validate().is_err());
    }

    fn request(redirect_uri: &str, state: Option<&str>) -> AuthorizationRequest {
        AuthorizationRequest {
            resource: None,
            client_id: "my-app".into(),
            redirect_uri: redirect_uri.into(),
            response_type: "code".into(),
            state: state.map(Into::into),
            scope: None,
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            prompt: None,
            max_age: None,
        }
    }

    #[test]
    fn response_url_starts_a_query() {
        let req = request("https://app.example.com/cb", Some("abc-DEF_1.2~3"));
        assert_eq!(
            req.build_response_url("the-code"),
            "https://app.example.com/cb?code=the-code&state=abc-DEF_1.2~3"
        );
        assert_eq!(
            request("https://app.example.com/cb", None).build_response_url("c"),
            "https://app.example.com/cb?code=c"
        );
    }

    #[test]
    fn response_url_keeps_the_redirect_uris_own_query() {
        let req = request("https://app.example.com/cb?tenant=a%20b&x=1", Some("s"));
        assert_eq!(
            req.build_response_url("c"),
            "https://app.example.com/cb?tenant=a%20b&x=1&code=c&state=s"
        );

        // A dangling separator is not doubled.
        assert_eq!(
            request("https://app.example.com/cb?", None).build_response_url("c"),
            "https://app.example.com/cb?code=c"
        );
        assert_eq!(
            request("https://app.example.com/cb?x=1&", None).build_response_url("c"),
            "https://app.example.com/cb?x=1&code=c"
        );
    }

    #[test]
    fn parameters_go_before_a_fragment() {
        let req = request("https://app.example.com/cb?x=1#frag", Some("s"));
        assert_eq!(
            req.build_response_url("c"),
            "https://app.example.com/cb?x=1&code=c&state=s#frag"
        );
    }

    #[test]
    fn values_are_percent_encoded() {
        let req = request("https://app.example.com/cb", Some("a b&c=d#e"));
        assert_eq!(
            req.build_response_url("c/d+e"),
            "https://app.example.com/cb?code=c%2Fd%2Be&state=a%20b%26c%3Dd%23e"
        );
    }

    #[test]
    fn error_url_keeps_the_query_and_encodes_the_description() {
        let req = request("https://app.example.com/cb?tenant=a", Some("s"));
        assert_eq!(
            req.build_error_url(&OAuthErrorCode::AccessDenied, Some("no way")),
            "https://app.example.com/cb?tenant=a&error=access_denied&error_description=no%20way&state=s"
        );
        assert_eq!(
            request("https://app.example.com/cb", None)
                .build_error_url(&OAuthErrorCode::InvalidRequest, None),
            "https://app.example.com/cb?error=invalid_request"
        );
    }

    fn token_request(grant_type: &str) -> TokenRequest {
        serde_json::from_value(serde_json::json!({ "grant_type": grant_type })).unwrap()
    }

    #[test]
    fn an_unknown_grant_type_is_unsupported_not_invalid() {
        for grant in ["password", "implicit"] {
            assert_eq!(
                token_request(grant).validate().unwrap_err(),
                TokenRequestError::UnsupportedGrantType(grant.into())
            );
        }
    }

    #[test]
    fn a_known_grant_with_missing_parameters_is_invalid() {
        for grant in ["authorization_code", "refresh_token"] {
            assert!(
                matches!(
                    token_request(grant).validate(),
                    Err(TokenRequestError::Invalid(_))
                ),
                "{grant}"
            );
        }
    }

    #[test]
    fn a_missing_grant_type_is_invalid() {
        assert_eq!(
            token_request("").validate().unwrap_err(),
            TokenRequestError::Invalid("grant_type is required".into())
        );
    }
}

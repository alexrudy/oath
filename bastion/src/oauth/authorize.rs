//! OAuth2 authorization request types

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

use crate::scope::ScopeSet;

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

    /// OIDC nonce, echoed into the issued ID token
    pub nonce: Option<String>,

    /// PKCE code challenge
    pub code_challenge: Option<String>,

    /// PKCE code challenge method ("S256" or "plain")
    pub code_challenge_method: Option<String>,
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

        // Basic URL validation for redirect_uri
        if !self.redirect_uri.starts_with("http://") && !self.redirect_uri.starts_with("https://") {
            return Err("redirect_uri must be a valid HTTP(S) URL".to_string());
        }

        Ok(())
    }

    /// Build authorization response URL
    pub fn build_response_url(&self, code: &str) -> String {
        let mut url = format!("{}?code={}", self.redirect_uri, code);

        if let Some(state) = &self.state {
            url.push_str(&format!("&state={}", state));
        }

        url
    }

    /// Build error response URL
    pub fn build_error_url(&self, error: &str, description: Option<&str>) -> String {
        let mut url = format!("{}?error={}", self.redirect_uri, error);

        if let Some(desc) = description {
            url.push_str(&format!("&error_description={}", urlencoding::encode(desc)));
        }

        if let Some(state) = &self.state {
            url.push_str(&format!("&state={}", state));
        }

        url
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TokenRequest {
    pub code: Option<String>,
    pub code_verifier: Option<String>,
    pub redirect_uri: Option<String>,
    pub refresh_token: Option<String>,
    pub grant_type: String,
    pub resource: Option<String>,
    pub audience: Option<String>,
    pub scope: Option<ScopeSet>,
    pub subject_token: Option<String>,
    pub subject_token_type: Option<String>,
    pub actor_token: Option<String>,
    pub actor_token_type: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

impl TokenRequest {
    pub fn validate(self) -> Result<GrantType, String> {
        match self.grant_type.as_str() {
            "authorization_code" => Ok(GrantType::AuthorizationCode(
                AuthorizationCodeGrantRequest {
                    code: self.code.ok_or("authorization_code: code is required")?,
                    code_verifier: self.code_verifier,
                    redirect_uri: self
                        .redirect_uri
                        .ok_or("authorization_code: redirect_uri is required")?,
                    client_id: self
                        .client_id
                        .ok_or("authorization_code: client_id is required")?,
                },
            )),
            "refresh_token" => Ok(GrantType::RefreshToken(RefreshTokenGrantRequest {
                refresh_token: self
                    .refresh_token
                    .ok_or("refresh_token: refresh_token is required")?,
            })),
            "urn:ietf:params:oauth:grant-type:token-exchange" | "token-exchange" => {
                Ok(GrantType::TokenExchange(TokenExchangeGrantRequest {
                    resource: self.resource,
                    audience: self.audience,
                    scope: self.scope,
                    subject_token: self
                        .subject_token
                        .ok_or("token-exchange: subject_token is required")?,
                    subject_token_type: self
                        .subject_token_type
                        .ok_or("token-exchange: subject_token_type is required")?
                        .parse()?,
                }))
            }
            _ => Ok(GrantType::Unknown(self.grant_type)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthorizationCodeGrantRequest {
    pub code: String,
    pub code_verifier: Option<String>,
    pub redirect_uri: String,
    pub client_id: String,
}

#[derive(Debug, Clone)]
pub struct RefreshTokenGrantRequest {
    pub refresh_token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenType {
    #[serde(rename = "urn:ietf:params:oauth:token-type:jwt")]
    Jwt,
    #[serde(rename = "urn:ietf:params:oauth:token-type:access_token")]
    AccessToken,
    #[serde(rename = "urn:ietf:params:oauth:token-type:refresh_token")]
    RefreshToken,
    #[serde(rename = "urn:ietf:params:oauth:token-type:id_token")]
    IdToken,
}

impl fmt::Display for TokenType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TokenType::Jwt => write!(f, "urn:ietf:params:oauth:token-type:jwt"),
            TokenType::AccessToken => write!(f, "urn:ietf:params:oauth:token-type:access_token"),
            TokenType::RefreshToken => write!(f, "urn:ietf:params:oauth:token-type:refresh_token"),
            TokenType::IdToken => write!(f, "urn:ietf:params:oauth:token-type:id_token"),
        }
    }
}

impl FromStr for TokenType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "urn:ietf:params:oauth:token-type:jwt" => Ok(TokenType::Jwt),
            "urn:ietf:params:oauth:token-type:access_token" => Ok(TokenType::AccessToken),
            "urn:ietf:params:oauth:token-type:refresh_token" => Ok(TokenType::RefreshToken),
            "urn:ietf:params:oauth:token-type:id_token" => Ok(TokenType::IdToken),
            _ => Err(format!("Unknown token type: {s:?}")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct TokenExchangeGrantRequest {
    pub resource: Option<String>,
    pub audience: Option<String>,
    pub scope: Option<ScopeSet>,
    pub subject_token: String,
    pub subject_token_type: TokenType,
}

#[derive(Debug, Clone)]
pub enum GrantType {
    AuthorizationCode(AuthorizationCodeGrantRequest),
    RefreshToken(RefreshTokenGrantRequest),
    TokenExchange(TokenExchangeGrantRequest),
    Unknown(String),
}

impl fmt::Display for GrantType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GrantType::AuthorizationCode(_) => write!(f, "authorization_code"),
            GrantType::RefreshToken(_) => write!(f, "refresh_token"),
            GrantType::TokenExchange(_) => write!(f, "token_exchange"),
            GrantType::Unknown(kind) => write!(f, "{kind}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_authorization_request_validation() {
        let valid_req = AuthorizationRequest {
            client_id: "my-app".to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            response_type: "code".to_string(),
            state: Some("xyz".to_string()),
            scope: None,
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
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
    fn test_build_response_url() {
        let req = AuthorizationRequest {
            client_id: "my-app".to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            response_type: "code".to_string(),
            state: Some("xyz".to_string()),
            scope: None,
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
        };

        let url = req.build_response_url("auth_code_123");
        assert!(url.contains("code=auth_code_123"));
        assert!(url.contains("state=xyz"));
    }

    #[test]
    fn test_build_error_url() {
        let req = AuthorizationRequest {
            client_id: "my-app".to_string(),
            redirect_uri: "https://app.example.com/callback".to_string(),
            response_type: "code".to_string(),
            state: Some("xyz".to_string()),
            scope: None,
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
        };

        let url = req.build_error_url("access_denied", Some("User denied access"));
        assert!(url.contains("error=access_denied"));
        assert!(url.contains("error_description="));
        assert!(url.contains("state=xyz"));
    }

    #[test]
    fn test_token_request_validation() {
        // Valid authorization_code request
        let valid_req = TokenRequest {
            grant_type: "authorization_code".to_string(),
            code: Some("code123".to_string()),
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
            refresh_token: Some("refresh123".to_string()),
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
}

//! Token models for JWT access and refresh tokens

use std::{ops::Deref, time::Duration};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use oath_types::{Scope, ScopeSet};

/// Longest allowed token lifetime (7 days)
const MAX_TOKEN_LIFETIME: Duration = Duration::from_hours(24 * 7);

/// Token properties for JWT token generation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenProperties {
    /// Token TTL
    pub ttl: Duration,

    /// Issuer
    pub iss: String,

    /// Not-before time (duration since token issuance)
    pub nbf: Option<Duration>,
}

impl TokenProperties {
    pub fn new(iss: String) -> Self {
        Self {
            ttl: MAX_TOKEN_LIFETIME,
            iss,
            nbf: None,
        }
    }

    pub fn with_nbf(&self, nbf: Option<Duration>) -> Self {
        Self {
            ttl: self.ttl,
            iss: self.iss.clone(),
            nbf,
        }
    }

    pub fn with_ttl(&self, ttl: Duration) -> Self {
        Self {
            ttl: self.ttl.min(ttl),
            iss: self.iss.clone(),
            nbf: self.nbf.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Parts {
    /// Issuer
    pub iss: String,

    /// Expiration time (Unix timestamp)
    #[serde(with = "jaws::claims::jiff_jwt_serde")]
    pub exp: Timestamp,

    /// Issued at (Unix timestamp)
    #[serde(with = "jaws::claims::jiff_jwt_serde")]
    pub iat: Timestamp,

    /// Not-before time (Unix timestamp)
    #[serde(default, with = "jaws::claims::jiff_jwt_serde::opt")]
    pub nbf: Option<Timestamp>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenClaims<C> {
    /// Issuer
    pub iss: String,

    /// Expiration time (Unix timestamp)
    #[serde(with = "jaws::claims::jiff_jwt_serde")]
    pub exp: Timestamp,

    /// Issued at (Unix timestamp)
    #[serde(with = "jaws::claims::jiff_jwt_serde")]
    pub iat: Timestamp,

    /// Not-before time (Unix timestamp)
    #[serde(default, with = "jaws::claims::jiff_jwt_serde::opt")]
    pub nbf: Option<Timestamp>,

    /// Custom claims
    #[serde(flatten)]
    pub custom: C,
}

impl<C> TokenClaims<C> {
    /// Creates a new `TokenClaims`
    pub fn new_at(now: Timestamp, custom: C, properties: &TokenProperties) -> Self {
        Self {
            iss: properties.iss.clone(),
            exp: now + properties.ttl,
            iat: now,
            nbf: properties.nbf.map(|t| now + t),
            custom,
        }
    }

    /// Creates a new `TokenClaims` with the current timestamp
    pub fn new(custom: C, properties: &TokenProperties) -> Self {
        Self::new_at(Timestamp::now(), custom, properties)
    }

    /// Check if the token is not currently valid: either it has expired, or
    /// its not-before time has not yet been reached.
    pub fn is_expired(&self) -> bool {
        let now = Timestamp::now();
        now >= self.exp || self.nbf.is_some_and(|nbf| now < nbf)
    }

    pub fn into_inner(self) -> C {
        self.custom
    }

    pub fn into_parts(self) -> (Parts, C) {
        (
            Parts {
                iss: self.iss,
                exp: self.exp,
                iat: self.iat,
                nbf: self.nbf,
            },
            self.custom,
        )
    }
}

impl<C> Deref for TokenClaims<C> {
    type Target = C;

    fn deref(&self) -> &Self::Target {
        &self.custom
    }
}

/// JWT token claims
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OauthClaims {
    /// Subject (stable account identifier — the account UUID)
    pub sub: String,

    /// Audience (client_id)
    pub aud: String,

    /// Token ID
    pub jti: Uuid,

    /// Granted scope (space-delimited)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<ScopeSet>,

    /// Token type
    #[serde(rename = "token_type")]
    pub token_type: TokenType,
}

impl OauthClaims {
    /// Create new access token claims, issued now.
    pub fn access_token(sub: String, aud: String, scope: Option<ScopeSet>) -> Self {
        Self {
            sub,
            aud,
            jti: Uuid::now_v7(),
            scope,
            token_type: TokenType::Access,
        }
    }

    /// Create new refresh token claims
    pub fn refresh_token(sub: String, aud: String, scope: Option<ScopeSet>) -> Self {
        Self {
            sub,
            aud,
            jti: Uuid::now_v7(),
            scope,
            token_type: TokenType::Refresh,
        }
    }

    /// The account this token was issued to, if its subject is an account.
    ///
    /// Tokens for people have an account's id as their `sub`. Others, such as the
    /// workload tokens minted for trusted publishers, have a subject that names
    /// no account, and so have none.
    pub fn account_id(&self) -> Option<Uuid> {
        Uuid::parse_str(&self.sub).ok()
    }

    /// Check if token is an access token
    #[allow(dead_code)]
    pub fn is_access_token(&self) -> bool {
        matches!(self.token_type, TokenType::Access)
    }

    /// Check if token is a refresh token
    pub fn is_refresh_token(&self) -> bool {
        matches!(self.token_type, TokenType::Refresh)
    }

    /// Whether the granted scope contains a scope Bastion interprets.
    pub fn has_scope(&self, scope: &Scope) -> bool {
        self.scope.as_ref().is_some_and(|s| s.has(scope))
    }
}

/// OpenID Connect ID token claims
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdTokenClaims {
    /// Subject (stable account identifier — the account UUID)
    pub sub: String,

    /// Audience (client_id)
    pub aud: String,

    /// Time of end-user authentication (Unix timestamp), when known
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>,

    /// Value from the authentication request, echoed back to mitigate replay
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,

    /// End-user's email address (when the `email` scope was granted)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,

    /// Whether the email address has been verified
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
}

impl IdTokenClaims {
    /// Create new ID token claims.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        sub: String,
        client_id: String,
        nonce: Option<String>,
        auth_time: Option<i64>,
        email: Option<String>,
        email_verified: Option<bool>,
    ) -> Self {
        Self {
            sub,
            aud: client_id,
            auth_time,
            nonce,
            email,
            email_verified,
        }
    }
}

/// Type of token
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TokenType {
    /// Access token (12 hours)
    Access,

    /// Refresh token (14 days)
    Refresh,
}

/// Token pair response for OAuth2 token endpoint
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenPair {
    /// Access token (JWT)
    pub access_token: String,

    /// Refresh token (JWT)
    pub refresh_token: String,

    /// Token type (always "Bearer")
    pub token_type: String,

    /// Expiration time in seconds
    pub expires_in: u64,
}

impl TokenPair {
    /// Create a new token pair
    pub fn new(access_token: String, refresh_token: String, expires_in: Duration) -> Self {
        Self {
            access_token,
            refresh_token,
            token_type: "Bearer".to_string(),
            expires_in: expires_in.as_secs(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_access_token_claims() {
        let claims = OauthClaims::access_token(
            "user-123".to_string(),
            "my-app".to_string(),
            Some("openid email".parse().unwrap()),
        );

        assert_eq!(claims.sub, "user-123");
        assert!(claims.has_scope(&Scope::OPENID));
        assert_eq!(claims.aud, "my-app");
        assert!(claims.is_access_token());
        assert!(!claims.is_refresh_token());
    }

    #[test]
    fn test_refresh_token_claims() {
        let claims = OauthClaims::refresh_token(
            "user-123".to_string(),
            "my-app".to_string(),
            Some("openid".parse().unwrap()),
        );

        assert!(claims.is_refresh_token());
        assert!(!claims.is_access_token());
    }

    #[test]
    fn test_token_expiry() {
        let mut claims = TokenClaims::new(
            OauthClaims::access_token("user-123".to_string(), "my-app".to_string(), None),
            &TokenProperties::new("https://auth.example.com".to_string()).with_ttl(Duration::ZERO),
        );

        // Expired 1 minute ago
        claims.exp -= Duration::from_mins(1);

        assert!(claims.is_expired());
    }

    #[test]
    fn test_token_pair() {
        let pair = TokenPair::new(
            "access_token_value".to_string(),
            "refresh_token_value".to_string(),
            Duration::from_hours(1),
        );

        assert_eq!(pair.access_token, "access_token_value");
        assert_eq!(pair.refresh_token, "refresh_token_value");
        assert_eq!(pair.token_type, "Bearer");
        assert_eq!(pair.expires_in, 3600);
    }

    #[test]
    fn test_token_serialization() {
        let claims = TokenClaims::new(
            OauthClaims::access_token(
                "user-123".to_string(),
                "my-app".to_string(),
                Some("openid".parse().unwrap()),
            ),
            &TokenProperties::new("https://auth.example.com".to_string())
                .with_ttl(Duration::from_hours(1)),
        );

        let json = serde_json::to_string(&claims).unwrap();
        let deserialized: OauthClaims = serde_json::from_str(&json).unwrap();

        assert_eq!(claims.sub, deserialized.sub);
        assert_eq!(claims.jti, deserialized.jti);
        assert_eq!(claims.token_type, deserialized.token_type);
    }

    #[test]
    fn test_account_id_is_the_subject_when_it_is_an_account() {
        let id = Uuid::now_v7();
        let claims = TokenClaims::new(
            OauthClaims::access_token(id.to_string(), "aud".into(), None),
            &TokenProperties::new("iss".into()).with_ttl(Duration::from_hours(1)),
        );
        assert_eq!(claims.account_id(), Some(id));

        let workload = TokenClaims::new(
            OauthClaims::access_token("workload:github:1".into(), "aud".into(), None),
            &TokenProperties::new("iss".into()).with_ttl(Duration::from_hours(1)),
        );
        assert_eq!(workload.account_id(), None);
    }

    #[test]
    fn test_has_scope() {
        let claims = TokenClaims::new(
            OauthClaims::access_token(
                "sub".into(),
                "aud".into(),
                Some("openid publish".parse().unwrap()),
            ),
            &TokenProperties::new("iss".into()).with_ttl(Duration::from_hours(1)),
        );
        assert!(claims.has_scope(&Scope::OPENID));
        assert!(!claims.has_scope(&Scope::EMAIL));

        let none = TokenClaims::new(
            OauthClaims::access_token("sub".into(), "aud".into(), None),
            &TokenProperties::new("iss".into()).with_ttl(Duration::from_hours(1)),
        );
        assert!(!none.has_scope(&Scope::OPENID));
    }

    #[test]
    fn test_id_token_claims_serialization() {
        let claims = TokenClaims::new(
            IdTokenClaims::new(
                "user-uuid".to_string(),
                "my-app".to_string(),
                Some("nonce-1".to_string()),
                None,
                Some("test@example.com".to_string()),
                Some(true),
            ),
            &TokenProperties::new("iss".into()).with_ttl(Duration::from_hours(1)),
        );

        let json = serde_json::to_string(&claims).unwrap();
        let back: IdTokenClaims = serde_json::from_str(&json).unwrap();

        assert_eq!(back.sub, "user-uuid");
        assert_eq!(back.aud, "my-app");
        assert_eq!(back.nonce.as_deref(), Some("nonce-1"));
        assert_eq!(back.email.as_deref(), Some("test@example.com"));
        assert_eq!(back.email_verified, Some(true));
        // Omitted optional claims must not be serialized
        assert!(!json.contains("auth_time"));
    }
}

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::scopes::{Scope, ScopeSet};

use super::{TokenIdentifier, TokenKind};

/// JWT token claims
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClaims {
    /// Subject (stable account identifier — the account UUID)
    pub sub: String,

    /// Audience (client_id)
    pub aud: String,

    /// Token ID
    pub jti: Uuid,

    /// Access token identifier
    #[serde(default, rename = "ati", skip_serializing_if = "Option::is_none")]
    pub access_token_identifier: Option<Uuid>,

    /// Granted scope (space-delimited)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub scope: Option<ScopeSet>,

    /// Token type
    #[serde(rename = "token_type")]
    pub token_type: TokenKind,
}

impl TokenIdentifier for OAuthClaims {
    type TokenId = Uuid;

    fn token_id(&self) -> Self::TokenId {
        self.jti
    }
}

impl OAuthClaims {
    /// Create new access token claims, issued now.
    pub fn access_token(sub: String, aud: String, scope: Option<ScopeSet>) -> Self {
        Self {
            sub,
            aud,
            jti: Uuid::now_v7(),
            access_token_identifier: None,
            scope,
            token_type: TokenKind::AccessToken,
        }
    }

    /// Create new refresh token claims
    pub fn refresh_token(sub: String, aud: String, scope: Option<ScopeSet>, ati: Uuid) -> Self {
        Self {
            sub,
            aud,
            jti: Uuid::now_v7(),
            access_token_identifier: Some(ati),
            scope,
            token_type: TokenKind::RefreshToken,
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
        matches!(self.token_type, TokenKind::AccessToken)
    }

    /// Check if token is a refresh token
    pub fn is_refresh_token(&self) -> bool {
        matches!(self.token_type, TokenKind::RefreshToken)
    }

    /// Whether the granted scope contains a scope Bastion interprets.
    pub fn has_scope(&self, scope: &Scope) -> bool {
        self.scope.as_ref().is_some_and(|s| s.has(scope))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_access_token_claims() {
        let claims = OAuthClaims::access_token(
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
        let claims = OAuthClaims::refresh_token(
            "user-123".to_string(),
            "my-app".to_string(),
            Some("openid".parse().unwrap()),
            Uuid::now_v7(),
        );

        assert!(claims.is_refresh_token());
        assert!(!claims.is_access_token());
    }
}

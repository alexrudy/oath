//! Token models for JWT access and refresh tokens

use std::{ops::Deref, time::Duration};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use oath_types::{Scope, ScopeSet};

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

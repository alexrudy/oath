//! Token generation and validation using JWT
use crate::models::TokenId;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use jaws::crypto::signature::Keypair;
use jaws::key::{Identified, PublicWebKey, SigningWebKey, VerifyingWebKey};
use jaws::{SignatureBytes, Token};
use jiff::Timestamp;

use crate::config::Config;
use crate::db::Database;
use crate::error::{OAuthError, Result};

use oath_types::ScopeSet;
use oath_types::token::{
    AccessToken, IdentityClaims, OAuthClaims, OAuthErrorCode, RefreshToken, TokenClaims, TokenKind,
    TokenProperties, TokenSet,
};

/// Longest allowed token lifetime (7 days)
pub(crate) const MAX_TOKEN_LIFETIME: Duration = Duration::from_hours(24 * 7);

#[derive(Debug, Clone)]
struct TokenPropertySet {
    properties: HashMap<TokenKind, Duration>,
    issuer: String,
}

impl TokenPropertySet {
    fn new(issuer: String) -> Self {
        Self {
            properties: HashMap::new(),
            issuer,
        }
    }

    fn set(&mut self, kind: TokenKind, ttl: Duration) {
        self.properties.insert(kind, ttl);
    }

    fn get(&self, kind: TokenKind) -> TokenProperties {
        if let Some(ttl) = self.properties.get(&kind) {
            TokenProperties::new(self.issuer.clone(), MAX_TOKEN_LIFETIME).with_ttl(*ttl)
        } else {
            TokenProperties::new(self.issuer.clone(), MAX_TOKEN_LIFETIME)
        }
    }
}

/// Manages JWT token generation and validation
#[derive(Debug)]
pub struct TokenManager {
    properties: TokenPropertySet,
    signing_key: Arc<Identified<SigningWebKey>>,
    verifying_key: Arc<Identified<VerifyingWebKey>>,
}

impl TokenManager {
    /// Create a new token manager
    pub async fn new(config: &Config, database: &Database) -> Result<Self> {
        let signing_key = database.keys().get_signing_key().await?;
        let verifying_key = Arc::new(Identified {
            key: signing_key.key.verifying_key(),
            id: signing_key.id.clone(),
        });

        let mut properties = TokenPropertySet::new(config.oauth.issuer.clone());
        properties.set(TokenKind::AccessToken, config.oauth.access_token_ttl);
        properties.set(TokenKind::RefreshToken, config.oauth.refresh_token_ttl);
        properties.set(TokenKind::IdToken, config.oauth.id_token_ttl);
        properties.set(TokenKind::Generic, config.oauth.grant_token_ttl);

        Ok(Self {
            properties,
            signing_key,
            verifying_key,
        })
    }

    pub fn issuer(&self) -> &str {
        &self.properties.issuer
    }

    /// Generate an access and refresh token pair
    #[tracing::instrument(skip(self))]
    pub fn generate_token_pair(
        &self,
        sub: String,
        client_id: String,
        scope: Option<ScopeSet>,
    ) -> Result<TokenSet> {
        tracing::info!(sub = %sub, client_id = %client_id, "Generating token pair");

        // Create access token claims
        let access_claims =
            OAuthClaims::access_token(sub.clone(), client_id.clone(), scope.clone());

        // Create refresh token claims
        let refresh_claims = OAuthClaims::refresh_token(sub, client_id, scope, access_claims.jti);

        // Sign tokens
        let now = Timestamp::now();
        let access_claims = self.prepare_claims_at(TokenKind::AccessToken, access_claims, now);
        let refresh_claims = self.prepare_claims_at(TokenKind::RefreshToken, refresh_claims, now);

        let expires_at = access_claims.exp;
        let access_token = self.sign_claims(access_claims)?;
        let refresh_token = self.sign_claims(refresh_claims)?;

        Ok(TokenSet::new(
            AccessToken::new(access_token, Some(expires_at)),
            Some(RefreshToken::new(refresh_token)),
            None,
            None,
        ))
    }

    /// Generate a signed OpenID Connect ID token.
    #[tracing::instrument(skip(self))]
    pub fn generate_id_token(
        &self,
        sub: String,
        client_id: String,
        nonce: Option<String>,
        auth_time: Option<i64>,
        email: Option<String>,
        email_verified: Option<bool>,
    ) -> Result<String> {
        let claims = IdentityClaims {
            sub,
            aud: client_id.into(),
            auth_time,
            nonce,
            email,
            email_verified,
            ..Default::default()
        };
        self.sign_token(TokenKind::IdToken, claims)
    }

    /// Sign a set of claims as a compact JWT using RS256.
    pub fn sign_token<C: serde::Serialize>(&self, kind: TokenKind, claims: C) -> Result<String> {
        let claims = self.prepare_claims(kind, claims);
        self.sign_claims(claims)
    }

    pub fn sign_claims<C: serde::Serialize>(&self, claims: TokenClaims<C>) -> Result<String> {
        let mut token = Token::compact((), claims);
        *token.header_mut().r#type() = Some("JWT".to_string());
        *token.header_mut().key_id() = self.signing_key.id.clone();

        let signed = token
            .sign::<_, SignatureBytes>(&self.signing_key.key)
            .map_err(|e| {
                OAuthError::builder(OAuthErrorCode::JwtError)
                    .context("signing token")
                    .source(e)
                    .build()
            })?;

        let rendered = signed.rendered().map_err(|e| {
            OAuthError::builder(OAuthErrorCode::JwtError)
                .context("rendering token")
                .source(e)
                .build()
        })?;

        Ok(rendered)
    }

    pub fn prepare_claims_at<C>(
        &self,
        kind: TokenKind,
        claims: C,
        at: Timestamp,
    ) -> TokenClaims<C> {
        let properties = self.properties.get(kind);
        TokenClaims::new_at(at, claims, &properties)
    }

    /// Claims which live for `ttl`, whatever the configured lifetimes are.
    pub fn prepare_claims_with_ttl<C>(&self, claims: C, ttl: Duration) -> TokenClaims<C> {
        let properties =
            TokenProperties::new(self.properties.issuer.clone(), MAX_TOKEN_LIFETIME).with_ttl(ttl);
        TokenClaims::new(claims, &properties)
    }

    pub fn prepare_claims<C>(&self, kind: TokenKind, claims: C) -> TokenClaims<C> {
        let properties = self.properties.get(kind);
        TokenClaims::new(claims, &properties)
    }

    /// Verify and decode a token
    #[tracing::instrument(skip(self, token_str, db))]
    pub async fn verify_token(
        &self,
        token_str: &str,
        db: &Database,
    ) -> Result<TokenClaims<OAuthClaims>> {
        tracing::debug!("Verifying token");

        // Parse token
        let token: Token<
            TokenClaims<OAuthClaims>,
            jaws::token::Unverified<()>,
            jaws::token::Compact,
        > = token_str.parse().map_err(|e| {
            OAuthError::builder(OAuthErrorCode::JwtError)
                .context("parsing token")
                .source(e)
                .build()
        })?;

        // Verify signature
        let verified = token
            .verify::<_, jaws::algorithms::SignatureBytes>(&self.verifying_key.key)
            .map_err(|e| {
                OAuthError::builder(OAuthErrorCode::JwtError)
                    .context("verifying token signature")
                    .source(e)
                    .build()
            })?;

        // Extract claims
        let claims = verified
            .payload()
            .ok_or_else(|| {
                OAuthError::builder(OAuthErrorCode::JwtError)
                    .context("extracting token payload")
                    .build()
            })?
            .clone();

        // Check expiration
        if claims.is_expired() {
            return Err(OAuthError::builder(OAuthErrorCode::JwtError)
                .context("token expired")
                .build()
                .into());
        }

        // Check issuer
        if claims.iss != self.issuer() {
            return Err(OAuthError::builder(OAuthErrorCode::JwtError)
                .context(format!(
                    "invalid issuer: expected {}, got {}",
                    self.issuer(),
                    claims.iss
                ))
                .build()
                .into());
        }

        // Check if token is revoked
        if self.is_token_revoked(db, TokenId::new(claims.jti)).await? {
            return Err(OAuthError::builder(OAuthErrorCode::JwtError)
                .context("token has been revoked")
                .build()
                .into());
        }

        Ok(claims)
    }

    /// Check if a token is revoked
    #[tracing::instrument(skip(self, db))]
    pub async fn is_token_revoked(&self, db: &Database, jti: TokenId) -> Result<bool> {
        db.revoked_tokens().is_revoked(jti).await
    }

    /// Revoke a token by its JTI
    #[tracing::instrument(skip(self, db))]
    pub async fn revoke_token(&self, db: &Database, jti: TokenId) -> Result<()> {
        tracing::info!(jti = %jti, "Revoking token");

        db.revoked_tokens().revoke(&[jti]).await?;

        tracing::info!(jti = %jti, "Token revoked successfully");
        Ok(())
    }

    /// Revoke several tokens by their JTI
    #[tracing::instrument(skip(self, db))]
    pub async fn revoke_tokens(&self, db: &Database, jtis: &[TokenId]) -> Result<()> {
        tracing::info!(?jtis, "Revoking tokens");
        db.revoked_tokens().revoke(jtis).await?;
        tracing::info!(?jtis, "Tokens revoked successfully");
        Ok(())
    }

    /// Get the JSON Web Key for this token manager
    pub fn get_jwk(&self) -> Identified<PublicWebKey> {
        let key = self
            .verifying_key
            .key
            .clone()
            .try_into()
            .expect("verifying key uses algorithm supported by public web key");
        Identified {
            id: self.verifying_key.id.clone(),
            key,
        }
    }

    /// Refresh an access token using a refresh token
    #[tracing::instrument(skip(self, refresh_token, db))]
    #[allow(dead_code)]
    pub async fn refresh_access_token(
        &self,
        refresh_token: &str,
        db: &Database,
    ) -> Result<TokenSet> {
        tracing::info!("Refreshing access token");

        // Verify refresh token
        let claims = self.verify_token(refresh_token, db).await?.into_inner();

        // Ensure it's a refresh token
        if !claims.is_refresh_token() {
            return Err(OAuthError::builder(OAuthErrorCode::InvalidTokenType)
                .context("expected refresh token, got access token")
                .build()
                .into());
        }

        // Generate new token pair, preserving subject and scope
        self.generate_token_pair(claims.sub, claims.aud, claims.scope)
    }
}

#[cfg(test)]
mod tests {
    use crate::db::entities::JWT_PRIVATE_KEY;
    use crate::models::keys::PEMKey;

    use super::*;
    use base64::Engine;
    use jaws::crypto::pkcs8::{self, EncodePrivateKey as _};
    use jaws::crypto::rsa::PrivateKey;
    use rand::rand_core::UnwrapErr;
    use rand::rngs::SysRng;

    async fn setup_test_keys() -> (Config, Database) {
        let config = Config::default();
        let database = Database::in_memory().await.unwrap();
        database.migrate().await.unwrap();

        // Generate test keys
        let mut rng = UnwrapErr(SysRng);
        let private_key = PrivateKey::new(&mut rng, 2048).unwrap();
        let private_pem = private_key.to_pkcs8_pem(pkcs8::LineEnding::LF).unwrap();

        database
            .keys()
            .put_all(&[(JWT_PRIVATE_KEY, PEMKey::new(private_pem))])
            .await
            .unwrap();

        (config, database)
    }

    #[tokio::test]
    async fn test_missing_private_key_points_at_keys_generate() {
        let database = Database::in_memory().await.unwrap();
        database.migrate().await.unwrap();

        let error = TokenManager::new(&Config::default(), &database)
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("bastion keys generate"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn test_token_generation() {
        let (config, database) = setup_test_keys().await;
        let manager = TokenManager::new(&config, &database).await.unwrap();

        let pair = manager
            .generate_token_pair(
                "user-123".to_string(),
                "my-app".to_string(),
                Some("openid".parse().unwrap()),
            )
            .unwrap();

        assert!(!pair.access_token.revealed().is_empty());
        assert!(!pair.refresh_token.clone().unwrap().revealed().is_empty());
    }

    #[tokio::test]
    async fn test_id_token_generation() {
        let (config, database) = setup_test_keys().await;
        let manager = TokenManager::new(&config, &database).await.unwrap();

        let id_token = manager
            .generate_id_token(
                "11111111-1111-1111-1111-111111111111".to_string(),
                "my-app".to_string(),
                Some("nonce-xyz".to_string()),
                None,
                Some("test@example.com".to_string()),
                Some(true),
            )
            .unwrap();

        // Decode the JWT payload (middle segment) without verifying the signature
        let payload_b64 = id_token.split('.').nth(1).unwrap();
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .unwrap();
        let claims: serde_json::Value = serde_json::from_slice(&payload).unwrap();

        assert_eq!(claims["sub"], "11111111-1111-1111-1111-111111111111");
        assert_eq!(claims["aud"], "my-app");
        assert_eq!(claims["iss"], config.oauth.issuer);
        assert_eq!(claims["nonce"], "nonce-xyz");
        assert_eq!(claims["email"], "test@example.com");
        assert_eq!(claims["email_verified"], true);
        // auth_time was omitted, so it must not be serialized
        assert!(claims.get("auth_time").is_none());
    }

    #[tokio::test]
    async fn test_token_verification() {
        let (config, database) = setup_test_keys().await;
        let manager = TokenManager::new(&config, &database).await.unwrap();

        let pair = manager
            .generate_token_pair(
                "user-123".to_string(),
                "my-app".to_string(),
                Some("openid".parse().unwrap()),
            )
            .unwrap();

        // Verify access token
        let claims = manager
            .verify_token(pair.access_token.revealed(), &database)
            .await
            .unwrap();
        assert_eq!(claims.sub, "user-123");
        assert_eq!(claims.aud, "my-app");
        assert!(claims.is_access_token());
    }

    #[tokio::test]
    async fn test_token_refresh() {
        let (config, database) = setup_test_keys().await;
        let manager = TokenManager::new(&config, &database).await.unwrap();

        let pair = manager
            .generate_token_pair(
                "user-123".to_string(),
                "my-app".to_string(),
                Some("openid".parse().unwrap()),
            )
            .unwrap();

        // Refresh using refresh token
        //
        let refresh_token = pair.refresh_token.clone().unwrap();
        let new_pair = manager
            .refresh_access_token(refresh_token.revealed(), &database)
            .await
            .unwrap();

        assert!(!new_pair.access_token.revealed().is_empty());
        assert_ne!(
            new_pair.access_token.revealed(),
            pair.access_token.revealed()
        );

        // Verify new access token
        let claims = manager
            .verify_token(new_pair.access_token.revealed(), &database)
            .await
            .unwrap();
        assert_eq!(claims.sub, "user-123");
    }

    #[tokio::test]
    async fn test_invalid_token() {
        let (config, database) = setup_test_keys().await;
        let manager = TokenManager::new(&config, &database).await.unwrap();

        let result = manager.verify_token("invalid.token.here", &database).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_token_revocation() {
        let (config, database) = setup_test_keys().await;
        let manager = TokenManager::new(&config, &database).await.unwrap();

        let pair = manager
            .generate_token_pair(
                "user-123".to_string(),
                "my-app".to_string(),
                Some("openid".parse().unwrap()),
            )
            .unwrap();

        // Token should be valid initially
        let claims = manager
            .verify_token(pair.access_token.revealed(), &database)
            .await
            .unwrap();
        assert_eq!(claims.sub, "user-123");

        // Revoke the token
        manager
            .revoke_token(&database, TokenId::new(claims.jti))
            .await
            .unwrap();

        // Token should now be invalid
        let result = manager
            .verify_token(pair.access_token.revealed(), &database)
            .await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("revoked"));

        // Check revocation status directly
        let is_revoked = manager
            .is_token_revoked(&database, TokenId::new(claims.jti))
            .await
            .unwrap();
        assert!(is_revoked);
    }
}

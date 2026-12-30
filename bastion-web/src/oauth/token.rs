//! Token generation and validation using JWT
use crate::models::{AccountId, TokenId};
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use jaws::key::{Identified, PublicWebKey};
use jaws::{SignatureBytes, Token};
use jiff::Timestamp;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::clock::Clock;
use crate::db::Database;
use crate::db::repos::Rotation;
use crate::error::{OAuthError, Result};
use crate::keyring::KeyRing;
use crate::lifetime::MAX_TOKEN_LIFETIME;
use crate::log_fields;

use oath_types::ScopeSet;
use oath_types::token::{
    AccessToken, IdentityClaims, OAuthClaims, OAuthErrorCode, RefreshToken, TokenClaims,
    TokenIdentifier, TokenKind, TokenProperties, TokenSet,
};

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

/// The claims of an ID token: the identity, and the `token_type` which tells an ID token from
/// an access token. The userinfo response carries the identity alone, so the `token_type` is
/// added here and not to [`IdentityClaims`].
#[derive(serde::Serialize)]
struct IdTokenClaims {
    #[serde(flatten)]
    identity: IdentityClaims,
    token_type: TokenKind,
}

/// What a token gives access to.
#[derive(Debug, Clone, Default)]
pub struct Access {
    /// The scopes.
    pub scope: Option<ScopeSet>,
    /// The resource servers (RFC 8707), or none for the client itself.
    pub resources: Vec<String>,
}

/// The form for logs: `scope="openid email" resources="https://api.example.com"`, leaving
/// out what is empty.
impl fmt::Display for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scope = self.scope.as_ref().map(ScopeSet::to_string);
        log_fields::write(
            f,
            &[
                ("scope", scope.unwrap_or_default()),
                ("resources", self.resources.join(" ")),
            ],
        )
    }
}

fn join_ids(ids: &[TokenId]) -> String {
    let ids: Vec<String> = ids.iter().map(TokenId::to_string).collect();
    ids.join(" ")
}

/// A signed pair, with the claims by which to record it.
struct SignedPair {
    tokens: TokenSet,
    access: TokenClaims<OAuthClaims>,
    refresh: TokenClaims<OAuthClaims>,
}

impl SignedPair {
    fn claims(&self) -> [&TokenClaims<OAuthClaims>; 2] {
        [&self.access, &self.refresh]
    }
}

/// What a token says it is from, and how long each kind of token lasts.
#[derive(Debug, Clone)]
pub struct TokenSettings {
    /// The `iss` of every token.
    pub issuer: String,
    /// How long an access token lasts.
    pub access_token_ttl: Duration,
    /// How long a refresh token lasts.
    pub refresh_token_ttl: Duration,
    /// How long an ID token lasts.
    pub id_token_ttl: Duration,
    /// How long any other token lasts.
    pub grant_token_ttl: Duration,
}

/// Manages JWT token generation and validation
#[derive(Debug)]
pub struct TokenManager {
    properties: TokenPropertySet,
    keys: Arc<KeyRing>,
    /// Decides when tokens are issued and when they have expired.
    clock: Clock,
}

impl TokenManager {
    /// Create a new token manager
    pub async fn new(settings: &TokenSettings, database: &Database) -> Result<Self> {
        Ok(Self::with_keys(
            settings,
            KeyRing::load(database).await?,
            database.clock().clone(),
        ))
    }

    /// Create a token manager which signs with `keys`, and follows their rotation.
    pub fn with_keys(settings: &TokenSettings, keys: Arc<KeyRing>, clock: Clock) -> Self {
        let mut properties = TokenPropertySet::new(settings.issuer.clone());
        properties.set(TokenKind::AccessToken, settings.access_token_ttl);
        properties.set(TokenKind::RefreshToken, settings.refresh_token_ttl);
        properties.set(TokenKind::IdToken, settings.id_token_ttl);
        properties.set(TokenKind::Generic, settings.grant_token_ttl);

        Self {
            properties,
            keys,
            clock,
        }
    }

    /// The `iss` of the tokens Bastion signs.
    pub fn issuer(&self) -> &str {
        &self.properties.issuer
    }

    /// Issue an access and refresh token pair, as a new grant.
    #[tracing::instrument(skip_all, fields(client_id = %client_id, scope = scope.as_ref().map(tracing::field::display)))]
    pub async fn generate_token_pair(
        &self,
        db: &Database,
        sub: String,
        client_id: String,
        scope: Option<ScopeSet>,
    ) -> Result<TokenSet> {
        let access = Access {
            scope,
            resources: Vec::new(),
        };
        let pair = self.sign_pair(sub, client_id, access.clone(), access)?;
        db.tokens().record(&pair.claims()).await?;
        Ok(pair.tokens)
    }

    /// Issue a token pair for a client to act for `account`, or `None` if the
    /// account does not (or does no longer) authorize the client.
    ///
    /// The access token is for the `resources` of `access` (RFC 8707) if there are any, and
    /// for the client if not. The refresh token stands for all of `granted`, of which `access`
    /// may be a part. The caller has checked that the client may have both.
    #[tracing::instrument(skip_all, fields(client_id = %client_id, access = %access, granted = %granted))]
    pub async fn generate_authorized_token_pair(
        &self,
        db: &Database,
        account: AccountId,
        client_id: String,
        access: Access,
        granted: Access,
    ) -> Result<Option<TokenSet>> {
        let pair = self.sign_pair(account.to_string(), client_id.clone(), access, granted)?;
        let authorized = db
            .tokens()
            .record_authorized(account, &client_id, &pair.claims())
            .await?;
        Ok(authorized.then_some(pair.tokens))
    }

    /// Exchange the refresh token `spent` for a new pair in the same grant.
    ///
    /// The new access token is for `access`. The new refresh token is for `granted`, which is
    /// what `spent` stood for (RFC 6749 section 6), so asking for less access once does not
    /// give up the rest.
    ///
    /// The caller has verified the signature and claims of `spent`, and that the
    /// client presenting it may. A spent token which is presented again ends the
    /// whole grant, and is refused with `invalid_grant`.
    #[tracing::instrument(skip_all, fields(spent = %spent, client_id = %client_id, access = %access, granted = %granted))]
    pub async fn rotate_token_pair(
        &self,
        db: &Database,
        spent: TokenId,
        sub: String,
        client_id: String,
        access: Access,
        granted: Access,
    ) -> Result<TokenSet> {
        let pair = self.sign_pair(sub, client_id, access, granted)?;
        match db.tokens().rotate(spent, &pair.claims()).await? {
            Rotation::Rotated => return Ok(pair.tokens),
            Rotation::Reused => {
                tracing::warn!(jti = %spent, "Spent refresh token presented; grant revoked");
            }
            Rotation::Unknown => {
                tracing::debug!(jti = %spent, "Refresh token was never recorded");
            }
        }
        Err(OAuthError::builder(OAuthErrorCode::InvalidGrant)
            .context("refresh token is not valid")
            .build()
            .into())
    }

    /// Sign these access token claims and record the token, without which it is not accepted.
    pub async fn issue<C>(&self, db: &Database, claims: TokenClaims<C>) -> Result<String>
    where
        C: serde::Serialize + Clone,
        TokenClaims<C>: Into<TokenClaims<OAuthClaims>>,
    {
        let token = self.sign_claims(TokenKind::AccessToken, claims.clone())?;
        db.tokens().record(&[&claims.into()]).await?;
        Ok(token)
    }

    /// Sign an access token for `access` and a refresh token for `granted`, which are yet to
    /// be recorded.
    fn sign_pair(
        &self,
        sub: String,
        client_id: String,
        access: Access,
        granted: Access,
    ) -> Result<SignedPair> {
        tracing::info!(sub = %sub, client_id = %client_id, "Generating token pair");

        // Create access token claims. Only the access token is for the resources: the
        // refresh token is for Bastion's client, and remembers where its access tokens go.
        let access_claims = OAuthClaims::access_token(sub.clone(), client_id.clone(), access.scope)
            .for_resources(access.resources);

        // Create refresh token claims
        let refresh_claims =
            OAuthClaims::refresh_token(sub, client_id, granted.scope, access_claims.jti)
                .remembering_resources(granted.resources);

        // Sign tokens
        let now = self.clock.now();
        let access_claims = self.prepare_claims_at(TokenKind::AccessToken, access_claims, now);
        let refresh_claims = self.prepare_claims_at(TokenKind::RefreshToken, refresh_claims, now);

        let access_token = self.sign_claims(TokenKind::AccessToken, access_claims.clone())?;
        let refresh_token = self.sign_claims(TokenKind::RefreshToken, refresh_claims.clone())?;

        Ok(SignedPair {
            tokens: TokenSet::new(
                AccessToken::new(access_token, Some(access_claims.exp)),
                Some(RefreshToken::new(refresh_token)),
                None,
                None,
            ),
            access: access_claims,
            refresh: refresh_claims,
        })
    }

    /// Generate a signed OpenID Connect ID token.
    #[tracing::instrument(skip_all, fields(client_id = %claims.aud))]
    pub fn generate_id_token(&self, claims: IdentityClaims) -> Result<String> {
        let claims = IdTokenClaims {
            identity: claims,
            token_type: TokenKind::IdToken,
        };
        self.sign_token(TokenKind::IdToken, claims)
    }

    /// Sign a set of claims as a compact JWT using RS256.
    pub fn sign_token<C: serde::Serialize>(&self, kind: TokenKind, claims: C) -> Result<String> {
        let claims = self.prepare_claims(kind.clone(), claims);
        self.sign_claims(kind, claims)
    }

    /// Sign claims which are already complete, as a compact JWT using the current signing key.
    ///
    /// The header's type is `at+jwt` for an access token, as RFC 9068 section 2.1 asks, and
    /// `JWT` for any other kind.
    pub fn sign_claims<C: serde::Serialize>(
        &self,
        kind: TokenKind,
        claims: TokenClaims<C>,
    ) -> Result<String> {
        let typ = match kind {
            TokenKind::AccessToken => "at+jwt",
            TokenKind::RefreshToken | TokenKind::IdToken | TokenKind::Generic => "JWT",
        };
        let mut token = Token::compact((), claims);
        *token.header_mut().r#type() = Some(typ.to_string());
        let signing_key = self.keys.signing();
        *token.header_mut().key_id() = signing_key.id.clone();

        let signed = token
            .sign::<_, SignatureBytes>(&signing_key.key)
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

    /// Claims issued at `at`, with the lifetime configured for `kind`.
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
        TokenClaims::new_at(self.clock.now(), claims, &properties)
    }

    /// Claims issued now, with the lifetime configured for `kind`.
    pub fn prepare_claims<C>(&self, kind: TokenKind, claims: C) -> TokenClaims<C> {
        let properties = self.properties.get(kind);
        TokenClaims::new_at(self.clock.now(), claims, &properties)
    }

    /// Verify and decode a token which Bastion issued and has not revoked
    #[tracing::instrument(skip_all)]
    pub async fn verify_token<C>(&self, token_str: &str, db: &Database) -> Result<TokenClaims<C>>
    where
        C: DeserializeOwned + Clone + Send + 'static,
        C: TokenIdentifier<TokenId = Uuid>,
    {
        let claims: TokenClaims<C> = self.decode_token(token_str)?;

        // Check that the token was recorded, and has not been revoked since
        if !db
            .tokens()
            .is_active(TokenId::new(claims.token_id()))
            .await?
        {
            return Err(OAuthError::builder(OAuthErrorCode::JwtError)
                .context("token has been revoked or was never issued")
                .build()
                .into());
        }

        Ok(claims)
    }

    /// Verify a token's signature, lifetime and issuer, and decode it.
    ///
    /// This does not say that the token is still good: use
    /// [`verify_token`](Self::verify_token) to accept one.
    pub fn decode_token<C>(&self, token_str: &str) -> Result<TokenClaims<C>>
    where
        C: DeserializeOwned + Clone + Send + 'static,
    {
        tracing::debug!("Verifying token");

        // Parse token
        let token: Token<TokenClaims<C>, jaws::token::Unverified<()>, jaws::token::Compact> =
            token_str.parse().map_err(|e| {
                OAuthError::builder(OAuthErrorCode::JwtError)
                    .context("parsing token")
                    .source(e)
                    .build()
            })?;

        // Verify signature, with the key the token names: a token signed before a
        // rotation names a key which is not the current one.
        let kid = token.header().key_id().ok_or_else(|| {
            OAuthError::builder(OAuthErrorCode::JwtError)
                .context("token names no key")
                .build()
        })?;
        let verifying_key = self.keys.find(kid).ok_or_else(|| {
            OAuthError::builder(OAuthErrorCode::JwtError)
                .context("token names an unknown key")
                .build()
        })?;
        let verified = token
            .verify::<_, jaws::algorithms::SignatureBytes>(&verifying_key.key)
            .map_err(|e| {
                OAuthError::builder(OAuthErrorCode::JwtError)
                    .context("verifying token signature")
                    .source(e.kind)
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
        if claims.is_expired_at(self.clock.now()) {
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

        Ok(claims)
    }

    /// Revoke a token by its JTI
    #[tracing::instrument(skip_all, fields(jti = %jti))]
    pub async fn revoke_token(&self, db: &Database, jti: TokenId) -> Result<()> {
        self.revoke_tokens(db, &[jti]).await
    }

    /// Revoke several tokens by their JTI
    #[tracing::instrument(skip_all, fields(jtis = %join_ids(jtis)))]
    pub async fn revoke_tokens(&self, db: &Database, jtis: &[TokenId]) -> Result<()> {
        tracing::debug!(jtis = %join_ids(jtis), "Revoking tokens");
        db.tokens().revoke(jtis).await?;
        tracing::info!(jtis = %join_ids(jtis), "Tokens revoked successfully");
        Ok(())
    }

    /// Revoke a token along with every other token of its grant
    #[tracing::instrument(skip_all, fields(jti = %jti))]
    pub async fn revoke_grant(&self, db: &Database, jti: TokenId) -> Result<()> {
        tracing::info!(%jti, "Revoking the grant of a token");
        Ok(db.tokens().revoke_grant_of(jti).await?)
    }

    /// The JSON Web Keys which verify the tokens this manager signs.
    ///
    /// These are the previous, current and next keys, with the current one first.
    pub fn get_jwks(&self) -> Vec<Identified<PublicWebKey>> {
        self.keys.jwks()
    }
}

#[cfg(test)]
mod tests {
    fn settings() -> TokenSettings {
        TokenSettings {
            issuer: "http://localhost:3000".into(),
            access_token_ttl: Duration::from_secs(12 * 60 * 60),
            refresh_token_ttl: Duration::from_secs(14 * 24 * 60 * 60),
            id_token_ttl: Duration::from_secs(60 * 60),
            grant_token_ttl: Duration::from_secs(60 * 60),
        }
    }

    use crate::db::JWT_PRIVATE_KEY;
    use crate::models::keys::PEMKey;

    use super::*;
    use base64::Engine;
    use jaws::crypto::pkcs8::{self, EncodePrivateKey as _};
    use jaws::crypto::rsa::PrivateKey;
    use rand::rand_core::UnwrapErr;
    use rand::rngs::SysRng;

    async fn setup_test_keys() -> (TokenSettings, Database) {
        let config = settings();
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

        let error = TokenManager::new(&settings(), &database).await.unwrap_err();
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
                &database,
                "user-123".to_string(),
                "my-app".to_string(),
                Some("openid".parse().unwrap()),
            )
            .await
            .unwrap();

        assert!(!pair.access_token.revealed().is_empty());
        assert!(!pair.refresh_token.clone().unwrap().revealed().is_empty());
    }

    #[tokio::test]
    async fn a_refresh_token_lasts_as_long_as_configured() {
        let (config, database) = setup_test_keys().await;
        let manager = TokenManager::new(&config, &database).await.unwrap();

        let pair = manager
            .generate_token_pair(&database, "user-123".into(), "my-app".into(), None)
            .await
            .unwrap();
        let claims: TokenClaims<OAuthClaims> = manager
            .decode_token(pair.refresh_token.unwrap().revealed())
            .unwrap();

        assert_eq!(config.refresh_token_ttl, Duration::from_hours(24 * 14));
        assert_eq!(
            claims.exp.duration_since(claims.iat).unsigned_abs(),
            config.refresh_token_ttl
        );
    }

    #[tokio::test]
    async fn test_id_token_generation() {
        let (config, database) = setup_test_keys().await;
        let manager = TokenManager::new(&config, &database).await.unwrap();

        let id_token = manager
            .generate_id_token(IdentityClaims {
                sub: "11111111-1111-1111-1111-111111111111".to_string(),
                aud: "my-app".to_string().into(),
                nonce: Some("nonce-xyz".to_string()),
                email: Some("test@example.com".to_string()),
                email_verified: Some(true),
                ..Default::default()
            })
            .unwrap();

        // Decode the JWT payload (middle segment) without verifying the signature
        let payload_b64 = id_token.split('.').nth(1).unwrap();
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .unwrap();
        let claims: serde_json::Value = serde_json::from_slice(&payload).unwrap();

        assert_eq!(claims["sub"], "11111111-1111-1111-1111-111111111111");
        assert_eq!(claims["aud"], "my-app");
        assert_eq!(claims["iss"], config.issuer);
        assert_eq!(claims["nonce"], "nonce-xyz");
        assert_eq!(claims["email"], "test@example.com");
        assert_eq!(claims["email_verified"], true);
        assert_eq!(
            claims["token_type"],
            "urn:ietf:params:oauth:token-type:id_token"
        );
        // auth_time was omitted, so it must not be serialized
        assert!(claims.get("auth_time").is_none());
        assert!(claims.get("name").is_none());
    }

    /// The header of a compact JWT, read without verifying anything.
    fn header_of(token: &str) -> serde_json::Value {
        let header = token.split('.').next().unwrap();
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(header)
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn each_kind_of_token_says_its_type_in_the_header() {
        let (config, database) = setup_test_keys().await;
        let manager = TokenManager::new(&config, &database).await.unwrap();

        let pair = manager
            .generate_token_pair(
                &database,
                "user-123".to_string(),
                "my-app".to_string(),
                Some("openid".parse().unwrap()),
            )
            .await
            .unwrap();
        let refresh = pair.refresh_token.clone().unwrap();
        let id_token = manager
            .generate_id_token(IdentityClaims {
                sub: "user-123".to_string(),
                aud: "my-app".to_string().into(),
                ..Default::default()
            })
            .unwrap();

        // An access token is an `at+jwt` (RFC 9068 section 2.1). Nothing else is.
        assert_eq!(header_of(pair.access_token.revealed())["typ"], "at+jwt");
        assert_eq!(header_of(refresh.revealed())["typ"], "JWT");
        assert_eq!(header_of(&id_token)["typ"], "JWT");
    }

    #[tokio::test]
    async fn test_token_verification() {
        let (config, database) = setup_test_keys().await;
        let manager = TokenManager::new(&config, &database).await.unwrap();

        let pair = manager
            .generate_token_pair(
                &database,
                "user-123".to_string(),
                "my-app".to_string(),
                Some("openid".parse().unwrap()),
            )
            .await
            .unwrap();

        // Verify access token
        let claims: TokenClaims<OAuthClaims> = manager
            .verify_token(pair.access_token.revealed(), &database)
            .await
            .unwrap();
        assert_eq!(claims.sub, "user-123");
        assert_eq!(claims.aud, "my-app");
        assert!(claims.is_access_token());
    }

    #[tokio::test]
    async fn a_signed_token_which_was_never_recorded_is_refused() {
        let (config, database) = setup_test_keys().await;
        let manager = TokenManager::new(&config, &database).await.unwrap();

        let claims = OAuthClaims::access_token("user-123".into(), "my-app".into(), None);
        let token = manager.sign_token(TokenKind::AccessToken, claims).unwrap();

        assert!(
            manager.decode_token::<OAuthClaims>(&token).is_ok(),
            "decode_token should succeed"
        );
        assert!(
            manager
                .verify_token::<OAuthClaims>(&token, &database)
                .await
                .is_err(),
            "verify_token should fail"
        );
    }

    #[tokio::test]
    async fn test_invalid_token() {
        let (config, database) = setup_test_keys().await;
        let manager = TokenManager::new(&config, &database).await.unwrap();

        let result = manager
            .verify_token::<OAuthClaims>("invalid.token.here", &database)
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_token_revocation() {
        let (config, database) = setup_test_keys().await;
        let manager = TokenManager::new(&config, &database).await.unwrap();

        let pair = manager
            .generate_token_pair(
                &database,
                "user-123".to_string(),
                "my-app".to_string(),
                Some("openid".parse().unwrap()),
            )
            .await
            .unwrap();

        // Token should be valid initially
        let claims: TokenClaims<OAuthClaims> = manager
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
            .verify_token::<OAuthClaims>(pair.access_token.revealed(), &database)
            .await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("revoked"));

        // Check revocation status directly
        let is_active = database
            .tokens()
            .is_active(TokenId::new(claims.jti))
            .await
            .unwrap();
        assert!(!is_active);
    }

    #[tokio::test]
    async fn tokens_signed_before_a_rotation_still_verify_until_their_key_is_dropped() {
        use crate::config::KeysConfig;

        let config = settings();
        let database = Database::in_memory().await.unwrap();
        database.migrate().await.unwrap();
        let keys = KeysConfig {
            bits: 1024,
            rotation_interval: Duration::from_millis(5),
            ..KeysConfig::default()
        };
        crate::keystore::ensure_keys(&keys, &database)
            .await
            .unwrap();

        let ring = KeyRing::load(&database).await.unwrap();
        let manager = TokenManager::with_keys(&config, ring.clone(), database.clock().clone());
        let claims = OAuthClaims::access_token("user-123".into(), "my-app".into(), None);
        let token = manager.sign_token(TokenKind::AccessToken, claims).unwrap();

        // One rotation leaves the key which signed the token as the previous key.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            crate::keyring::rotate_if_due(&database, &ring, &keys)
                .await
                .unwrap()
        );
        manager.decode_token::<OAuthClaims>(&token).unwrap();

        // A second drops that key.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            crate::keyring::rotate_if_due(&database, &ring, &keys)
                .await
                .unwrap()
        );
        manager.decode_token::<OAuthClaims>(&token).unwrap_err();
    }
}

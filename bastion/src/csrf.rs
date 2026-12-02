use std::sync::Arc;
use std::time::Duration;

use axum::extract::FromRequestParts;
use http::request::Parts;
use jaws::Token;
use jaws::crypto::rsa;
use jaws::crypto::sha2;
use jiff::Timestamp;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::{PrivateKey, PublicKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::clock::Clock;
use crate::config::Config;
use crate::db::Database;
use crate::db::entities::JWT_PRIVATE_KEY;
use crate::error::{Error, Result};
use crate::server::AppState;

/// JWT token claims
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CSRFClaims {
    /// Expiration time (Unix timestamp)
    #[serde(with = "jaws::claims::jiff_jwt_serde")]
    pub exp: Timestamp,

    /// Issued at (Unix timestamp)
    #[serde(with = "jaws::claims::jiff_jwt_serde")]
    pub iat: Timestamp,

    /// Token ID
    pub jti: Uuid,

    /// Token type
    #[serde(rename = "token_type")]
    pub token_type: TokenType,
}

impl CSRFClaims {
    pub fn new(ttl: Duration, now: Timestamp) -> Self {
        Self {
            exp: (now + ttl),
            iat: now,
            jti: Uuid::new_v4(),
            token_type: TokenType::Csrf,
        }
    }

    /// Check if token is expired
    pub fn is_expired(&self, now: Timestamp) -> bool {
        now >= self.exp
    }
}

/// Type of csrf token
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TokenType {
    Csrf,
}

#[derive(Debug, Clone)]
pub struct CsrfManager {
    token_ttl: Duration,
    signing_key: Arc<SigningKey<sha2::Sha256>>,
    verifying_key: Arc<rsa::pkcs1v15::VerifyingKey<sha2::Sha256>>,
    clock: Clock,
}

impl CsrfManager {
    /// Create a new CSRF token manager
    pub async fn new(config: &Config, database: &Database) -> Result<Self> {
        // Load private key
        let private_pem = database.keys().get(JWT_PRIVATE_KEY).await?.ok_or_else(|| {
            Error::config("Private key not found. Run 'bastion keys generate' first.")
        })?;

        let private_key = PrivateKey::from_pkcs8_pem(&private_pem.pem)
            .map_err(|e| Error::config(format!("Failed to parse private key: {}", e)))?;

        let public_key: PublicKey = private_key.to_public_key();

        // Create signing and verifying keys
        let signing_key = SigningKey::<sha2::Sha256>::new(private_key);
        let verifying_key = rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(public_key);

        tracing::debug!(ttl=?config.server.csrf_ttl, "new csrf token manager");
        Ok(Self {
            token_ttl: config.server.csrf_ttl,
            signing_key: Arc::new(signing_key),
            verifying_key: Arc::new(verifying_key),
            clock: database.clock().clone(),
        })
    }

    pub fn generate_token(&self) -> String {
        let claims = CSRFClaims::new(self.token_ttl, self.clock.now());
        let token = Token::compact((), claims);
        let signed = token
            .sign::<_, rsa::pkcs1v15::Signature>(&*self.signing_key)
            .expect("error signing csrf token");

        signed.rendered().expect("error rendering csrf token")
    }

    #[tracing::instrument(skip(self, token_str))]
    pub fn verify_token(&self, token_str: &str) -> Result<()> {
        // Parse token
        let token: Token<CSRFClaims, jaws::token::Unverified<()>, jaws::token::Compact> =
            token_str.parse().map_err(|error| {
                tracing::debug!(%error, %token_str, "csrf token parse error");
                Error::csrf("error parsing csrf token")
            })?;

        // Verify signature
        let verified = token
            .verify::<_, jaws::algorithms::SignatureBytes>(&*self.verifying_key)
            .map_err(|error| {
                tracing::debug!(%error, "csrf token verify error");
                Error::csrf("error verifying csrf token")
            })?;

        // Extract claims
        let claims = verified
            .payload()
            .ok_or_else(|| Error::csrf("error extracting token payload"))?
            .clone();

        // Check expiration
        if claims.is_expired(self.clock.now()) {
            return Err(Error::csrf("csrf has expired"));
        }

        Ok(())
    }
}

pub struct CsrfToken {
    manager: Arc<CsrfManager>,
}

impl CsrfToken {
    pub fn generate(&self) -> String {
        self.manager.generate_token()
    }

    pub fn verify(&self, token: &str) -> Result<(), Error> {
        self.manager.verify_token(token)
    }
}

impl FromRequestParts<AppState> for CsrfToken {
    type Rejection = std::convert::Infallible;

    fn from_request_parts(
        _: &mut Parts,
        state: &AppState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> {
        std::future::ready(Ok(CsrfToken {
            manager: Arc::new(state.csrf_manager.clone()),
        }))
    }
}

const CSRF_HEADER_NAME: http::HeaderName = http::HeaderName::from_static("x-csrf-token");

#[derive(Debug)]
pub struct CsrfHeader {
    _private: (),
}

impl FromRequestParts<AppState> for CsrfHeader {
    type Rejection = Error;

    fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> {
        let token = parts
            .headers
            .remove(CSRF_HEADER_NAME)
            .and_then(|value| value.to_str().map(|s| s.to_string()).ok());

        std::future::ready(match token {
            Some(token) => state
                .csrf_manager
                .verify_token(&token)
                .map(|_| CsrfHeader { _private: () }),
            None => Err(Error::csrf("csrf token not found")),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::testing::TestApp;

    #[tokio::test]
    async fn a_token_expires_when_the_clock_passes_its_life() {
        let app = TestApp::spawn().await;
        let token = app.csrf();
        app.state.csrf_manager.verify_token(&token).unwrap();

        app.state.db.clock().advance(Duration::from_hours(24 * 365));

        assert!(app.state.csrf_manager.verify_token(&token).is_err());
    }
}

use axum::extract::FromRef;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::FromRequestParts;
use http::request::Parts;
use jaws::SignatureBytes;
use jaws::Token;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::clock::Clock;
use crate::config::Config;
use crate::error::{Error, Result};
use crate::keyring::KeyRing;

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
    keys: Arc<KeyRing>,
    clock: Clock,
}

impl CsrfManager {
    /// Create a CSRF token manager which signs with the current signing key.
    pub fn new(config: &Config, keys: Arc<KeyRing>, clock: Clock) -> Self {
        tracing::debug!(ttl=?config.server.csrf_ttl, "new csrf token manager");
        Self {
            token_ttl: config.server.csrf_ttl,
            keys,
            clock,
        }
    }

    pub fn generate_token(&self) -> String {
        let claims = CSRFClaims::new(self.token_ttl, self.clock.now());
        let signing_key = self.keys.signing();
        let mut token = Token::compact((), claims);
        *token.header_mut().key_id() = signing_key.id.clone();
        let signed = token
            .sign::<_, SignatureBytes>(&signing_key.key)
            .expect("error signing csrf token");

        signed.rendered().expect("error rendering csrf token")
    }

    #[tracing::instrument(skip_all)]
    pub fn verify_token(&self, token_str: &str) -> Result<()> {
        // Parse token
        let token: Token<CSRFClaims, jaws::token::Unverified<()>, jaws::token::Compact> =
            token_str.parse().map_err(|error| {
                tracing::debug!(%error, "csrf token parse error");
                Error::csrf("error parsing csrf token")
            })?;

        // A token names the key which signed it. A token made before keys carried
        // names, and still live, names none, and is checked against each key.
        let candidates = match token.header().key_id() {
            Some(kid) => self.keys.find(kid).into_iter().collect(),
            None => self.keys.verifying(),
        };

        // Verify signature
        let verified = candidates
            .iter()
            .find_map(|key| {
                let token = token_str.parse().ok()?;
                let token: Token<CSRFClaims, jaws::token::Unverified<()>, jaws::token::Compact> =
                    token;
                token.verify::<_, SignatureBytes>(&key.key).ok()
            })
            .ok_or_else(|| {
                tracing::debug!("csrf token verify error");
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

impl<St> FromRequestParts<St> for CsrfToken
where
    CsrfManager: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    fn from_request_parts(
        _: &mut Parts,
        state: &St,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> {
        std::future::ready(Ok(CsrfToken {
            manager: Arc::new(CsrfManager::from_ref(state)),
        }))
    }
}

const CSRF_HEADER_NAME: http::HeaderName = http::HeaderName::from_static("x-csrf-token");

#[derive(Debug)]
pub struct CsrfHeader {
    _private: (),
}

impl<St> FromRequestParts<St> for CsrfHeader
where
    CsrfManager: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = Error;

    fn from_request_parts(
        parts: &mut Parts,
        state: &St,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> {
        let token = parts
            .headers
            .remove(CSRF_HEADER_NAME)
            .and_then(|value| value.to_str().map(|s| s.to_string()).ok());

        std::future::ready(match token {
            Some(token) => CsrfManager::from_ref(state)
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

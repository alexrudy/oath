//! Client-specific OAuth2 token types
//!
//! The types here treat the tokens as opaque strings, with the expiry
//! resolved into an absolute `expires_at` timestamp.
//!
//! - [`AccessToken`] is the live credential that implements
//!   [`api_client::Authentication`]. It carries an optional expiry so the
//!   higher-level client can decide whether to refresh before sending.
//! - [`RefreshToken`](oath_types::token::RefreshToken) is a separate newtype to avoid mixing access and
//!   refresh tokens in signatures.
//! - [`TokenSet`](oath_types::token::TokenSet) is the convenience bundle produced from a `TokenResponse`,
//!   with the relative `expires_in` resolved into an absolute `expires_at`.

use std::time::Duration;

use api_client::Authentication;
use http::HeaderValue;

use jiff::Timestamp;
use oath_types::token::AccessToken;

/// Seconds subtracted from a token's stated expiry to account for clock
/// drift between client and server. Matches the offset used by
/// `services/octocat`.
pub const CLOCK_DRIFT_OFFSET: Duration = Duration::from_secs(60);

/// Unit-type wrapper for [`AccessToken`] that implements [`Authentication`].
#[derive(Debug, Clone)]
pub struct AccessTokenAuth(pub AccessToken);

impl AccessTokenAuth {
    /// Check if the token response indicated that this token should
    /// be expired now. Does not include clock drift, and the response
    /// was not recieved and sent instantenously, so this is best-effort.
    pub fn is_expired(&self) -> bool {
        self.0.is_expired(Timestamp::now())
    }
}

impl Authentication for AccessTokenAuth {
    fn authenticate<B>(&self, mut req: http::Request<B>) -> http::Request<B> {
        if req.headers().contains_key(http::header::AUTHORIZATION) {
            tracing::warn!("{} header already set", http::header::AUTHORIZATION);
            return req;
        }
        let value: HeaderValue = self
            .0
            .bearer()
            .expect("bearer token is a valid HTTP header value");
        req.headers_mut().append(http::header::AUTHORIZATION, value);
        req
    }
}

impl From<AccessToken> for AccessTokenAuth {
    fn from(token: AccessToken) -> Self {
        Self(token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_types::token::AccessToken;
    use secret::Secret;

    #[test]
    fn authentication_attaches_bearer_header() {
        let tok = AccessTokenAuth(AccessToken::new(Secret::from("my-token"), None));
        let req = http::Request::builder()
            .uri("https://example.com/")
            .body(())
            .unwrap();
        let req = tok.authenticate(req);
        let header = req.headers().get(http::header::AUTHORIZATION).unwrap();
        assert_eq!(header.to_str().unwrap(), "Bearer my-token");
        assert!(header.is_sensitive());
    }

    #[test]
    fn authentication_does_not_clobber_existing_header() {
        let tok = AccessTokenAuth(AccessToken::new(Secret::from("my-token"), None));
        let req = http::Request::builder()
            .uri("https://example.com/")
            .header(http::header::AUTHORIZATION, "Basic preset")
            .body(())
            .unwrap();
        let req = tok.authenticate(req);
        assert_eq!(
            req.headers().get(http::header::AUTHORIZATION).unwrap(),
            "Basic preset",
        );
    }
}

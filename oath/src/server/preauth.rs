//! The login in progress, which the browser carries in the pre-auth cookie.
//!
//! Anyone can request the login route, so a login which is stored on the server lets
//! strangers fill the session store. The browser keeps it instead. The cookie is encrypted
//! because it holds the PKCE verifier, which must not leak along with the code.

use cookie::{CookieJar, Key};
use http::{HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};

use crate::grant::PendingAuthorization;

use super::config::OAuth2RouterConfig;
use super::cookies::{build_cookie, request_cookies};
use super::error::ServerError;
use super::registry::ProviderId;

/// The longest `Set-Cookie` value which every browser keeps (RFC 6265 §6.1).
const MAX_COOKIE_LEN: usize = 4096;

/// A login which was sent to the provider and has not come back yet.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct PendingLogin {
    /// The provider the authorization request was sent to. The callback is only accepted on
    /// this provider's callback route.
    pub provider: ProviderId,
    /// What the code exchange needs: state, nonce, and PKCE verifier.
    pub pending: PendingAuthorization,
    /// Where to send the user after login.
    pub return_to: Option<String>,
    /// When the login is refused. The cookie's `Max-Age` binds only a browser which obeys it.
    expires_at: jiff::Timestamp,
}

impl PendingLogin {
    pub(crate) fn new(
        provider: ProviderId,
        pending: PendingAuthorization,
        return_to: Option<String>,
        config: &OAuth2RouterConfig,
    ) -> Self {
        Self {
            provider,
            pending,
            return_to,
            expires_at: jiff::Timestamp::now() + config.preauth_ttl,
        }
    }

    /// The `Set-Cookie` value which carries this login.
    ///
    /// A browser drops a cookie which is too long, and then the callback fails. If
    /// `return_to` makes the cookie too long, it is left out and the user goes to the login
    /// landing page.
    pub(crate) fn into_cookie(mut self, key: &Key, config: &OAuth2RouterConfig) -> HeaderValue {
        let mut cookie = self.encrypt(key, config);
        if cookie.len() > MAX_COOKIE_LEN && self.return_to.take().is_some() {
            tracing::debug!("return_to does not fit in the pre-auth cookie, dropping it");
            cookie = self.encrypt(key, config);
        }
        if cookie.len() > MAX_COOKIE_LEN {
            tracing::warn!(
                length = cookie.len(),
                "the pre-auth cookie is longer than browsers accept, so logins may fail"
            );
        }
        cookie
    }

    fn encrypt(&self, key: &Key, config: &OAuth2RouterConfig) -> HeaderValue {
        let name = &config.cookies.preauth;
        let value = serde_json::to_string(self).expect("a pending login is valid JSON");
        let mut jar = CookieJar::new();
        jar.private_mut(key)
            .add(build_cookie(name, value, config.preauth_ttl, config));
        let cookie = jar.get(name).expect("cookie just added").to_string();
        HeaderValue::from_str(&cookie).expect("encrypted cookie is a valid header value")
    }

    /// The login which the request's cookie carries.
    pub(crate) fn from_request(
        headers: &HeaderMap,
        key: &Key,
        config: &OAuth2RouterConfig,
    ) -> Result<Self, ServerError> {
        let cookie = request_cookies(headers)
            .private(key)
            .get(&config.cookies.preauth)
            .ok_or(ServerError::PreauthCookieMissing)?;
        let login: Self =
            serde_json::from_str(cookie.value()).map_err(|_| ServerError::PreauthMissing)?;
        if login.expires_at <= jiff::Timestamp::now() {
            return Err(ServerError::PreauthMissing);
        }
        Ok(login)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StateToken;
    use oath_pkce::PkceVerifier;

    fn login(return_to: Option<String>, config: &OAuth2RouterConfig) -> PendingLogin {
        let pending = PendingAuthorization {
            state: StateToken::generate(),
            nonce: None,
            verifier: PkceVerifier::generate(),
            redirect_uri: None,
            resources: Vec::new(),
        };
        PendingLogin::new(ProviderId::default(), pending, return_to, config)
    }

    /// The request a browser sends after it got `set_cookie`.
    fn request(set_cookie: &HeaderValue) -> HeaderMap {
        let pair = set_cookie.to_str().unwrap().split(';').next().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(http::header::COOKIE, pair.parse().unwrap());
        headers
    }

    #[test]
    fn only_the_key_which_made_the_cookie_opens_it() {
        let (key, config) = (Key::generate(), OAuth2RouterConfig::default());
        let login = login(Some("/profile".into()), &config);
        let state = login.pending.state.clone();
        let headers = request(&login.into_cookie(&key, &config));

        let read = PendingLogin::from_request(&headers, &key, &config).unwrap();
        assert_eq!(read.return_to.as_deref(), Some("/profile"));
        assert!(read.pending.state.verify(state.revealed()));

        let other = PendingLogin::from_request(&headers, &Key::generate(), &config);
        assert!(matches!(other, Err(ServerError::PreauthCookieMissing)));
    }

    #[test]
    fn the_cookie_does_not_show_the_login() {
        let (key, config) = (Key::generate(), OAuth2RouterConfig::default());
        let cookie = login(Some("/profile".into()), &config).into_cookie(&key, &config);
        let headers = request(&cookie);
        // A signed cookie is readable: anything after the signature is the plain value.
        let jar = request_cookies(&headers);
        let value = jar.get(&config.cookies.preauth).unwrap().value();
        assert!(!value.contains("verifier") && !value.contains("profile"));
    }

    #[test]
    fn a_return_to_which_does_not_fit_is_dropped() {
        let (key, config) = (Key::generate(), OAuth2RouterConfig::default());
        // The longest `return_to` which is accepted fits, unless JSON has to escape it.
        for (character, kept) in [("a", true), ("\"", false)] {
            let return_to = format!("/{}", character.repeat(2047));
            let cookie = login(Some(return_to), &config).into_cookie(&key, &config);
            assert!(cookie.len() <= MAX_COOKIE_LEN);
            let read = PendingLogin::from_request(&request(&cookie), &key, &config).unwrap();
            assert_eq!(read.return_to.is_some(), kept);
        }
    }
}

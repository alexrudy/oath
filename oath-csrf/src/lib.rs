//! Protection against cross-site request forgery, for apps which keep a session in a cookie.
//!
//! A browser sends cookies with requests that other sites make, so a request which changes
//! something must also show that one of our own pages made it. There are two checks, and a
//! signed-in request should pass both:
//!
//! * [`Origin::is_source_of`]: the request's `Origin` header is ours.
//! * [`CsrfKey::matches`]: the request carries the token of its session.
//!
//! A request without a session (a sign-in form, say) has no token to carry, so only the
//! origin check applies to it.
//!
//! Where the token travels (a header, a form field) is up to the app.
//!
//! ```
//! use oath_csrf::{CsrfKey, Origin};
//!
//! # fn main() -> Result<(), oath_csrf::InvalidOrigin> {
//! let key = CsrfKey::new(b"a secret of at least 32 bytes...", "myapp");
//! let origin: Origin = "https://app.example.com".parse()?;
//!
//! // Rendering a page for a session.
//! let token = key.token(b"session-id");
//!
//! // Handling what it sends back.
//! let mut headers = http::HeaderMap::new();
//! headers.insert(http::header::ORIGIN, http::HeaderValue::from_static("https://app.example.com"));
//! assert!(origin.is_source_of(&headers));
//! assert!(key.matches(b"session-id", &token));
//! # Ok(())
//! # }
//! ```

use std::fmt;
use std::str::FromStr;

use data_encoding::HEXLOWER_PERMISSIVE;
use hmac::{Hmac, KeyInit as _, Mac as _};
use http::{HeaderMap, Uri, header::ORIGIN};
use sha2::Sha256;

/// Makes and checks the CSRF token of a session.
///
/// A token is an HMAC of the session, so nothing is stored, and it is good for exactly as
/// long as the session is.
#[derive(Clone)]
pub struct CsrfKey {
    /// Keyed, and fed the app's label.
    mac: Hmac<Sha256>,
}

impl CsrfKey {
    /// Tokens made from the secret `key`, for the app named `app`.
    ///
    /// The name keeps the tokens apart from other uses of the same key.
    pub fn new(key: &[u8], app: &str) -> Self {
        let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes a key of any length");
        mac.update(app.as_bytes());
        mac.update(b" csrf\0");
        Self { mac }
    }

    fn mac(&self, session: &[u8]) -> Hmac<Sha256> {
        let mut mac = self.mac.clone();
        mac.update(session);
        mac
    }

    /// The token of `session`, which is whatever identifies one session: its id, say.
    pub fn token(&self, session: &[u8]) -> String {
        HEXLOWER_PERMISSIVE.encode(&self.mac(session).finalize().into_bytes())
    }

    /// Whether `sent` is the token of `session`, compared in constant time.
    pub fn matches(&self, session: &[u8], sent: &str) -> bool {
        HEXLOWER_PERMISSIVE
            .decode(sent.as_bytes())
            .is_ok_and(|sent| self.mac(session).verify_slice(&sent).is_ok())
    }
}

impl fmt::Debug for CsrfKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CsrfKey").finish_non_exhaustive()
    }
}

/// A string which is not an `http` or `https` address.
#[derive(Debug, thiserror::Error)]
#[error("{0:?} is not an http or https origin")]
pub struct InvalidOrigin(String);

/// The origin an app is served from, as a browser writes it in `Origin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin(String);

impl Origin {
    /// Whether the request's `Origin` header is this origin.
    ///
    /// A request without the header is refused. Browsers send it with every request which
    /// is not a `GET` or `HEAD`.
    pub fn is_source_of(&self, headers: &HeaderMap) -> bool {
        headers
            .get(ORIGIN)
            .is_some_and(|sent| sent.as_bytes().eq_ignore_ascii_case(self.0.as_bytes()))
    }

    /// The origin as text, such as `https://app.example.com`.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Parses the origin of an address. Any path is ignored.
impl FromStr for Origin {
    type Err = InvalidOrigin;

    fn from_str(address: &str) -> Result<Self, Self::Err> {
        let invalid = || InvalidOrigin(address.to_owned());
        let uri: Uri = address.parse().map_err(|_| invalid())?;
        let (scheme, default_port) = match uri.scheme_str() {
            Some("http") => ("http", 80),
            Some("https") => ("https", 443),
            _ => return Err(invalid()),
        };
        let authority = uri.authority().ok_or_else(invalid)?;
        if authority.as_str().contains('@') || authority.host().is_empty() {
            return Err(invalid());
        }
        let host = authority.host().to_ascii_lowercase();
        // A browser leaves out the scheme's own port.
        Ok(Self(match authority.port_u16() {
            Some(port) if port != default_port => format!("{scheme}://{host}:{port}"),
            _ => format!("{scheme}://{host}"),
        }))
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";

    #[test]
    fn a_token_belongs_to_one_session_app_and_key() {
        let key = CsrfKey::new(KEY, "app");
        let token = key.token(b"one");

        assert!(key.matches(b"one", &token));
        assert!(!key.matches(b"two", &token));
        assert!(!CsrfKey::new(KEY, "other").matches(b"one", &token));
        assert!(!CsrfKey::new(b"another key", "app").matches(b"one", &token));
        for wrong in ["", "zz", &token[2..]] {
            assert!(!key.matches(b"one", wrong), "{wrong:?}");
        }
    }

    #[test]
    fn origins_are_written_as_browsers_write_them() {
        for (address, origin) in [
            ("https://App.Example.com/", "https://app.example.com"),
            (
                "https://app.example.com:443/path",
                "https://app.example.com",
            ),
            ("http://localhost:80", "http://localhost"),
            ("http://localhost:3000", "http://localhost:3000"),
            ("http://[::1]:3000", "http://[::1]:3000"),
        ] {
            assert_eq!(address.parse::<Origin>().unwrap().as_str(), origin);
        }
        for bad in ["", "app.example.com", "ftp://x", "https://user@x", "/path"] {
            assert!(bad.parse::<Origin>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn only_our_own_origin_is_accepted() {
        let origin: Origin = "https://app.example.com".parse().unwrap();
        let sent = |value: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert(ORIGIN, HeaderValue::from_static(value));
            origin.is_source_of(&headers)
        };

        assert!(sent("https://app.example.com"));
        for other in [
            "http://app.example.com",
            "https://evil.example.com",
            "https://app.example.com:8443",
            "null",
        ] {
            assert!(!sent(other), "{other}");
        }
        assert!(!origin.is_source_of(&HeaderMap::new()));
    }
}

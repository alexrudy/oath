//! CSRF protection for the web pages' forms and `htmx` requests: see [`oath_csrf`].
//!
//! Every such request must come from Bastion's own origin. One made with a session must also
//! carry that session's token. One without (a sign-in form, say) has only the origin check.

use std::sync::Arc;

use axum::extract::{FromRef, FromRequestParts};
use axum_extra::extract::cookie::{Cookie, Key};
use http::header::{COOKIE, HeaderValue};
use http::request::Parts;
use http::{HeaderMap, HeaderName};
use oath_csrf::{CsrfKey, Origin};

use crate::auth::middleware::session_binding;
use crate::clock::Clock;
use crate::error::{Error, Result};

const CSRF_HEADER_NAME: HeaderName = HeaderName::from_static("x-csrf-token");

/// Issues and checks CSRF tokens.
#[derive(Debug, Clone)]
pub struct CsrfManager {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    key: CsrfKey,
    /// Opens the session cookie.
    cookie_key: CookieKey,
    origin: Origin,
    clock: Clock,
}

/// The cookie key, which is kept out of `Debug`.
struct CookieKey(Key);

impl std::fmt::Debug for CookieKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CookieKey")
    }
}

impl CsrfManager {
    /// Protect the pages served from `origin`, whose session cookies `cookie_key` seals.
    pub fn new(cookie_key: Key, origin: &str, clock: Clock) -> Result<Self> {
        let origin = origin
            .parse()
            .map_err(|error| Error::config(format!("`server.origin`: {error}")))?;
        Ok(Self {
            inner: Arc::new(Inner {
                key: CsrfKey::new(cookie_key.signing(), "bastion"),
                cookie_key: CookieKey(cookie_key),
                origin,
                clock,
            }),
        })
    }

    /// The protection for a request with these headers.
    fn request(&self, headers: &HeaderMap) -> CsrfToken {
        CsrfToken {
            session: session_binding(headers, &self.inner.cookie_key.0, self.inner.clock.now()),
            from_origin: self.inner.origin.is_source_of(headers),
            manager: self.clone(),
        }
    }

    /// The token of the session in `cookie`, or an empty string if it holds none.
    pub fn token_for(&self, cookie: &Cookie<'_>) -> String {
        let mut headers = HeaderMap::new();
        if let Ok(value) = HeaderValue::from_str(&format!("{}={}", cookie.name(), cookie.value())) {
            headers.insert(COOKIE, value);
        }
        self.request(&headers).generate()
    }
}

/// CSRF protection for one request, for a handler which renders or checks a form.
#[derive(Debug)]
pub struct CsrfToken {
    manager: CsrfManager,
    /// What identifies the request's session, if it has one.
    session: Option<String>,
    from_origin: bool,
}

impl CsrfToken {
    /// The token to put in a form. It is empty without a session, where there is none.
    pub fn generate(&self) -> String {
        match &self.session {
            Some(session) => self.manager.inner.key.token(session.as_bytes()),
            None => String::new(),
        }
    }

    /// Check that a form came from one of Bastion's pages, given the token it sent back.
    pub fn verify(&self, token: &str) -> Result<(), Error> {
        if !self.from_origin {
            return Err(Error::csrf("the request is not from Bastion's origin"));
        }
        match &self.session {
            Some(session) if !self.manager.inner.key.matches(session.as_bytes(), token) => {
                Err(Error::csrf("the token is not this session's"))
            }
            _ => Ok(()),
        }
    }
}

impl<St> FromRequestParts<St> for CsrfToken
where
    CsrfManager: FromRef<St>,
    St: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        state: &St,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> {
        std::future::ready(Ok(CsrfManager::from_ref(state).request(&parts.headers)))
    }
}

/// Proof that the request passed [`CsrfToken::verify`] with the token in its `x-csrf-token`
/// header. Extracting it fails otherwise.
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
        let sent = parts
            .headers
            .get(CSRF_HEADER_NAME)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();

        std::future::ready(
            CsrfManager::from_ref(state)
                .request(&parts.headers)
                .verify(sent)
                .map(|()| CsrfHeader { _private: () }),
        )
    }
}

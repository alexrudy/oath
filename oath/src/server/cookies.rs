//! Building the router's cookies, and reading them from a request.

use std::time::Duration;

use cookie::{Cookie, CookieJar, Key};
use http::HeaderMap;

use super::config::OAuth2RouterConfig;
use super::registry::ProviderId;
use super::session::{SessionData, SessionId, SessionStore};

/// A cookie with the attributes which all the router's cookies share.
pub(crate) fn build_cookie(
    name: &str,
    value: String,
    ttl: Duration,
    config: &OAuth2RouterConfig,
) -> Cookie<'static> {
    Cookie::build((name.to_owned(), value))
        .http_only(true)
        .secure(config.secure_cookies)
        .same_site(config.same_site)
        .path("/")
        .max_age(cookie::time::Duration::seconds(ttl.as_secs() as i64))
        .build()
}

/// All the cookies which the request sent, still signed or encrypted.
pub(crate) fn request_cookies(headers: &HeaderMap) -> CookieJar {
    let mut jar = CookieJar::new();
    for header in headers.get_all(http::header::COOKIE) {
        let Ok(text) = header.to_str() else { continue };
        for cookie in Cookie::split_parse(text).flatten() {
            jar.add_original(cookie.into_owned());
        }
    }
    jar
}

/// The value of the signed cookie `name`, if the request has one which `key` signed.
pub(crate) fn read_signed_cookie(headers: &HeaderMap, key: &Key, name: &str) -> Option<String> {
    request_cookies(headers)
        .signed(key)
        .get(name)
        .map(|c| c.value().to_owned())
}

/// A signed-in session which a request presented.
#[derive(Debug, Clone)]
pub struct AuthenticatedSession {
    /// The session's id.
    pub id: SessionId,
    /// The provider which signed the person in.
    pub provider: ProviderId,
    /// Who they are at that provider.
    pub username: String,
}

/// The session which the request's cookie stands for, for the parts of an app outside
/// [`OAuth2Router`](super::OAuth2Router).
///
/// `key` and `cookie` are the router's signing key and
/// [`CookieNames::session`](super::CookieNames::session), and `sessions` its store. `None`
/// if there is no such cookie or the session is gone.
pub async fn authenticated_session<S: SessionStore>(
    sessions: &S,
    key: &Key,
    cookie: &str,
    headers: &HeaderMap,
) -> Result<Option<AuthenticatedSession>, S::Error> {
    let Some(id) = read_signed_cookie(headers, key, cookie) else {
        return Ok(None);
    };
    let id = SessionId::from_string(id);
    let session = sessions.get(&id).await?;
    Ok(session.map(
        |SessionData::Authenticated { provider, username }| AuthenticatedSession {
            id,
            provider,
            username,
        },
    ))
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;
    use crate::server::InMemorySessionStore;

    fn request(key: &Key, value: &str) -> HeaderMap {
        let mut jar = CookieJar::new();
        jar.signed_mut(key)
            .add(Cookie::new("session", value.to_owned()));
        let cookie = jar.get("session").expect("just added").to_string();
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::COOKIE,
            HeaderValue::from_str(&cookie).expect("a header value"),
        );
        headers
    }

    #[tokio::test]
    async fn finds_only_a_signed_session_which_the_store_has() {
        let store = InMemorySessionStore::new(Duration::from_secs(60));
        let key = Key::generate();
        let id = store
            .create(SessionData::Authenticated {
                provider: ProviderId::new("test").unwrap(),
                username: "alice".into(),
            })
            .await
            .unwrap();
        let read = async |headers: HeaderMap| {
            authenticated_session(&store, &key, "session", &headers)
                .await
                .unwrap()
        };

        let found = read(request(&key, id.as_str())).await.expect("a session");
        assert_eq!(found.username, "alice");
        assert!(read(request(&Key::generate(), id.as_str())).await.is_none());
        assert!(read(request(&key, "unknown")).await.is_none());
        assert!(read(HeaderMap::new()).await.is_none());
    }
}

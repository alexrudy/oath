//! An in-process "browser" for driving redirect-based flows.
//!
//! [`TestBrowser`] routes requests by authority (`host[:port]`) to mounted
//! services, keeps a cookie jar, and follows redirects the way a user agent
//! would. That lets a test walk relying-party → identity-provider →
//! relying-party round trips without any sockets:
//!
//! ```
//! # use axum::{Router, routing::get};
//! # tokio_test_block(async {
//! use oath_testing::browser::TestBrowser;
//!
//! let app = Router::new().route("/", get(|| async { "hello" }));
//! let mut browser = TestBrowser::new();
//! browser.mount("app.test", app);
//!
//! let visit = browser.get("https://app.test/").await.unwrap();
//! assert_eq!(visit.response.body_as_str(), "hello");
//! # });
//! # fn tokio_test_block<F: std::future::Future>(f: F) {
//! #     tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(f);
//! # }
//! ```
//!
//! Simplifications compared with a real browser: cookies are host-only
//! (`Domain` is ignored, ports are part of the host), `SameSite` is not
//! enforced, and the `Secure` attribute is honored by URL scheme.

use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt;

use axum::body::Body;
use bytes::Bytes;
use cookie::Cookie;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, header};
use tower::ServiceExt as _;
use tower::util::BoxCloneService;

use crate::http::RecordedResponse;

type Site = BoxCloneService<Request<Body>, Response<Body>, Infallible>;

/// Errors raised while navigating.
#[derive(Debug)]
pub enum BrowserError {
    /// No service is mounted for this authority.
    UnknownHost(String),
    /// The URL has no scheme or authority.
    RelativeUrl(String),
    /// A `Location` header could not be turned into a URL.
    BadLocation(String),
    /// More redirects were followed than allowed.
    TooManyRedirects(usize),
}

impl fmt::Display for BrowserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownHost(host) => write!(f, "no site mounted for host `{host}`"),
            Self::RelativeUrl(url) => write!(f, "`{url}` is not an absolute URL"),
            Self::BadLocation(loc) => write!(f, "unusable Location header `{loc}`"),
            Self::TooManyRedirects(n) => write!(f, "gave up after {n} redirects"),
        }
    }
}

impl std::error::Error for BrowserError {}

/// One request made while navigating.
#[derive(Debug, Clone)]
pub struct Hop {
    /// The method used.
    pub method: Method,
    /// The absolute URL requested.
    pub url: Uri,
    /// The status returned.
    pub status: StatusCode,
}

/// The outcome of a navigation.
#[derive(Debug, Clone)]
pub struct Visit {
    /// The URL of the last request made.
    pub url: Uri,
    /// The last response. When navigation stopped before a redirect, this is
    /// the redirect response itself.
    pub response: RecordedResponse,
    /// The absolute target of `response`'s redirect, if it is one.
    pub redirect: Option<Uri>,
    /// Every request made, in order, ending with the one that produced `response`.
    pub hops: Vec<Hop>,
}

impl Visit {
    /// Returns a query parameter of the redirect target, if any.
    pub fn redirect_param(&self, key: &str) -> Option<String> {
        crate::http::query_param(&self.redirect.as_ref()?.to_string(), key)
    }
}

#[derive(Debug, Clone)]
struct StoredCookie {
    host: String,
    name: String,
    value: String,
    path: String,
    secure: bool,
}

/// A cookie-keeping, redirect-following client over mounted in-process services.
pub struct TestBrowser {
    sites: HashMap<String, Site>,
    jar: Vec<StoredCookie>,
    max_redirects: usize,
}

impl fmt::Debug for TestBrowser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestBrowser")
            .field("sites", &self.sites.keys().collect::<Vec<_>>())
            .field("cookies", &self.jar.len())
            .field("max_redirects", &self.max_redirects)
            .finish()
    }
}

impl Default for TestBrowser {
    fn default() -> Self {
        Self::new()
    }
}

impl TestBrowser {
    /// A browser with no sites mounted, following up to 10 redirects.
    pub fn new() -> Self {
        Self {
            sites: HashMap::new(),
            jar: Vec::new(),
            max_redirects: 10,
        }
    }

    /// Mount `service` for `authority` (`host` or `host:port`, case-insensitive).
    pub fn mount<S>(&mut self, authority: &str, service: S) -> &mut Self
    where
        S: tower::Service<Request<Body>, Response = Response<Body>, Error = Infallible>
            + Clone
            + Send
            + 'static,
        S::Future: Send + 'static,
    {
        self.sites.insert(
            authority.to_ascii_lowercase(),
            BoxCloneService::new(service),
        );
        self
    }

    /// Mount a server that is really listening at `addr`, for `authority`.
    ///
    /// The browser still sees `authority` (cookies are kept per authority, redirects
    /// are matched on it), so `localhost` and `127.0.0.1` can front servers on one machine.
    pub fn mount_remote(&mut self, authority: &str, addr: std::net::SocketAddr) -> &mut Self {
        self.mount(authority, crate::remote::Remote::new(addr))
    }

    /// Change how many redirects a navigation may follow.
    pub fn max_redirects(&mut self, max: usize) -> &mut Self {
        self.max_redirects = max;
        self
    }

    /// The value of cookie `name` that would be sent to `authority`, if set.
    pub fn cookie(&self, authority: &str, name: &str) -> Option<&str> {
        let host = authority.to_ascii_lowercase();
        self.jar
            .iter()
            .find(|c| c.host == host && c.name == name)
            .map(|c| c.value.as_str())
    }

    /// Set a cookie for `authority` directly (e.g. to seed a session).
    pub fn set_cookie(&mut self, authority: &str, name: &str, value: &str) {
        self.store(StoredCookie {
            host: authority.to_ascii_lowercase(),
            name: name.into(),
            value: value.into(),
            path: "/".into(),
            secure: false,
        });
    }

    /// Forget every cookie.
    pub fn clear_cookies(&mut self) {
        self.jar.clear();
    }

    /// GET `url`, following redirects to the end.
    pub async fn get<T>(&mut self, url: T) -> Result<Visit, BrowserError>
    where
        T: TryInto<Uri> + fmt::Display,
    {
        self.navigate(Method::GET, url, HeaderMap::new(), Bytes::new(), |_| false)
            .await
    }

    /// GET `url`, following redirects until the next one would go to a URL
    /// for which `stop` returns true. That redirect is returned unfollowed.
    pub async fn get_until<T>(
        &mut self,
        url: T,
        stop: impl Fn(&Uri) -> bool,
    ) -> Result<Visit, BrowserError>
    where
        T: TryInto<Uri> + fmt::Display,
    {
        self.navigate(Method::GET, url, HeaderMap::new(), Bytes::new(), stop)
            .await
    }

    /// POST a form to `url`, following redirects to the end.
    pub async fn post_form<T>(
        &mut self,
        url: T,
        fields: &[(&str, &str)],
    ) -> Result<Visit, BrowserError>
    where
        T: TryInto<Uri> + fmt::Display,
    {
        self.post_form_until(url, fields, |_| false).await
    }

    /// As [`post_form`](Self::post_form), stopping as [`get_until`](Self::get_until) does.
    pub async fn post_form_until<T>(
        &mut self,
        url: T,
        fields: &[(&str, &str)],
        stop: impl Fn(&Uri) -> bool,
    ) -> Result<Visit, BrowserError>
    where
        T: TryInto<Uri> + fmt::Display,
    {
        let body = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        // As for a form on a page of the site it posts to.
        if let Some(origin) = origin_of(&url.to_string()) {
            headers.insert(header::ORIGIN, origin);
        }
        self.navigate(Method::POST, url, headers, Bytes::from(body), stop)
            .await
    }

    /// Make a request and follow redirects. `stop` is consulted with each
    /// redirect target before following it.
    pub async fn navigate<T>(
        &mut self,
        method: Method,
        url: T,
        headers: HeaderMap,
        body: Bytes,
        stop: impl Fn(&Uri) -> bool,
    ) -> Result<Visit, BrowserError>
    where
        T: TryInto<Uri> + fmt::Display,
    {
        let raw = url.to_string();
        let mut url: Uri = url.try_into().map_err(|_| BrowserError::RelativeUrl(raw))?;
        let mut method = method;
        let mut headers = headers;
        let mut body = body;
        let mut hops = Vec::new();

        loop {
            let response = self.dispatch(&method, &url, &headers, &body).await?;
            hops.push(Hop {
                method: method.clone(),
                url: url.clone(),
                status: response.status,
            });

            let redirect = if response.status.is_redirection() {
                response
                    .location()
                    .map(|loc| resolve(&url, loc))
                    .transpose()?
            } else {
                None
            };

            let Some(next) = redirect.clone() else {
                return Ok(Visit {
                    url,
                    response,
                    redirect: None,
                    hops,
                });
            };

            if stop(&next) {
                return Ok(Visit {
                    url,
                    response,
                    redirect,
                    hops,
                });
            }
            if hops.len() > self.max_redirects {
                return Err(BrowserError::TooManyRedirects(self.max_redirects));
            }

            // 307/308 replay the request; everything else becomes a GET.
            if !matches!(
                response.status,
                StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT
            ) && method != Method::HEAD
            {
                method = Method::GET;
                body = Bytes::new();
                headers.remove(header::CONTENT_TYPE);
            }
            if next.authority() != url.authority() {
                headers.remove(header::AUTHORIZATION);
            }
            url = next;
        }
    }

    async fn dispatch(
        &mut self,
        method: &Method,
        url: &Uri,
        headers: &HeaderMap,
        body: &Bytes,
    ) -> Result<RecordedResponse, BrowserError> {
        let authority = url
            .authority()
            .ok_or_else(|| BrowserError::RelativeUrl(url.to_string()))?
            .as_str()
            .to_ascii_lowercase();
        let secure = url.scheme_str() == Some("https");
        let site = self
            .sites
            .get(&authority)
            .ok_or_else(|| BrowserError::UnknownHost(authority.clone()))?
            .clone();

        let path = url.path();
        let mut request = Request::builder()
            .method(method.clone())
            .uri(
                url.path_and_query()
                    .map(|pq| pq.as_str())
                    .unwrap_or("/")
                    .to_owned(),
            )
            .header(header::HOST, &authority)
            .body(Body::from(body.clone()))
            .expect("valid request");
        for (name, value) in headers {
            if name != header::COOKIE && name != header::HOST {
                request.headers_mut().append(name, value.clone());
            }
        }

        let cookies = self
            .jar
            .iter()
            .filter(|c| c.host == authority && path_matches(path, &c.path) && (secure || !c.secure))
            .map(|c| format!("{}={}", c.name, c.value))
            .collect::<Vec<_>>()
            .join("; ");
        if !cookies.is_empty() {
            request.headers_mut().insert(
                header::COOKIE,
                HeaderValue::from_str(&cookies).expect("cookie header"),
            );
        }

        let response = site.oneshot(request).await.unwrap_or_else(|e| match e {});
        let response = RecordedResponse::from_response(response).await;
        self.absorb_cookies(&authority, &response.headers);
        Ok(response)
    }

    fn absorb_cookies(&mut self, host: &str, headers: &HeaderMap) {
        for value in headers.get_all(header::SET_COOKIE) {
            let Ok(text) = value.to_str() else { continue };
            let Ok(parsed) = Cookie::parse(text.to_owned()) else {
                continue;
            };
            let path = parsed.path().unwrap_or("/").to_owned();
            let expired = parsed
                .max_age()
                .is_some_and(|age| age <= cookie::time::Duration::ZERO)
                || parsed
                    .expires_datetime()
                    .is_some_and(|t| t <= cookie::time::OffsetDateTime::now_utc());
            if expired {
                self.jar
                    .retain(|c| !(c.host == host && c.name == parsed.name() && c.path == path));
            } else {
                self.store(StoredCookie {
                    host: host.to_owned(),
                    name: parsed.name().to_owned(),
                    value: parsed.value().to_owned(),
                    path,
                    secure: parsed.secure().unwrap_or(false),
                });
            }
        }
    }

    fn store(&mut self, new: StoredCookie) {
        self.jar
            .retain(|c| !(c.host == new.host && c.name == new.name && c.path == new.path));
        self.jar.push(new);
    }
}

fn path_matches(request: &str, cookie: &str) -> bool {
    request == cookie
        || (request.starts_with(cookie)
            && (cookie.ends_with('/') || request[cookie.len()..].starts_with('/')))
}

/// Resolve a `Location` value against the URL that produced it.
fn resolve(base: &Uri, location: &str) -> Result<Uri, BrowserError> {
    let bad = || BrowserError::BadLocation(location.to_owned());
    let location = location.split('#').next().unwrap_or_default();

    let full = if location.contains("://") {
        location.to_owned()
    } else {
        let scheme = base.scheme_str().ok_or_else(bad)?;
        let authority = base.authority().ok_or_else(bad)?;
        let path = if location.starts_with("//") {
            return format!("{scheme}:{location}").parse().map_err(|_| bad());
        } else if location.starts_with('/') {
            location.to_owned()
        } else if location.starts_with('?') {
            format!("{}{location}", base.path())
        } else {
            let dir = base.path().rsplit_once('/').map_or("", |(d, _)| d);
            format!("{dir}/{location}")
        };
        format!("{scheme}://{authority}{path}")
    };
    full.parse().map_err(|_| bad())
}

/// The `Origin` header for a request to `url`, if it is absolute.
fn origin_of(url: &str) -> Option<HeaderValue> {
    let url: Uri = url.parse().ok()?;
    let origin = format!("{}://{}", url.scheme_str()?, url.authority()?);
    HeaderValue::from_str(&origin).ok()
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::response::{IntoResponse, Redirect};
    use axum::routing::{get, post};

    use super::*;

    fn resolved(base: &str, loc: &str) -> String {
        resolve(&base.parse().unwrap(), loc).unwrap().to_string()
    }

    #[test]
    fn resolves_locations() {
        assert_eq!(
            resolved("https://a.test/x/y", "/z?q=1"),
            "https://a.test/z?q=1"
        );
        assert_eq!(resolved("https://a.test/x/y", "z"), "https://a.test/x/z");
        assert_eq!(
            resolved("https://a.test/x/y?a=b", "?c=d"),
            "https://a.test/x/y?c=d"
        );
        assert_eq!(
            resolved("https://a.test/x", "https://b.test/y#frag"),
            "https://b.test/y"
        );
        assert_eq!(
            resolved("https://a.test/x", "//b.test/y"),
            "https://b.test/y"
        );
    }

    fn sites() -> TestBrowser {
        let idp = Router::new()
            .route(
                "/login",
                get(|| async {
                    (
                        [(header::SET_COOKIE, "idp=1; Path=/")],
                        Redirect::to("https://app.test/cb?code=abc"),
                    )
                }),
            )
            .route(
                "/echo",
                get(|req: Request<Body>| async move {
                    req.headers()
                        .get(header::COOKIE)
                        .map(|v| v.to_str().unwrap().to_owned())
                        .unwrap_or_default()
                }),
            );
        let app = Router::new()
            .route(
                "/",
                get(|| async { Redirect::to("https://idp.test/login") }),
            )
            .route("/cb", get(|| async { "callback" }))
            .route(
                "/set",
                get(|| async { ([(header::SET_COOKIE, "s=v; Path=/; Secure")], "ok") }),
            )
            .route(
                "/unset",
                get(|| async { ([(header::SET_COOKIE, "s=; Path=/; Max-Age=0")], "ok") }),
            )
            .route(
                "/echo",
                get(|req: Request<Body>| async move {
                    req.headers()
                        .get(header::COOKIE)
                        .map(|v| v.to_str().unwrap().to_owned())
                        .unwrap_or_default()
                }),
            )
            .route("/loop", get(|| async { Redirect::to("/loop") }))
            .route("/body", post(|body: String| async move { body }))
            .route("/post-307", post(|| async { Redirect::temporary("/body") }))
            .route("/post-303", post(|| async { Redirect::to("/echo") }))
            .route(
                "/host",
                get(|req: Request<Body>| async move {
                    req.headers()
                        .get(header::HOST)
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_owned()
                        .into_response()
                }),
            );
        let mut browser = TestBrowser::new();
        browser.mount("idp.test", idp).mount("APP.test", app);
        browser
    }

    #[tokio::test]
    async fn follows_redirects_across_hosts() {
        let mut browser = sites();
        let visit = browser.get("https://app.test/").await.unwrap();
        assert_eq!(visit.response.body_as_str(), "callback");
        assert_eq!(visit.url.to_string(), "https://app.test/cb?code=abc");
        assert_eq!(visit.hops.len(), 3);
        assert_eq!(browser.cookie("idp.test", "idp"), Some("1"));
        assert_eq!(browser.cookie("app.test", "idp"), None);
    }

    #[tokio::test]
    async fn stops_before_a_redirect() {
        let mut browser = sites();
        let visit = browser
            .get_until("https://app.test/", |uri| uri.path() == "/cb")
            .await
            .unwrap();
        assert_eq!(visit.hops.len(), 2);
        assert_eq!(visit.redirect_param("code").as_deref(), Some("abc"));
        assert!(visit.response.status.is_redirection());
    }

    #[tokio::test]
    async fn cookies_are_sent_per_host_and_can_expire() {
        let mut browser = sites();
        browser.get("https://idp.test/login").await.ok();
        let seen = browser.get("https://idp.test/echo").await.unwrap();
        assert_eq!(seen.response.body_as_str(), "idp=1");
        let other = browser.get("https://app.test/echo").await.unwrap();
        assert_eq!(other.response.body_as_str(), "");

        // Secure cookies are withheld over http, sent over https, and removed by Max-Age=0.
        browser.get("https://app.test/set").await.unwrap();
        let http = browser.get("http://app.test/echo").await.unwrap();
        assert_eq!(http.response.body_as_str(), "");
        let https = browser.get("https://app.test/echo").await.unwrap();
        assert_eq!(https.response.body_as_str(), "s=v");
        browser.get("https://app.test/unset").await.unwrap();
        assert_eq!(browser.cookie("app.test", "s"), None);
    }

    #[tokio::test]
    async fn redirect_status_decides_whether_the_body_is_replayed() {
        let mut browser = sites();
        let visit = browser
            .post_form("https://app.test/post-307", &[("a", "b c")])
            .await
            .unwrap();
        assert_eq!(visit.response.body_as_str(), "a=b+c");

        let visit = browser
            .post_form("https://app.test/post-303", &[("a", "b")])
            .await
            .unwrap();
        assert_eq!(visit.hops[1].method, Method::GET);
    }

    #[tokio::test]
    async fn reports_failures() {
        let mut browser = sites();
        assert!(matches!(
            browser.get("https://nowhere.test/").await,
            Err(BrowserError::UnknownHost(_))
        ));
        assert!(matches!(
            browser.get("/relative").await,
            Err(BrowserError::RelativeUrl(_))
        ));
        browser.max_redirects(3);
        assert!(matches!(
            browser.get("https://app.test/loop").await,
            Err(BrowserError::TooManyRedirects(3))
        ));
    }

    #[tokio::test]
    async fn sets_the_host_header() {
        let mut browser = sites();
        let visit = browser.get("https://app.test/host").await.unwrap();
        assert_eq!(visit.response.body_as_str(), "app.test");
    }

    #[tokio::test]
    async fn seeded_cookies_are_sent() {
        let mut browser = sites();
        browser.set_cookie("app.test", "session", "xyz");
        let visit = browser.get("https://app.test/echo").await.unwrap();
        assert_eq!(visit.response.body_as_str(), "session=xyz");
    }
}

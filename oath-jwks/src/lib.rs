//! Fetching and caching the signing keys of external OIDC issuers.
//!
//! An issuer publishes its keys at a JWKS URI, which its OIDC discovery document
//! (`{iss}/.well-known/openid-configuration`) names. Discovery is preferred to
//! configuring the JWKS URI: the issuer says where its keys are, and says it
//! about itself, so the document's `issuer` can be checked against the `iss` that
//! tokens will carry. A configured JWKS URI is still honoured, for an issuer
//! without a discovery document.

use std::{fmt, sync::Arc, time::Duration};

use http::Uri;
use http_body::Body as HttpBody;
use http_body_util::{BodyExt as _, Limited};
use jaws::key::{JwkSet, PublicWebKey};
use jiff::Timestamp;
use serde::Deserialize;
use tower::ServiceExt;

mod cache;

pub use cache::{KeyCache, Keys, Unavailable};

/// The longest a fetch may take, connecting and reading included.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// The largest document accepted. Real key sets are a few kilobytes.
const MAX_BODY: usize = 1024 * 1024;

/// The parts of an OIDC discovery document that Bastion uses.
#[derive(Debug, Deserialize)]
struct Discovery {
    issuer: String,
    jwks_uri: String,
}

/// An error that occurred while fetching JWKS keys.
///
/// This error is returned when the JWKS fetch fails for any reason.
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
    msg: Option<String>,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl Error {
    /// Creates a new error with the given kind and message.
    pub fn new(kind: ErrorKind, msg: Option<String>) -> Self {
        Self {
            kind,
            msg,
            source: None,
        }
    }

    /// Returns the kind of error that occurred.
    pub fn kind(&self) -> ErrorKind {
        self.kind.clone()
    }

    fn with_source(self, error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self {
            source: Some(error.into()),
            ..self
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.kind)?;
        if let Some(msg) = &self.msg {
            write!(f, ": {}", msg)?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_ref().map(|e| e.as_ref() as _)
    }
}

/// The kind of error that occurred.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The JWK set is invalid.
    InvalidKeySet,

    /// Discovery failed.
    DiscoveryError,

    /// Fetching the JWK set failed.
    FetchError,

    /// The configuration is invalid.
    ConfigurationError,
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let description = match self {
            ErrorKind::InvalidKeySet => "invalid JWK set",
            ErrorKind::DiscoveryError => "discovery error",
            ErrorKind::FetchError => "fetch error",
            ErrorKind::ConfigurationError => "configuration error",
        };
        write!(f, "{}", description)
    }
}

impl ErrorKind {
    /// Returns a new [`Error`] with this kind and the given message.
    pub fn error(&self, msg: impl Into<String>) -> Error {
        Error {
            kind: self.clone(),
            msg: Some(msg.into()),
            source: None,
        }
    }
}

/// Represents a JWKS document fetched from a remote server.
#[derive(Debug, Clone)]
pub struct WebKeySet {
    /// The issuer of the JWKS document.
    pub issuer: String,

    /// The URI of the JWKS document.
    pub uri: Uri,

    /// The keys contained in the JWKS document.
    pub keys: Arc<JwkSet<PublicWebKey>>,

    /// The timestamp when the JWKS document was fetched.
    pub fetched_at: Timestamp,
}

/// Resolve the current keys of `issuer`, whose `iss` URL is `iss_url`.
///
/// The keys are found at `jwks_uri` when given, and otherwise at the URI
/// named by the issuer's discovery document.
pub async fn resolve_keys<T, B>(
    transport: &mut T,
    issuer: &str,
    iss_url: &str,
    jwks_uri: Option<&str>,
) -> Result<WebKeySet, Error>
where
    T: tower::Service<http::Request<B>, Response = http::Response<B>>,
    T::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    B: HttpBody + Default + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let uri = match jwks_uri {
        Some(uri) => parse_uri(uri)?,
        None => discover(transport, iss_url).await?,
    };

    let keys = fetch_keys(transport, &uri).await?;
    if keys.is_empty() {
        return Err(ErrorKind::InvalidKeySet.error(format!("jwk set from {issuer} is empty")));
    }
    Ok(WebKeySet {
        issuer: issuer.into(),
        uri,
        keys: keys.into(),
        fetched_at: Timestamp::now(),
    })
}

/// Fetch the JWKS from the given URI.
pub async fn fetch_keys<T, U, B>(transport: &mut T, uri: U) -> Result<JwkSet<PublicWebKey>, Error>
where
    T: tower::Service<http::Request<B>, Response = http::Response<B>>,
    T::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    B: HttpBody + Default + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    U: TryInto<Uri> + fmt::Display,
{
    let keys: JwkSet<PublicWebKey> = get_json(transport, uri).await?;

    Ok(keys)
}

/// Find the JWKS URI in the discovery document of the issuer at `iss_url`.
pub async fn discover<T, B>(transport: &mut T, iss_url: &str) -> Result<Uri, Error>
where
    T: tower::Service<http::Request<B>, Response = http::Response<B>>,
    T::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    B: HttpBody + Default + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let discovery_uri = parse_uri(&format!(
        "{}/.well-known/openid-configuration",
        iss_url.trim_end_matches('/')
    ))?;
    let document: Discovery = get_json(transport, &discovery_uri).await?;

    // A document that names a different issuer is not this issuer's word.
    if document.issuer.trim_end_matches('/') != iss_url.trim_end_matches('/') {
        return Err(ErrorKind::DiscoveryError.error(format!(
            "The discovery document at {discovery_uri} is for issuer {:?}, not {iss_url:?}",
            document.issuer
        )));
    }

    let jwks_uri = parse_uri(&document.jwks_uri)?;
    // The keys must come over the same kind of connection as the document did:
    // a document served over TLS must not send us to plain HTTP.
    if jwks_uri.scheme() != discovery_uri.scheme() {
        return Err(ErrorKind::DiscoveryError.error(format!(
            "The discovery document at {discovery_uri} names a JWKS URI \
                 over a different scheme: {jwks_uri}"
        )));
    }
    Ok(jwks_uri)
}

async fn get_json<T, U, B, R>(transport: &mut T, uri: U) -> Result<R, Error>
where
    T: tower::Service<http::Request<B>, Response = http::Response<B>>,
    T::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    B: HttpBody + Default + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    R: serde::de::DeserializeOwned,
    U: TryInto<Uri> + fmt::Display,
{
    let msg = format!("invalid {uri}");
    let uri = uri
        .try_into()
        .map_err(|_| ErrorKind::ConfigurationError.error(msg))?;

    let fail =
        |what: &dyn std::fmt::Display| ErrorKind::FetchError.error(format!("GET {uri}: {what}"));

    let fetch = async {
        let request = http::Request::get(uri.clone())
            .body(B::default())
            .expect("request builder is infallible");

        let svc = transport.ready().await.map_err(|e| {
            let error = e.into();
            fail(&"transport could not be made ready").with_source(error)
        })?;

        let response = svc.call(request).await.map_err(|e| {
            let error = e.into();
            fail(&error).with_source(error)
        })?;
        if !response.status().is_success() {
            return Err(fail(&response.status()));
        }
        Limited::new(response.into_body(), MAX_BODY)
            .collect()
            .await
            .map(|body| body.to_bytes())
            .map_err(|e| fail(&e).with_source(e))
    };

    let body = tokio::time::timeout(FETCH_TIMEOUT, fetch)
        .await
        .map_err(|_| fail(&"timed out"))??;

    serde_json::from_slice(&body)
        .map_err(|e| fail(&format_args!("invalid document: {e}")).with_source(e))
}

fn parse_uri(uri: &str) -> Result<Uri, Error> {
    let parsed: Uri = uri
        .parse()
        .map_err(|e| ErrorKind::ConfigurationError.error(format!("Invalid URI {uri:?}: {e}")))?;
    match parsed.scheme_str() {
        Some("http" | "https") if parsed.authority().is_some() => Ok(parsed),
        _ => Err(ErrorKind::ConfigurationError
            .error(format!("URI {uri:?} must be an absolute http or https URI"))),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::SocketAddr;

    use axum::{Json, Router, http::StatusCode, routing::get};
    use serde_json::{Value, json};

    use super::*;

    fn default_transport() -> impl tower::Service<
        http::Request<hyperdriver::Body>,
        Response = http::Response<hyperdriver::Body>,
        Error = Box<dyn std::error::Error + Send + Sync>,
    > {
        oath_tls::install_default_provider();
        hyperdriver::Client::build_tcp_http()
            .build_service()
            .map_err(|e| e.into())
    }

    /// A key set as GitHub serves it, with a certificate chain on the key.
    pub(crate) fn github_jwks() -> Value {
        json!({"keys": [{
            "kty": "RSA", "alg": "RS256", "use": "sig",
            "kid": "cc413527-173f-5a05-976e-9c52b1d7b431",
            "n": "w4M936N3ZxNaEblcUoBm-xu0-V9JxNx5S7TmF0M3SBK-2bmDyAeDdeIOTcIVZHG-ZX9N9W0u1yWafgWewHrsz66BkxXq3bscvQUTAw7W3s6TEeYY7o9shPkFfOiU3x_KYgOo06SpiFdymwJflRs9cnbaU88i5fZJmUepUHVllP2tpPWTi-7UA3AdP3cdcCs5bnFfTRKzH2W0xqKsY_jIG95aQJRBDpbiesefjuyxcQnOv88j9tCKWzHpJzRKYjAUM6OPgN4HYnaSWrPJj1v41eEkFM1kORuj-GSH2qMVD02VklcqaerhQHIqM-RjeHsN7G05YtwYzomE5G-fZuwgvQ",
            "e": "AQAB",
            "x5t": "ykNaY4qM_ta4k2TgZOCEYLkcYlA"
        }]})
    }

    struct Server {
        addr: SocketAddr,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// Serve `router` on a free local port.
    async fn serve(router: Router) -> Server {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        Server { addr, task: handle }
    }

    #[test]
    fn github_key_sets_parse() {
        let keys: JwkSet<PublicWebKey> = serde_json::from_value(github_jwks()).unwrap();
        assert_eq!(keys.len(), 1);
    }

    #[tokio::test]
    async fn keys_are_fetched_from_a_configured_uri() {
        let server: Server =
            serve(Router::new().route("/jwks", get(|| async { Json(github_jwks()) }))).await;

        let mut transport = default_transport();
        let set = resolve_keys(
            &mut transport,
            "github",
            "http://unused.invalid",
            Some(&format!("http://{addr}/jwks", addr = server.addr)),
        )
        .await
        .unwrap();

        assert_eq!(set.keys.len(), 1);
        assert_eq!(set.issuer, "github");
        assert_eq!(set.uri.path(), "/jwks");
    }

    #[tokio::test]
    async fn keys_are_found_by_discovery() {
        // The document must name the issuer it was fetched from, so learn the port first.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let iss = format!("http://{addr}");
        let document = json!({"issuer": iss, "jwks_uri": format!("{iss}/keys")});
        let router = Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || async move { Json(document) }),
            )
            .route("/keys", get(|| async { Json(github_jwks()) }));

        let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let server = Server { addr, task };

        let mut transport = default_transport();

        let set = resolve_keys(&mut transport, "github", &iss, None)
            .await
            .unwrap();

        drop(server);

        assert_eq!(set.uri.path(), "/keys");
        assert_eq!(set.keys.len(), 1);
    }

    #[tokio::test]
    async fn discovery_for_another_issuer_is_refused() {
        let document = json!({"issuer": "https://elsewhere.example", "jwks_uri": "http://x/keys"});
        let server = serve(Router::new().route(
            "/.well-known/openid-configuration",
            get(move || async move { Json(document) }),
        ))
        .await;

        let mut transport = default_transport();
        let error = discover(
            &mut transport,
            &format!("http://{addr}", addr = server.addr),
        )
        .await
        .unwrap_err();
        drop(server);
        assert!(error.to_string().contains("not"), "{error}");
    }

    #[tokio::test]
    async fn bad_responses_are_errors() {
        let server = serve(
            Router::new()
                .route("/missing", get(|| async { StatusCode::NOT_FOUND }))
                .route("/garbage", get(|| async { "not json" }))
                .route("/empty", get(|| async { Json(json!({"keys": []})) })),
        )
        .await;
        let mut transport = default_transport();

        for path in ["missing", "garbage", "empty"] {
            let result = resolve_keys(
                &mut transport,
                "github",
                "http://unused.invalid",
                Some(&format!("http://{}/{path}", server.addr)),
            )
            .await;
            assert!(result.is_err(), "{path} must not yield keys");
        }
    }

    #[tokio::test]
    async fn uris_must_be_absolute_http() {
        let mut transport = default_transport();
        for uri in ["/relative", "ftp://host/keys", "not a uri"] {
            let result =
                resolve_keys(&mut transport, "github", "http://unused.invalid", Some(uri)).await;
            assert!(result.is_err(), "{uri}");
        }
    }
}

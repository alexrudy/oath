//! OIDC Discovery 1.0 / RFC 8414 metadata.
//!
//! [`ProviderMetadata`] models the JSON document a provider publishes
//! at `<issuer>/.well-known/openid-configuration`. Use
//! [`ProviderMetadata::discover`] (or [`ProviderMetadata::fetch_with_transport`]
//! in tests) to load it, then feed it to
//! [`crate::endpoint::TokenEndpointBuilder::from_metadata`] to populate
//! a [`crate::TokenEndpoint`] without hand-typing each URL.
//!
//! ```no_run
//! # use oath::{ProviderMetadata, TokenEndpoint};
//! # use secret::Secret;
//! # async fn discover() -> Result<TokenEndpoint, Box<dyn std::error::Error>> {
//! let metadata = ProviderMetadata::discover(
//!     &"https://accounts.google.com".parse()?,
//! ).await?;
//!
//! let endpoint = TokenEndpoint::builder()
//!     .from_metadata(&metadata)?
//!     .client_id("my-app")
//!     .client_secret(Secret::from("super-secret"))
//!     .redirect_uri("https://app.example.com/auth/callback".parse()?)
//!     .build()?;
//! # Ok(endpoint)
//! # }
//! ```

use std::sync::LazyLock;

use http::header::{ACCEPT, HeaderValue};
use http::{Method, Request, Response, Uri};
use http_body_util::BodyExt as _;
use hyperdriver::Body;
use hyperdriver::client::SharedClientService;
use jaws::key::{JwkSet, PublicWebKey};
use oath_types::discovery::ProviderMetadata;
use oath_types::uri::parse_uri;
use tower::ServiceExt as _;

use crate::error::{Error, MetadataError};

/// Fetch metadata from `<issuer>/.well-known/openid-configuration`
/// using a default TLS transport.
pub async fn discover(issuer: &Uri) -> Result<ProviderMetadata, Error> {
    let url = ProviderMetadata::well_known_url(issuer);
    fetch_with_transport(url, DEFAULT_TRANSPORT.clone()).await
}

/// Fetch metadata from an explicit URL using an injected transport.
/// Used by tests with a `MockService`; production callers usually
/// want [`ProviderMetadata::discover`].
pub async fn fetch_with_transport<S>(url: Uri, transport: S) -> Result<ProviderMetadata, Error>
where
    S: tower::Service<
            http::Request<Body>,
            Response = http::Response<Body>,
            Error = hyperdriver::client::Error,
        > + Clone
        + Send
        + Sync
        + 'static,
    S::Future: Send + 'static,
{
    let request = Request::builder()
        .method(Method::GET)
        .uri(url.clone())
        .header(ACCEPT, HeaderValue::from_static("application/json"))
        .body(Body::empty())
        .expect("discovery request builds");

    let response = transport
        .oneshot(request)
        .await
        .map_err(|e| Error::Transport(api_client::Error::Request(e)))?;

    parse_metadata(response, url).await
}

/// Fetch the public JWK keys used to verify tokens.
pub async fn fetch_keys(uri: &str) -> Result<JwkSet<PublicWebKey>, Error> {
    fetch_keys_with_transport(uri, DEFAULT_TRANSPORT.clone()).await
}

/// Fetch the public JWK keys used to verify tokens.
pub async fn fetch_keys_with_transport<S>(
    uri: &str,
    transport: S,
) -> Result<JwkSet<PublicWebKey>, Error>
where
    S: tower::Service<
            http::Request<Body>,
            Response = http::Response<Body>,
            Error = hyperdriver::client::Error,
        > + Clone
        + Send
        + Sync
        + 'static,
    S::Future: Send + 'static,
{
    let url = parse_uri(uri, "jwks_uri").map_err(MetadataError::from)?;
    fetch_jwks_with_transport(url, transport).await
}

async fn parse_metadata(response: Response<Body>, url: Uri) -> Result<ProviderMetadata, Error> {
    let (parts, body) = response.into_parts();
    let status = parts.status;
    let collected = body
        .collect()
        .await
        .map_err(|e| Error::Transport(api_client::Error::ResponseBody(e)))?;
    let bytes = collected.to_bytes();

    if !status.is_success() {
        return Err(Error::BadResponse {
            status,
            body: format!("{url}: {body}", body = String::from_utf8_lossy(&bytes),),
            url: url.to_string(),
        });
    }

    serde_json::from_slice::<ProviderMetadata>(&bytes).map_err(|source| Error::Deserialize {
        source,
        body: String::from_utf8_lossy(&bytes).into_owned(),
        url: url.to_string(),
    })
}

/// Fetch the JWK Set from the given URL using the default transport.
pub async fn fetch_jwks(url: Uri) -> Result<JwkSet<PublicWebKey>, Error> {
    fetch_jwks_with_transport(url, DEFAULT_TRANSPORT.clone()).await
}

/// Fetch the JWK Set from the given URL using the provided transport.
pub async fn fetch_jwks_with_transport<S>(
    url: Uri,
    transport: S,
) -> Result<JwkSet<PublicWebKey>, Error>
where
    S: tower::Service<
            http::Request<Body>,
            Response = http::Response<Body>,
            Error = hyperdriver::client::Error,
        > + Clone
        + Send
        + Sync
        + 'static,
    S::Future: Send + 'static,
{
    let request = http::Request::builder()
        .method(Method::GET)
        .uri(url.clone())
        .header(ACCEPT, HeaderValue::from_static("application/json"))
        .body(Body::empty())
        .expect("Public JWK Set request builds");

    let response = transport
        .oneshot(request)
        .await
        .map_err(|e| Error::Transport(api_client::Error::Request(e)))?;

    parse_keys(response, url).await
}

async fn parse_keys(
    response: http::Response<Body>,
    url: Uri,
) -> Result<JwkSet<PublicWebKey>, Error> {
    let (parts, body) = response.into_parts();
    let status = parts.status;
    let collected = body
        .collect()
        .await
        .map_err(|e| Error::Transport(api_client::Error::ResponseBody(e)))?;
    let bytes = collected.to_bytes();

    if !status.is_success() {
        return Err(Error::BadResponse {
            status,
            body: String::from_utf8_lossy(&bytes).into_owned(),
            url: url.to_string(),
        });
    }

    serde_json::from_slice::<JwkSet<PublicWebKey>>(&bytes).map_err(|source| Error::Deserialize {
        source,
        body: String::from_utf8_lossy(&bytes).into_owned(),
        url: url.to_string(),
    })
}

static DEFAULT_TRANSPORT: LazyLock<SharedClientService<Body, Body>> =
    LazyLock::new(default_transport);

fn default_transport() -> SharedClientService<Body, Body> {
    hyperdriver::Client::build_tcp_http()
        .with_default_tls()
        .build_service()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_iss_parameter_support() {
        let body = r#"{"issuer":"https://x","token_endpoint":"https://x/token",
            "authorization_response_iss_parameter_supported":true}"#;
        let metadata: ProviderMetadata = serde_json::from_str(body).unwrap();
        assert!(metadata.authorization_response_iss_parameter_supported);

        let body = r#"{"issuer":"https://x","token_endpoint":"https://x/token"}"#;
        let metadata: ProviderMetadata = serde_json::from_str(body).unwrap();
        assert!(!metadata.authorization_response_iss_parameter_supported);

        let endpoint = crate::TokenEndpoint::builder()
            .client_id("c")
            .from_metadata(&ProviderMetadata {
                authorization_response_iss_parameter_supported: true,
                ..metadata
            })
            .unwrap()
            .transport(api_client::mock::MockService::new())
            .build()
            .unwrap();
        assert!(endpoint.authorization_response_iss_parameter_supported());
    }
}

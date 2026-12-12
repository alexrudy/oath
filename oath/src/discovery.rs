//! OIDC Discovery 1.0 / RFC 8414 metadata fetching and processing.
//!
//! [`ProviderMetadata`] models the JSON document a provider publishes
//! at `<issuer>/.well-known/openid-configuration`. Use
//! [`discover`] (or [`fetch_with_transport`]
//! in tests) to load it, then feed it to
//! [`crate::endpoint::TokenEndpointBuilder::from_metadata`] to populate
//! a [`crate::TokenEndpoint`] without hand-typing each URL.
//!
//! ```no_run
//! # use oath::{TokenEndpoint, discovery::discover};
//! # use secret::Secret;
//! # async fn build_endpoint() -> Result<TokenEndpoint, Box<dyn std::error::Error>> {
//! let metadata = discover(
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
use tower::ServiceExt as _;

use crate::error::Error;

pub use oath_types::discovery::ProviderMetadata;

/// Fetch metadata from `<issuer>/.well-known/openid-configuration`
/// using a default TLS transport.
pub async fn discover(issuer: &Uri) -> Result<ProviderMetadata, Error> {
    let url = ProviderMetadata::well_known_url(issuer);
    fetch_with_transport(url, DEFAULT_TRANSPORT.clone()).await
}

/// Fetch metadata from an explicit `<issuer>` URL using an injected transport.
/// Used by tests with a `MockService`; production callers usually
/// want [`discover`].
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
    let mut transport = DEFAULT_TRANSPORT.clone();
    Ok(oath_jwks::fetch_keys(&mut transport, &url).await?)
}

pub(crate) static DEFAULT_TRANSPORT: LazyLock<SharedClientService<Body, Body>> =
    LazyLock::new(default_transport);

fn default_transport() -> SharedClientService<Body, Body> {
    oath_tls::install_default_provider();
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

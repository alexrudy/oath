//! Dynamic client registration (RFC 7591), as a client.
//!
//! [`register`] posts a [`ClientRegistrationRequest`] to the `registration_endpoint` of a
//! provider's [`ProviderMetadata`](crate::ProviderMetadata), and returns the [`ClientRegistrationResponse`]. Then
//! [`endpoint_builder`] turns the response into a [`TokenEndpointBuilder`], pointing at the
//! provider's other endpoints, ready for a transport to be set and `build` to be called.
//!
//! ```no_run
//! # use oath::{discovery::discover, registration};
//! # use oath_types::registration::ClientRegistrationRequest;
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let metadata = discover(&"https://auth.example.com".parse()?).await?;
//!
//! let request = ClientRegistrationRequest {
//!     redirect_uris: vec!["http://127.0.0.1:8123/callback".into()],
//!     client_name: Some("My tool".into()),
//!     token_endpoint_auth_method: Some("none".into()),
//!     ..Default::default()
//! };
//! // `None`: a provider which gates registration by network needs no token.
//! let registered = registration::register(&metadata, &request, None).await?;
//! let endpoint = registration::endpoint_builder(&metadata, &registered)?.build()?;
//! # Ok(()) }
//! ```

use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use http::{Method, Request, Uri};
use http_body_util::BodyExt as _;
use hyperdriver::Body;
use oath_types::registration::{
    ClientRegistrationRequest, ClientRegistrationResponse, RegistrationErrorResponse,
};
use tower::ServiceExt as _;

use crate::discovery::DEFAULT_TRANSPORT;
use crate::endpoint::TokenEndpointBuilder;
use crate::error::{Error, MetadataError};

pub use oath_types::registration;

/// Register a client with the provider, using a default TLS transport.
///
/// `initial_access_token` is the bearer token a provider asks for when it does not gate
/// registration by network (RFC 7591 §3).
pub async fn register(
    metadata: &crate::ProviderMetadata,
    request: &ClientRegistrationRequest,
    initial_access_token: Option<&str>,
) -> Result<ClientRegistrationResponse, Error> {
    register_with_transport(
        metadata,
        request,
        initial_access_token,
        DEFAULT_TRANSPORT.clone(),
    )
    .await
}

/// Register a client with the provider, using an injected transport. Used by tests with a
/// mock; production callers usually want [`register`].
pub async fn register_with_transport<S>(
    metadata: &crate::ProviderMetadata,
    request: &ClientRegistrationRequest,
    initial_access_token: Option<&str>,
    transport: S,
) -> Result<ClientRegistrationResponse, Error>
where
    S: tower::Service<
            http::Request<Body>,
            Response = http::Response<Body>,
            Error = hyperdriver::client::Error,
        > + Send
        + 'static,
    S::Future: Send + 'static,
{
    let url: Uri = metadata
        .endpoints
        .registration_endpoint
        .as_deref()
        .ok_or(MetadataError::MissingField("registration_endpoint"))?
        .parse()
        .map_err(|_| Error::InvalidUrl {
            raw: metadata
                .endpoints
                .registration_endpoint
                .clone()
                .unwrap_or_default(),
            field: "registration_endpoint",
        })?;

    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(url.clone())
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .header(ACCEPT, HeaderValue::from_static("application/json"));
    if let Some(token) = initial_access_token {
        let mut value =
            HeaderValue::try_from(format!("Bearer {token}")).map_err(|_| Error::InvalidUrl {
                raw: "initial access token".into(),
                field: "initial_access_token",
            })?;
        value.set_sensitive(true);
        builder = builder.header(AUTHORIZATION, value);
    }
    let body = serde_json::to_vec(request).map_err(|source| Error::Deserialize {
        source,
        body: String::new(),
        url: url.to_string(),
    })?;
    let request = builder
        .body(Body::from(body))
        .expect("registration request builds");

    let response = transport
        .oneshot(request)
        .await
        .map_err(|e| Error::Transport(api_client::Error::Request(e)))?;

    let (parts, body) = response.into_parts();
    let bytes = body
        .collect()
        .await
        .map_err(|e| Error::Transport(api_client::Error::ResponseBody(e)))?
        .to_bytes();

    if !parts.status.is_success() {
        // A refusal says why, in the RFC's shape; one from the network gate is plain.
        if let Ok(refusal) = serde_json::from_slice::<RegistrationErrorResponse>(&bytes) {
            return Err(Error::RegistrationRefused {
                status: parts.status,
                refusal,
            });
        }
        return Err(Error::BadResponse {
            status: parts.status,
            body: String::from_utf8_lossy(&bytes).into_owned(),
            url: url.to_string(),
        });
    }

    serde_json::from_slice(&bytes).map_err(|source| Error::Deserialize {
        source,
        body: String::from_utf8_lossy(&bytes).into_owned(),
        url: url.to_string(),
    })
}

/// A [`TokenEndpointBuilder`] for the client that `response` registered, at the provider that
/// `metadata` describes. Its redirect URI is the first one registered, and it has no secret:
/// the provider issues none.
pub fn endpoint_builder(
    metadata: &crate::ProviderMetadata,
    response: &ClientRegistrationResponse,
) -> Result<TokenEndpointBuilder, Error> {
    let mut builder = crate::TokenEndpoint::builder()
        .from_metadata(metadata)?
        .client_id(&response.client_id);
    if let Some(uri) = response.metadata.redirect_uris.first() {
        builder = builder.redirect_uri(uri.parse()?);
    }
    Ok(builder)
}

#[cfg(test)]
mod tests {
    use http::StatusCode;
    use oath_testing::mock::ScriptedMock;
    use oath_types::discovery::ProviderEndpoints;

    use super::*;

    fn metadata(registration: Option<&str>) -> crate::ProviderMetadata {
        let mut metadata: crate::ProviderMetadata = serde_json::from_value(serde_json::json!({
            "issuer": "https://auth.example.com",
            "token_endpoint": "https://auth.example.com/api/oauth/token",
            "authorization_endpoint": "https://auth.example.com/authorize",
        }))
        .unwrap();
        let ProviderEndpoints {
            registration_endpoint,
            ..
        } = &mut metadata.endpoints;
        *registration_endpoint = registration.map(str::to_string);
        metadata
    }

    fn request() -> ClientRegistrationRequest {
        ClientRegistrationRequest {
            redirect_uris: vec!["http://127.0.0.1:8123/cb".into()],
            client_name: Some("My tool".into()),
            ..Default::default()
        }
    }

    const ENDPOINT: &str = "https://auth.example.com/api/oauth/register";

    #[tokio::test]
    async fn registers_and_builds_an_endpoint() {
        let mock = ScriptedMock::new();
        mock.enqueue_json(
            "/api/oauth/register",
            StatusCode::CREATED,
            br#"{"client_id":"dyn-1","client_id_issued_at":5,"redirect_uris":["http://127.0.0.1:8123/cb"],"token_endpoint_auth_method":"none"}"#,
        );
        let metadata = metadata(Some(ENDPOINT));

        let response = register_with_transport(&metadata, &request(), Some("tok"), mock.clone())
            .await
            .unwrap();
        assert_eq!(response.client_id, "dyn-1");

        let sent = &mock.requests()[0];
        assert_eq!(sent.authorization.as_deref(), Some("Bearer tok"));
        let body: serde_json::Value = serde_json::from_slice(&sent.body).unwrap();
        assert_eq!(body["client_name"], "My tool");

        let endpoint = endpoint_builder(&metadata, &response)
            .unwrap()
            .transport(mock)
            .build()
            .unwrap();
        assert_eq!(endpoint.client_id(), "dyn-1");
        assert_eq!(
            endpoint.redirect_uri().map(ToString::to_string).as_deref(),
            Some("http://127.0.0.1:8123/cb")
        );
    }

    #[tokio::test]
    async fn a_provider_with_no_endpoint_is_an_error() {
        let result =
            register_with_transport(&metadata(None), &request(), None, ScriptedMock::new()).await;
        assert!(matches!(
            result,
            Err(Error::Metadata(MetadataError::MissingField(
                "registration_endpoint"
            )))
        ));
    }

    #[tokio::test]
    async fn a_refusal_says_why() {
        let mock = ScriptedMock::new();
        mock.enqueue_json(
            "/api/oauth/register",
            StatusCode::BAD_REQUEST,
            br#"{"error":"invalid_redirect_uri","error_description":"no"}"#,
        );
        let error = register_with_transport(&metadata(Some(ENDPOINT)), &request(), None, mock)
            .await
            .unwrap_err();
        let Error::RegistrationRefused { status, refusal } = error else {
            panic!("{error:?}");
        };
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            refusal.error,
            oath_types::registration::RegistrationErrorCode::InvalidRedirectUri
        );
    }

    #[tokio::test]
    async fn a_plain_refusal_is_a_bad_response() {
        let mock = ScriptedMock::new();
        mock.enqueue(
            "/api/oauth/register",
            StatusCode::FORBIDDEN,
            Default::default(),
            b"not from here".to_vec(),
        );
        let error = register_with_transport(&metadata(Some(ENDPOINT)), &request(), None, mock)
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                Error::BadResponse {
                    status: StatusCode::FORBIDDEN,
                    ..
                }
            ),
            "{error:?}"
        );
    }
}

//! A typed client for Bastion's JSON API.
//!
//! The client sends requests through whatever [`tower::Service`] it is given, so it brings no
//! transport of its own: a `hyperdriver` client reaches a server, and the server's own router
//! can be used in its tests.
//!
//! [`Client`] administers Bastion with a bearer token. [`PeopleClient`] is for a service, which
//! asks what a person may do in it.
//!
//! ```no_run
//! # use bastion_api::client::{Client, TokenSource};
//! # use bastion_api::PutClientRequest;
//! # use hyperdriver::Body;
//! # async fn register<S>(service: S) -> Result<(), Box<dyn std::error::Error>>
//! # where
//! #     S: tower::Service<http::Request<Body>, Response = http::Response<Body>> + Clone,
//! #     S::Error: std::error::Error + Send + Sync + 'static,
//! # {
//! let client = Client::new(
//!     service,
//!     "http://127.0.0.1:3000".parse()?,
//!     TokenSource::file("local-token"),
//! );
//! client
//!     .put_client(
//!         "web-app",
//!         &PutClientRequest {
//!             client_id: None,
//!             domains: vec!["app.example.com".into()],
//!             name: "Web App".into(),
//!             confidential: true,
//!             service_scopes: Default::default(),
//!             resources: Default::default(),
//!             redirect_uris: Default::default(),
//!             capabilities: Default::default(),
//!         },
//!     )
//!     .await?;
//! # Ok(())
//! # }
//! ```

mod people;

pub use self::people::PeopleClient;

use std::path::{Path, PathBuf};

use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use http::{Method, Request, StatusCode, Uri};
use http_body_util::BodyExt as _;
use hyperdriver::Body;
use oath_types::token::OAuthErrorResponse;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use secret::Secret;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tower::ServiceExt as _;

use crate::{
    CreateAccountRequest, LinkResponse, PutClientRequest, RegisterClientResponse,
    RegistrationRequest, RegistrationResponse, RegistrationToken,
};

/// What is not escaped in a path segment: the unreserved characters of RFC 3986.
const SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Where the bearer token for administrative requests comes from.
#[derive(Debug, Clone)]
pub enum TokenSource {
    /// A file holding the token, such as the one Bastion writes with `[bootstrap]`.
    ///
    /// It is read each time a request is sent, so that the server replacing the token goes
    /// unnoticed.
    File(PathBuf),

    /// A token which does not change.
    Fixed(Secret),
}

impl TokenSource {
    /// The token in the file at `path`.
    pub fn file(path: impl Into<PathBuf>) -> Self {
        Self::File(path.into())
    }

    /// The token to send now.
    fn token(&self) -> Result<Secret, Error> {
        match self {
            Self::Fixed(token) => Ok(token.clone()),
            Self::File(path) => read_token(path),
        }
    }
}

/// The token in the file, without the newline which ends it.
fn read_token(path: &Path) -> Result<Secret, Error> {
    let failed = |source| Error::TokenFile {
        path: path.to_owned(),
        source,
    };
    // A small local file, so it is read without handing it to another thread.
    let contents = Secret::from(std::fs::read_to_string(path).map_err(failed)?);
    let token = contents.revealed().trim();
    if token.is_empty() {
        return Err(failed(std::io::Error::other("the file is empty")));
    }
    Ok(Secret::from(token.to_owned()))
}

/// The body of an answer which refused a request.
#[derive(Debug, Clone)]
pub enum ErrorBody {
    /// The JSON error which the API usually answers with.
    OAuth(OAuthErrorResponse),

    /// Anything else, such as the plain text of a `422`.
    Text(String),
}

impl std::fmt::Display for ErrorBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OAuth(error) => error.fmt(f),
            Self::Text(text) => f.write_str(text),
        }
    }
}

/// Why a request did not succeed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The token could not be read from its file.
    #[error("reading the token from {}", path.display())]
    TokenFile {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        #[source]
        source: std::io::Error,
    },

    /// The request could not be made, such as from a base URL which is not one.
    #[error("building the request")]
    Request(#[source] BoxError),

    /// The request was not answered.
    #[error("sending the request")]
    Transport(#[source] BoxError),

    /// The server answered with something other than success.
    #[error("{status}: {body}")]
    Api {
        /// The status of the answer.
        status: StatusCode,
        /// What it said.
        body: ErrorBody,
    },

    /// The server answered with success, but not with what was expected.
    ///
    /// The body is left out, as it may hold a secret.
    #[error("{status}: the answer could not be understood")]
    Decode {
        /// The status of the answer.
        status: StatusCode,
        /// What was wrong with it.
        #[source]
        source: serde_json::Error,
    },
}

impl Error {
    /// The status of the server's answer, if it answered.
    pub fn status(&self) -> Option<StatusCode> {
        match self {
            Self::Api { status, .. } | Self::Decode { status, .. } => Some(*status),
            _ => None,
        }
    }
}

/// What [`Client::put_client`] found.
#[derive(Debug, Clone)]
pub enum PutClient {
    /// The client was registered.
    Created {
        /// Its secret, if it is confidential. This is the only time it is sent.
        secret: Option<Secret>,
    },

    /// A client with this id, domains and type was already registered. It was not changed.
    Existed,
}

/// A client of Bastion's JSON API, sending requests through `S`.
#[derive(Debug, Clone)]
pub struct Client<S> {
    service: S,
    base: Uri,
    token: TokenSource,
}

impl<S> Client<S> {
    /// A client of the Bastion at `base`, such as `http://127.0.0.1:3000`.
    pub fn new(service: S, base: Uri, token: TokenSource) -> Self {
        Self {
            service,
            base,
            token,
        }
    }
}

impl<S, B> Client<S>
where
    S: tower::Service<Request<Body>, Response = http::Response<B>> + Clone,
    S::Error: Into<BoxError>,
    B: http_body::Body,
    B::Error: Into<BoxError>,
{
    /// Register a client, if it is not registered. Needs `bastion:admin:clients`.
    ///
    /// Safe to repeat. A client which exists with different domains or type is refused
    /// with `409`.
    pub async fn put_client(
        &self,
        client_id: &str,
        request: &PutClientRequest,
    ) -> Result<PutClient, Error> {
        let path = format!("/api/clients/{}", utf8_percent_encode(client_id, SEGMENT));
        let token = self.token.token()?;
        let (status, body) = self.send(Method::PUT, &path, Some(&token), request).await?;
        let response: RegisterClientResponse = decode(status, &body)?;
        Ok(if status == StatusCode::CREATED {
            PutClient::Created {
                secret: response.client_secret,
            }
        } else {
            PutClient::Existed
        })
    }

    /// Replace a confidential client's secret, and return the new one. Needs
    /// `bastion:admin:clients`.
    ///
    /// The old secret stops working at once. The new one is only sent this once.
    pub async fn rotate_client_secret(&self, client_id: &str) -> Result<Secret, Error> {
        let path = format!(
            "/api/clients/{}/secret",
            utf8_percent_encode(client_id, SEGMENT)
        );
        let token = self.token.token()?;
        let (status, body) = self
            .send(Method::POST, &path, Some(&token), &serde_json::json!({}))
            .await?;
        let response: RegisterClientResponse = decode(status, &body)?;
        response.client_secret.ok_or_else(|| Error::Decode {
            status,
            source: serde::de::Error::missing_field("client_secret"),
        })
    }

    /// Create a registration link for a new account. Needs `bastion:admin:accounts`.
    ///
    /// The account exists once the link is completed.
    pub async fn create_account(
        &self,
        request: &CreateAccountRequest,
    ) -> Result<LinkResponse, Error> {
        let token = self.token.token()?;
        let (status, body) = self
            .send(Method::POST, "/api/accounts", Some(&token), request)
            .await?;
        decode(status, &body)
    }

    /// Complete a registration link by setting a password.
    ///
    /// The link is the credential, so no bearer token is sent.
    pub async fn complete_registration(
        &self,
        link: RegistrationToken,
        request: &RegistrationRequest,
    ) -> Result<RegistrationResponse, Error> {
        let path = format!("/api/register/{}", link.reveal());
        let (status, body) = self.send(Method::POST, &path, None, request).await?;
        decode(status, &body)
    }

    /// Send `body` as JSON, and return the status and body of a successful answer.
    async fn send(
        &self,
        method: Method,
        path: &str,
        token: Option<&Secret>,
        body: &impl Serialize,
    ) -> Result<(StatusCode, Vec<u8>), Error> {
        let base = self.base.to_string();
        let body = serde_json::to_vec(body).map_err(|error| Error::Request(error.into()))?;
        let mut request = Request::builder()
            .method(method)
            .uri(format!("{}{path}", base.trim_end_matches('/')))
            .header(ACCEPT, HeaderValue::from_static("application/json"))
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(token) = token {
            let value = token
                .bearer()
                .map_err(|error| Error::Request(error.into()))?;
            request = request.header(AUTHORIZATION, value);
        }
        let request = request
            .body(Body::from(body))
            .map_err(|error| Error::Request(error.into()))?;

        let response = self
            .service
            .clone()
            .oneshot(request)
            .await
            .map_err(|error| Error::Transport(error.into()))?;
        let (parts, body) = response.into_parts();
        let body = std::pin::pin!(body)
            .collect()
            .await
            .map_err(|error| Error::Transport(error.into()))?
            .to_bytes();

        let status = parts.status;
        if !status.is_success() {
            let body = serde_json::from_slice(&body).map_or_else(
                |_| ErrorBody::Text(String::from_utf8_lossy(&body).into_owned()),
                ErrorBody::OAuth,
            );
            return Err(Error::Api { status, body });
        }
        Ok((status, body.to_vec()))
    }
}

fn decode<T: DeserializeOwned>(status: StatusCode, body: &[u8]) -> Result<T, Error> {
    serde_json::from_slice(body).map_err(|source| Error::Decode { status, source })
}

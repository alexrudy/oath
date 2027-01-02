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

pub mod audit;
mod declare;
mod people;

pub use self::declare::{Action, ClientReport, Report};

/// What [`Client::apply`] does about the secret of a confidential client which exists.
/// A secret is only ever sent when it is made, so a lost one can only be replaced.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SecretPolicy {
    /// Leave it, and warn if the file which should hold it is missing.
    #[default]
    Keep,
    /// Make a new secret if the file which should hold it is missing, and write it there.
    ReplaceMissing,
    /// Make a new secret, and write it to the file, replacing what is there. The old secret
    /// stops working at once.
    Rotate,
}
pub use self::people::PeopleClient;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use http::{Method, Request, StatusCode, Uri};
use http_body_util::BodyExt as _;
use hyperdriver::Body;
use jiff::Timestamp;
use oath_types::token::OAuthErrorResponse;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use secret::Secret;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tower::ServiceExt as _;

use oath_grants::Schema;

use crate::registrar_key::RegistrarKey;
use crate::{
    ClientDetails, ClientGrants, ClientGrantsRecord, CreateAccountRequest, CreatePublisherRequest,
    LinkResponse, PatchClientRequest, PublisherCeiling, PublisherDetail, PublisherId,
    PutClientRequest, PutPublisher, RegisterClientResponse, RegistrationRequest,
    RegistrationResponse, RegistrationToken, ServiceSecretResponse,
};

/// What is not escaped in a path segment: the unreserved characters of RFC 3986.
const SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The cause of an [`Error`], shared so that the error can be cloned.
type SharedError = Arc<dyn std::error::Error + Send + Sync>;

/// `/api/clients/{id}` and what follows it.
/// The part of a path which names what `subject` may do in a client.
fn client_grants_suffix(subject: &str) -> String {
    format!(
        "/client-grants/{}",
        percent_encoding::utf8_percent_encode(subject, SEGMENT)
    )
}

fn client_path(client_id: &str, rest: &str) -> String {
    format!(
        "/api/clients/{}{rest}",
        utf8_percent_encode(client_id, SEGMENT)
    )
}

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

    /// A registrar key, which signs a short-lived token each time a request is sent.
    Key {
        /// The key.
        key: Arc<RegistrarKey>,
        /// The issuer of the Bastion the tokens are for.
        audience: String,
    },
}

impl TokenSource {
    /// The token in the file at `path`.
    pub fn file(path: impl Into<PathBuf>) -> Self {
        Self::File(path.into())
    }

    /// The registrar key in the PEM file at `path`, which is read now. Its tokens are for the
    /// Bastion whose issuer is `audience`.
    pub fn key_file(path: impl AsRef<Path>, audience: impl Into<String>) -> Result<Self, Error> {
        let path = path.as_ref();
        let failed = |source| Error::KeyFile {
            path: path.to_owned(),
            source: Arc::new(source),
        };
        let pem = Secret::from(std::fs::read_to_string(path).map_err(failed)?);
        let key = RegistrarKey::from_pem(pem.revealed())
            .map_err(|error| failed(std::io::Error::other(error)))?;
        Ok(Self::Key {
            key: Arc::new(key),
            audience: audience.into(),
        })
    }

    /// The token to send now.
    fn token(&self) -> Result<Secret, Error> {
        match self {
            Self::Fixed(token) => Ok(token.clone()),
            Self::File(path) => read_token(path),
            Self::Key { key, audience } => {
                key.sign(audience, Timestamp::now()).map_err(Error::request)
            }
        }
    }
}

/// The token in the file, without the newline which ends it.
fn read_token(path: &Path) -> Result<Secret, Error> {
    let failed = |source| Error::TokenFile {
        path: path.to_owned(),
        source: Arc::new(source),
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
            Self::Text(text) if text.trim().is_empty() => {
                f.write_str("no explanation given, so check that the URL is a Bastion server's")
            }
            Self::Text(text) => f.write_str(text),
        }
    }
}

/// Why a request did not succeed.
///
/// It can be cloned, since callers who shared one request each get its error.
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The token could not be read from its file.
    #[error("reading the token from {}", path.display())]
    TokenFile {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        #[source]
        source: Arc<std::io::Error>,
    },

    /// A registrar key could not be read from its file.
    #[error("reading the registrar key from {}", path.display())]
    KeyFile {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        #[source]
        source: Arc<std::io::Error>,
    },

    /// The request could not be made, such as from a base URL which is not one.
    #[error("building the request")]
    Request(#[source] SharedError),

    /// A secret could not be written to its file. It was sent once and is not kept, so the
    /// client's secret must be replaced.
    #[error("writing the secret to {}: it was sent once and is lost, so rotate the client's secret", path.display())]
    SecretFile {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        #[source]
        source: Arc<std::io::Error>,
    },

    /// The request was not answered.
    #[error("sending the request")]
    Transport(#[source] SharedError),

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
        source: Arc<serde_json::Error>,
    },
}

impl Error {
    fn request(source: impl Into<BoxError>) -> Self {
        Self::Request(source.into().into())
    }

    fn transport(source: impl Into<BoxError>) -> Self {
        Self::Transport(source.into().into())
    }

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
    namespace: Option<String>,
    dry_run: bool,
    secrets: SecretPolicy,
}

impl<S> Client<S> {
    /// A client of the Bastion at `base`, such as `http://127.0.0.1:3000`.
    pub fn new(service: S, base: Uri, token: TokenSource) -> Self {
        Self {
            service,
            base,
            token,
            namespace: None,
            dry_run: false,
            secrets: SecretPolicy::default(),
        }
    }

    /// Act in `namespace`, as a registrar must: it is sent as `Bastion-Namespace` with every
    /// request. An administrator's requests ignore it.
    pub fn in_namespace(mut self, namespace: impl Into<String>) -> Self {
        self.namespace = Some(namespace.into());
        self
    }

    /// What [`apply`](Client::apply) does about secrets of clients which exist. A registrar
    /// needs the `rotate_secret` operation for any but [`SecretPolicy::Keep`].
    pub fn secrets(mut self, secrets: SecretPolicy) -> Self {
        self.secrets = secrets;
        self
    }

    /// Make every check on the writes, and change nothing (`?dry_run=true`). Reads are as
    /// they are.
    pub fn dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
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
            source: Arc::new(serde::de::Error::missing_field("client_secret")),
        })
    }

    /// Give a public client a service secret, or replace the one it has, and return it. Needs
    /// `bastion:admin:clients`.
    ///
    /// The service asks about its accounts with this secret (see [`people::PeopleClient`]).
    /// The client stays public. An old secret stops working at once, and the new one is only
    /// sent this once.
    pub async fn rotate_service_secret(&self, client_id: &str) -> Result<Secret, Error> {
        let path = format!(
            "/api/clients/{}/service-secret",
            utf8_percent_encode(client_id, SEGMENT)
        );
        let token = self.token.token()?;
        let (status, body) = self
            .send(Method::POST, &path, Some(&token), &serde_json::json!({}))
            .await?;
        let response: ServiceSecretResponse = decode(status, &body)?;
        response.service_secret.ok_or_else(|| Error::Decode {
            status,
            source: Arc::new(serde::de::Error::missing_field("service_secret")),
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

    /// A client, and what it is. A client the caller may not see is `404`, as one that does not
    /// exist is.
    pub async fn get_client(&self, client_id: &str) -> Result<ClientDetails, Error> {
        let path = client_path(client_id, "");
        let (status, body) = self.call(Method::GET, &path, None::<&()>).await?;
        decode(status, &body)
    }

    /// Change what `request` names of a client. Naming the other `confidential` is `409`.
    pub async fn patch_client(
        &self,
        client_id: &str,
        request: &PatchClientRequest,
    ) -> Result<(), Error> {
        let path = client_path(client_id, "");
        self.call(Method::PATCH, &path, Some(request)).await?;
        Ok(())
    }

    /// Make a client, if it is not made (the same as [`put_client`](Self::put_client)), as a
    /// registrar or administrator. A dry run says `Created` for one which would be.
    pub async fn put_client_as(
        &self,
        client_id: &str,
        request: &PutClientRequest,
    ) -> Result<PutClient, Error> {
        let path = client_path(client_id, "");
        let (status, body) = self.call(Method::PUT, &path, Some(request)).await?;
        let response: RegisterClientResponse = decode(status, &body)?;
        Ok(if status == StatusCode::CREATED {
            PutClient::Created {
                secret: response.client_secret,
            }
        } else {
            PutClient::Existed
        })
    }

    /// The schema of the grants a client's publishers may hold, if it has one.
    pub async fn get_grants_schema(&self, client_id: &str) -> Result<Option<Schema>, Error> {
        let path = client_path(client_id, "/grants-schema");
        self.get_or_none(&path).await
    }

    /// Replace the schema of the grants a client's publishers may hold.
    pub async fn put_grants_schema(&self, client_id: &str, schema: &Schema) -> Result<(), Error> {
        let path = client_path(client_id, "/grants-schema");
        self.call(Method::PUT, &path, Some(schema)).await?;
        Ok(())
    }

    /// What other clients, acting as themselves, may do in a client.
    pub async fn list_client_grants(
        &self,
        client_id: &str,
    ) -> Result<Vec<ClientGrantsRecord>, Error> {
        let path = client_path(client_id, "/client-grants");
        let (status, body) = self.call(Method::GET, &path, None::<&()>).await?;
        decode(status, &body)
    }

    /// Set what `subject`, acting as itself, may do in a client.
    pub async fn put_client_grants(
        &self,
        client_id: &str,
        subject: &str,
        grants: &ClientGrants,
    ) -> Result<(), Error> {
        let path = client_path(client_id, &client_grants_suffix(subject));
        self.call(Method::PUT, &path, Some(grants)).await?;
        Ok(())
    }

    /// Remove what `subject` may do in a client.
    pub async fn delete_client_grants(&self, client_id: &str, subject: &str) -> Result<(), Error> {
        let path = client_path(client_id, &client_grants_suffix(subject));
        self.call(Method::DELETE, &path, None::<&()>).await?;
        Ok(())
    }

    /// What the people who manage a client may configure for its publishers, if it is set.
    pub async fn get_publisher_ceiling(
        &self,
        client_id: &str,
    ) -> Result<Option<PublisherCeiling>, Error> {
        let path = client_path(client_id, "/publisher-ceiling");
        self.get_or_none(&path).await
    }

    /// Replace what the people who manage a client may configure for its publishers.
    pub async fn put_publisher_ceiling(
        &self,
        client_id: &str,
        ceiling: &PublisherCeiling,
    ) -> Result<(), Error> {
        let path = client_path(client_id, "/publisher-ceiling");
        self.call(Method::PUT, &path, Some(ceiling)).await?;
        Ok(())
    }

    /// A client's trusted publishers.
    pub async fn list_publishers(&self, client_id: &str) -> Result<Vec<PublisherDetail>, Error> {
        let path = client_path(client_id, "/trusted-publishers");
        let (status, body) = self.call(Method::GET, &path, None::<&()>).await?;
        decode(status, &body)
    }

    /// Add a trusted publisher to a client. One with this issuer and these claims is `409`.
    pub async fn create_publisher(
        &self,
        client_id: &str,
        request: &CreatePublisherRequest,
    ) -> Result<(), Error> {
        let path = client_path(client_id, "/trusted-publishers");
        self.call(Method::POST, &path, Some(request)).await?;
        Ok(())
    }

    /// Replace a trusted publisher of a client. What the request leaves out is cleared.
    pub async fn put_publisher(
        &self,
        client_id: &str,
        publisher: PublisherId,
        request: &PutPublisher,
    ) -> Result<(), Error> {
        let path = client_path(client_id, &format!("/trusted-publishers/{publisher}"));
        self.call(Method::PUT, &path, Some(request)).await?;
        Ok(())
    }

    /// `GET` something which may not be there, which is a `404`.
    async fn get_or_none<T: DeserializeOwned>(&self, path: &str) -> Result<Option<T>, Error> {
        match self.call(Method::GET, path, None::<&()>).await {
            Ok((status, body)) => decode(status, &body).map(Some),
            Err(error) if error.status() == Some(StatusCode::NOT_FOUND) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Send `body` as JSON, and return the status and body of a successful answer.
    async fn send(
        &self,
        method: Method,
        path: &str,
        token: Option<&Secret>,
        body: &impl Serialize,
    ) -> Result<(StatusCode, Vec<u8>), Error> {
        let body = serde_json::to_vec(body).map_err(Error::request)?;
        self.exchange(method, path, token, Some(body)).await
    }

    /// Send a request as the registrar or administrator this client is, with the body if there
    /// is one, and return the status and body of a successful answer.
    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> Result<(StatusCode, Vec<u8>), Error> {
        let write = method != Method::GET;
        let body = body
            .map(|body| serde_json::to_vec(body).map_err(Error::request))
            .transpose()?;
        let token = self.token.token()?;
        let path = if write && self.dry_run {
            format!("{path}?dry_run=true")
        } else {
            path.to_owned()
        };
        self.exchange(method, &path, Some(&token), body).await
    }

    async fn exchange(
        &self,
        method: Method,
        path: &str,
        token: Option<&Secret>,
        body: Option<Vec<u8>>,
    ) -> Result<(StatusCode, Vec<u8>), Error> {
        let base = self.base.to_string();
        let body = body.unwrap_or_default();
        let mut request = Request::builder()
            .method(method)
            .uri(format!("{}{path}", base.trim_end_matches('/')))
            .header(ACCEPT, HeaderValue::from_static("application/json"))
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(namespace) = &self.namespace {
            let value = HeaderValue::from_str(namespace)
                .map_err(|_| Error::request("the namespace has characters which cannot be sent"))?;
            request = request.header("bastion-namespace", value);
        }
        if let Some(token) = token {
            let value = token.bearer().map_err(|_| {
                Error::request(
                    "the token has characters which cannot be sent, such as a line break",
                )
            })?;
            request = request.header(AUTHORIZATION, value);
        }
        let request = request.body(Body::from(body)).map_err(Error::request)?;

        let response = self
            .service
            .clone()
            .oneshot(request)
            .await
            .map_err(Error::transport)?;
        let (parts, body) = response.into_parts();
        let body = std::pin::pin!(body)
            .collect()
            .await
            .map_err(Error::transport)?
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
    serde_json::from_slice(body).map_err(|source| Error::Decode {
        status,
        source: Arc::new(source),
    })
}

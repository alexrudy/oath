//! Access extractors specific to the OAuth protocol endpoints.
//!
//! These authenticate the *parties to an OAuth exchange*, as the token, revocation,
//! introspection and userinfo endpoints need them:
//!
//! * a **client** presenting its credentials (HTTP Basic, or `client_id` and
//!   `client_secret` in the form body): [`AuthenticatedClient`], [`ValidatedClient`],
//!   [`ClientAuthentication`], and the form-reading [`AuthenticatedOAuthClient`] and
//!   [`ValidatedOAuthClient`];
//! * a **token holder** presenting an access token in the `Authorization` header or the
//!   form body (RFC 6750 sections 2.1 and 2.2): [`AuthenticatedOAuthActor`].
//!
//! They answer in the protocol's terms (a `Basic` or `Bearer` challenge on `401`).
//! Authenticating a *caller of Bastion's own API*, by session or by a scoped bearer
//! token, is not this module's job: see [`crate::auth::middleware`].

use std::borrow::Cow;

use axum::RequestExt;
use axum::extract::{FromRequest, FromRequestParts, RawForm, Request};
use axum::response::{IntoResponse, Response};
use http::request::Parts;
use oath_types::grant::ClientCredentials;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::auth::middleware::{AuthenticatedActor, actor, bearer_token};
use crate::error::{Error, Result};
use crate::server::AppState;

/// Why a bearer token was not accepted. A failure to authenticate is `401` with a
/// `Bearer` challenge (RFC 6750); anything else keeps its own status.
#[derive(Debug)]
pub struct BearerRejection(Error);

impl IntoResponse for BearerRejection {
    fn into_response(self) -> Response {
        let mut response = self.0.into_response();
        if response.status() == http::StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                http::header::WWW_AUTHENTICATE,
                http::HeaderValue::from_static(r#"Bearer realm="bastion""#),
            );
        }
        response
    }
}

impl From<Error> for BearerRejection {
    fn from(error: Error) -> Self {
        BearerRejection(error)
    }
}

/// A registered client that has authenticated with its secret.
///
/// This is a client acting as itself (a resource server asking about a token it
/// was sent, say), not for a user: see [`AuthenticatedActor`] for that. Only
/// confidential clients can authenticate, with HTTP Basic (`client_secret_basic`,
/// RFC 6749 §2.3.1).
#[derive(Debug, Clone, Serialize)]
pub struct AuthenticatedClient {
    pub client_id: String,
}

/// Why a client was not authenticated. It is `401` with a `Basic` challenge,
/// whatever the reason: the response does not say whether the client exists.
#[derive(Debug)]
pub struct ClientRejection(Error);

impl IntoResponse for ClientRejection {
    fn into_response(self) -> Response {
        let mut response = self.0.into_response();
        if response.status() == http::StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                http::header::WWW_AUTHENTICATE,
                http::HeaderValue::from_static(r#"Basic realm="bastion", charset="UTF-8""#),
            );
        }
        response
    }
}

impl From<Error> for ClientRejection {
    fn from(error: Error) -> Self {
        ClientRejection(error)
    }
}

impl FromRequestParts<AppState> for AuthenticatedClient {
    type Rejection = ClientRejection;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let creds = ClientCredentials::extract_any(&parts.headers)
            .map_err(|_| Error::unauthorized())?
            .ok_or_else(Error::unauthorized)?;

        // A client that does not exist is refused like one with the wrong secret.
        let client = state
            .oauth_manager
            .authenticate_client(&state.db, &creds)
            .await
            .map_err(|_| Error::unauthorized())?;

        Ok(client)
    }
}

/// A client's own service, asking about its accounts: a confidential client with its secret,
/// or a public client with its service secret, by HTTP Basic.
///
/// Only for such questions. A service secret does not authenticate the client to any OAuth
/// endpoint: those take [`AuthenticatedClient`].
#[derive(Debug, Clone)]
pub struct ServiceClient(pub AuthenticatedClient);

impl FromRequestParts<AppState> for ServiceClient {
    type Rejection = ClientRejection;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let creds = ClientCredentials::extract_any(&parts.headers)
            .map_err(|_| Error::unauthorized())?
            .ok_or_else(Error::unauthorized)?;

        let client = state
            .oauth_manager
            .authenticate_service(&state.db, &creds)
            .await
            .map_err(|_| Error::unauthorized())?;

        Ok(ServiceClient(client))
    }
}

#[derive(Debug, Clone)]
pub struct ValidatedClient {
    pub client_id: String,
    pub confidential: bool,
}

impl FromRequestParts<AppState> for ValidatedClient {
    type Rejection = ClientRejection;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let creds = ClientCredentials::extract_any(&parts.headers)
            .map_err(|_| Error::unauthorized())?
            .ok_or_else(Error::unauthorized)?;

        // A client that does not exist is refused like one with the wrong secret.
        let client = state
            .oauth_manager
            .validate_client(&state.db, &creds)
            .await
            .map_err(|_| Error::unauthorized())?;

        Ok(client)
    }
}

/// Represents the client authentication credentials for an OAuth request.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ClientAuthentication {
    creds: Option<ClientCredentials>,
}

impl ClientAuthentication {
    /// Finishes the client authentication process, returning an authenticated client.
    #[allow(dead_code)]
    pub async fn finish(
        self,
        state: &AppState,
        body: Option<&ClientCredentials>,
    ) -> Result<AuthenticatedClient, ClientRejection> {
        let creds = self.creds.as_ref().or(body).ok_or_else(|| {
            tracing::trace!("no client credentials presented");
            Error::unauthorized()
        })?;
        Ok(state
            .oauth_manager
            .authenticate_client(&state.db, creds)
            .await
            .map_err(|_| {
                tracing::trace!("client authentication failed");
                Error::unauthorized()
            })?)
    }
}

impl<S> FromRequestParts<S> for ClientAuthentication
where
    S: Sync + 'static,
{
    type Rejection = ClientRejection;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let creds =
            ClientCredentials::extract_any(&parts.headers).map_err(|_| Error::unauthorized())?;
        Ok(ClientAuthentication { creds })
    }
}

async fn extract_credentials<T>(req: Request) -> Result<(Option<ClientCredentials>, T), Error>
where
    T: DeserializeOwned,
{
    let mut creds = ClientCredentials::extract_any(req.headers()).map_err(|error| {
        tracing::trace!("Error extracting client credentials: {}", error);
        Error::unauthorized()
    })?;

    match req.extract().await {
        Ok(RawForm(bytes)) => {
            creds = creds.or_else(|| {
                let mut client_id = None;
                let mut client_secret = None;
                for (k, v) in form_urlencoded::parse(&bytes) {
                    match k.as_ref() {
                        "client_id" => client_id = Some(v.into_owned()),
                        "client_secret" => client_secret = Some(v.into_owned().into()),
                        _ => {}
                    }
                }

                Some(ClientCredentials {
                    client_id: client_id?,
                    client_secret,
                })
            });

            let payload: T = serde_urlencoded::from_bytes(&bytes).map_err(|error| {
                tracing::trace!("Error parsing client credentials: {}", error);
                if creds.is_none() {
                    Error::unauthorized()
                } else {
                    Error::invalid_request("unprocessable form")
                }
            })?;

            Ok((creds, payload))
        }
        Err(error) if creds.is_none() => {
            tracing::trace!("Error extracting client credentials from body: {}", error);
            Err(Error::unauthorized())
        }
        Err(error) => {
            tracing::trace!("Error extracting client credentials from body: {}", error);
            Err(Error::invalid_request("unprocessable form"))
        }
    }
}

/// Validate and authenticat the client. This will reject public clients
/// entirely.
#[derive(Debug, Clone)]
pub struct AuthenticatedOAuthClient<T>(pub AuthenticatedClient, pub T);

impl<T> FromRequest<AppState> for AuthenticatedOAuthClient<T>
where
    T: DeserializeOwned + Send + 'static,
{
    type Rejection = ClientRejection;

    async fn from_request(req: Request, state: &AppState) -> Result<Self, Self::Rejection> {
        let (creds, payload) = extract_credentials(req).await?;

        let Some(creds) = creds else {
            return Err(Error::unauthorized().into());
        };

        let client = state
            .oauth_manager
            .authenticate_client(&state.db, &creds)
            .await?;
        Ok(AuthenticatedOAuthClient(client, payload))
    }
}

/// Validate the client. For public clients, no authentication is performed.
#[derive(Debug, Clone)]
pub struct ValidatedOAuthClient<T>(pub ValidatedClient, pub T);

impl<T> FromRequest<AppState> for ValidatedOAuthClient<T>
where
    T: DeserializeOwned + Send + 'static,
{
    type Rejection = ClientRejection;

    async fn from_request(req: Request, state: &AppState) -> Result<Self, Self::Rejection> {
        let (creds, payload) = extract_credentials(req).await?;

        let Some(creds) = creds else {
            return Err(Error::unauthorized().into());
        };

        let client = state
            .oauth_manager
            .validate_client(&state.db, &creds)
            .await?;
        Ok(ValidatedOAuthClient(client, payload))
    }
}

async fn extract_actor<T>(
    req: Request,
    state: &AppState,
) -> Result<(Option<AuthenticatedActor>, T), Error>
where
    T: DeserializeOwned,
{
    let token = bearer_token(req.headers())?.map(|t| Cow::Owned(t.into()));
    let locality = state.local_policy.check(req.headers(), req.extensions());

    match req.extract().await {
        Ok(RawForm(form)) => {
            let token = token.or_else(|| {
                form_urlencoded::parse(&form)
                    .find(|(k, _)| k == "access_token")
                    .map(|(_, v)| v)
            });

            let payload = serde_urlencoded::from_bytes(&form).map_err(|error| {
                tracing::trace!("Error parsing client credentials: {}", error);
                if token.is_none() {
                    Error::unauthorized()
                } else {
                    Error::invalid_request("unprocessable form")
                }
            })?;

            if let Some(token) = token {
                let actor = actor(&token, locality, &state.access).await?;
                Ok((actor, payload))
            } else {
                Err(Error::unauthorized())
            }
        }
        Err(_) if token.is_none() => Err(Error::unauthorized()),
        Err(_) => Err(Error::invalid_request("unprocessable form")),
    }
}

/// Authenticated OAuth actor, either via a bearer token or an access token in the request body.
#[derive(Debug, Clone)]
pub struct AuthenticatedOAuthActor<T>(pub AuthenticatedActor, pub T);

impl<T> FromRequest<AppState> for AuthenticatedOAuthActor<T>
where
    T: DeserializeOwned + Send + 'static,
{
    type Rejection = BearerRejection;

    async fn from_request(req: Request, state: &AppState) -> Result<Self, Self::Rejection> {
        let (actor, payload) = extract_actor(req, state).await?;
        if let Some(actor) = actor {
            Ok(AuthenticatedOAuthActor(actor, payload))
        } else {
            Err(Error::unauthorized().into())
        }
    }
}

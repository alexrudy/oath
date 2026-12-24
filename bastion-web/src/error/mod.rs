//! Error types for Bastion OAuth2 provider

use std::borrow::Cow;

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use oath_types::token::{OAuthErrorCode, OAuthErrorResponse};
use thiserror::Error;

mod auth;
mod common;
mod oauth;

pub use auth::{AuthError, AuthErrorKind, CeremonyType};
pub use common::CommonError;
pub use oauth::OAuthError;

/// Main error type for Bastion
#[derive(Debug, Error, Clone)]
pub enum Error {
    /// OAuth-related errors
    #[error(transparent)]
    OAuth(#[from] OAuthError),

    /// Authentication and WebAuthn errors
    #[error(transparent)]
    Auth(#[from] AuthError),

    /// Common infrastructure errors
    #[error(transparent)]
    Common(#[from] CommonError),
}

impl Error {
    /// Convert error to HTTP status code
    pub fn status_code(&self) -> StatusCode {
        match self {
            Error::OAuth(e) => e.status_code(),
            Error::Auth(e) => e.status_code(),
            Error::Common(CommonError::InvalidRequest(_)) => StatusCode::BAD_REQUEST,
            Error::Common(CommonError::Csrf(_)) => StatusCode::BAD_REQUEST,
            Error::Common(CommonError::Unauthorized) => StatusCode::UNAUTHORIZED,
            Error::Common(CommonError::Forbidden | CommonError::ReauthenticationRequired) => {
                StatusCode::FORBIDDEN
            }
            Error::Common(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Convert error to OAuth2 error code
    pub fn oauth_error_code(&self) -> OAuthErrorCode {
        match self {
            Error::OAuth(e) => e.kind().clone(),
            Error::Auth(e) => e.oauth_error_code(),
            Error::Common(CommonError::InvalidRequest(_)) => OAuthErrorCode::InvalidRequest,
            Error::Common(CommonError::Csrf(_)) => OAuthErrorCode::InvalidRequest,
            Error::Common(CommonError::Unauthorized) => OAuthErrorCode::AccessDenied,
            Error::Common(CommonError::Forbidden | CommonError::ReauthenticationRequired) => {
                OAuthErrorCode::AccessDenied
            }
            Error::Common(_) => OAuthErrorCode::ServerError,
        }
    }

    /// Get a short, user-friendly description of the error
    pub fn user_description(&self) -> Cow<'static, str> {
        match self {
            Error::OAuth(e) => e.kind().description().to_owned().into(),
            Error::Auth(e) => e.kind().to_string().into(),
            Error::Common(CommonError::Unauthorized) => "Unauthorized".into(),
            Error::Common(CommonError::Forbidden) => "Forbidden".into(),
            Error::Common(CommonError::ReauthenticationRequired) => {
                "Sign out and sign in again to do this".into()
            }
            Error::Common(CommonError::InvalidRequest(_)) => "Invalid Request".into(),
            Error::Common(CommonError::Csrf(_)) => "Invalid Request".into(),
            Error::Common(_) => "Server Error".into(),
        }
    }

    /// The description that is safe to send to an API caller.
    ///
    /// `Error::invalid_request` messages describe the request itself (a
    /// missing parameter, say) and are written for the caller, so they are kept.
    /// Every other error is reduced to [`Error::user_description`]: their
    /// context and source describe what the server evaluated, not what the
    /// caller sent.
    pub fn public_description(&self) -> Cow<'static, str> {
        match self {
            Error::Common(CommonError::InvalidRequest(message)) => message.clone().into(),
            _ => self.user_description(),
        }
    }

    // Helper constructors for common error patterns

    /// A request which is wrong in the way `msg` says.
    pub fn invalid_request(msg: impl Into<String>) -> Self {
        Error::Common(CommonError::InvalidRequest(msg.into()))
    }

    /// The caller has not shown who they are.
    pub fn unauthorized() -> Self {
        Error::Common(CommonError::Unauthorized)
    }

    /// The caller may not do this.
    pub fn forbidden() -> Self {
        Error::Common(CommonError::Forbidden)
    }

    /// The person must sign in again before doing this.
    pub fn reauthentication_required() -> Self {
        Error::Common(CommonError::ReauthenticationRequired)
    }

    /// Something went wrong on the server.
    pub fn internal(msg: impl Into<String>) -> Self {
        Error::Common(CommonError::Internal(msg.into()))
    }

    /// The server is misconfigured.
    pub fn config(msg: impl Into<String>) -> Self {
        Error::Common(CommonError::Config(msg.into()))
    }

    /// A CSRF token was missing or not valid.
    pub fn csrf(msg: impl Into<String>) -> Self {
        Error::Common(CommonError::Csrf(msg.into()))
    }

    /// Mail could not be sent.
    pub fn mail(msg: impl Into<String>) -> Self {
        Error::Common(CommonError::Mail(msg.into()))
    }
}

impl Error {
    /// Render this error as the JSON body used by API (`/api`) endpoints.
    ///
    /// This is the canonical machine-readable representation
    /// (`{ "error", "error_description" }`). HTML, login-redirect and HTMX
    /// presentations are chosen by the response-rendering middleware in
    /// `crate::server`, which calls this for requests that want JSON.
    ///
    /// The description is [`Error::public_description`]: callers are told what
    /// kind of failure happened, never the internal context or source (which
    /// can name expected values, claim contents, or which check failed). The
    /// full error is logged by the middleware instead.
    pub fn as_json_response(&self) -> Response {
        let body = Json(OAuthErrorResponse {
            code: self.oauth_error_code(),
            error_description: Some(self.public_description().into()),
            error_uri: None,
        });

        (self.status_code(), body).into_response()
    }
}

/// Convert an [`enum@Error`] into an HTTP response.
///
/// The error is stashed in the response extensions with only its status code on
/// the body; the top-level middleware (`crate::server::render_errors`) removes
/// it and renders the presentation appropriate to the request (JSON for `/api`,
/// an HTML error page, a login redirect for unauthenticated navigations, or an
/// HTMX-aware response). The bare status is a safe fallback if that layer is
/// ever absent (e.g. a handler invoked directly in a test).
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let mut response = self.status_code().into_response();
        response.extensions_mut().insert(self);
        response
    }
}

impl From<bastion_store::Error> for Error {
    fn from(error: bastion_store::Error) -> Self {
        use bastion_store::Error as Store;
        Error::Common(match error {
            Store::Database(message) => CommonError::Database(message),
            Store::Serialization(message) => CommonError::Serialization(message),
            Store::Config(message) => CommonError::Config(message),
            Store::InvalidRequest(message) => CommonError::InvalidRequest(message),
            Store::Forbidden => CommonError::Forbidden,
            Store::Internal(message) => CommonError::Internal(message),
            Store::UnknownPasskey(account) => {
                return AuthError::builder(AuthErrorKind::InvalidCredentials)
                    .account_id(account)
                    .context("credential ID not found in account passkeys")
                    .build()
                    .into();
            }
        })
    }
}

// Convenience conversions from external types

impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Error::Common(CommonError::from(error))
    }
}

impl From<webauthn_rs::prelude::WebauthnError> for Error {
    fn from(error: webauthn_rs::prelude::WebauthnError) -> Self {
        Error::Auth(AuthError::from(error))
    }
}

/// Result type alias for Bastion operations
pub type Result<T, E = Error> = std::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use oath_types::token::OAuthErrorCode;

    use super::*;

    #[test]
    fn test_error_status_codes() {
        assert_eq!(
            Error::Auth(
                AuthError::builder(AuthErrorKind::AccountNotFound)
                    .email("test")
                    .build()
            )
            .status_code(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            Error::Auth(AuthError::builder(AuthErrorKind::InvalidCredentials).build())
                .status_code(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            Error::invalid_request("bad").status_code(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            Error::internal("oops").status_code(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn test_oauth_error_codes() {
        assert_eq!(
            Error::invalid_request("test").oauth_error_code(),
            OAuthErrorCode::InvalidRequest
        );
        assert_eq!(
            Error::unauthorized().oauth_error_code(),
            OAuthErrorCode::AccessDenied
        );
        assert_eq!(
            Error::OAuth(OAuthError::new(OAuthErrorCode::InvalidGrant)).oauth_error_code(),
            OAuthErrorCode::InvalidGrant
        );
    }

    #[test]
    fn test_error_conversion() {
        let oauth_err = OAuthError::builder(OAuthErrorCode::InvalidClient)
            .client_id("test")
            .build();
        let err: Error = oauth_err.into();
        assert_eq!(err.oauth_error_code(), OAuthErrorCode::InvalidClient);
    }

    #[test]
    fn test_helper_constructors() {
        let err = Error::invalid_request("test");
        assert!(matches!(err, Error::Common(CommonError::InvalidRequest(_))));

        let err = Error::unauthorized();
        assert!(matches!(err, Error::Common(CommonError::Unauthorized)));
    }
}

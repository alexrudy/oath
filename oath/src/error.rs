//! OAuth2 error types.
//!
//! [`Error`] is the crate-wide error returned by most fallible operations.
//! [`OAuthErrorResponse`] models the structured error body defined by
//! RFC 6749 §5.2.

use oath_types::token::OAuthErrorResponse;

pub use crate::identity::OIDCTokenError;

#[derive(Debug, thiserror::Error)]

/// Errors related to the provider's metadata.
pub enum MetadataError {
    /// The metadata is missing a required field.
    #[error("missing field: {0}")]
    MissingField(&'static str),

    /// The metadata URI is invalid.
    #[error(transparent)]
    InvalidUri(#[from] oath_types::uri::InvalidUri),
}

/// Errors produced by the `oath` crate.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An error from the underlying HTTP client.
    #[error(transparent)]
    Transport(#[from] api_client::Error),

    /// The server returned a non-success status without a recognizable
    /// OAuth2 error body.
    #[error("OAuth2 endpoint {url} returned HTTP {status}: {body}")]
    BadResponse {
        /// HTTP status code returned by the server.
        status: http::StatusCode,
        /// Raw response body, included for debugging.
        body: String,
        /// Target URL of the request, included for debugging.
        url: String,
    },

    /// The server refused to register a client (RFC 7591 §3.2.2).
    #[error("client registration refused (HTTP {status}): {refusal:?}")]
    RegistrationRefused {
        /// HTTP status code returned by the server.
        status: http::StatusCode,
        /// What was wrong with the request.
        refusal: oath_types::registration::RegistrationErrorResponse,
    },

    /// The server returned an OAuth2 error response per RFC 6749 §5.2.
    #[error(transparent)]
    TokenError(#[from] OAuthErrorResponse),

    /// The response body was present but could not be deserialized into
    /// the expected schema. The raw body is included for debugging.
    #[error("failed to deserialize OAuth2 response: {source}")]
    Deserialize {
        /// Underlying serde error.
        #[source]
        source: serde_json::Error,
        /// Raw response body that failed to deserialize.
        body: String,
        /// URL of the request that failed, included for debugging.
        url: String,
    },

    /// The URL provided is not valid
    #[error("invalid URL for {field}: {raw}")]
    InvalidUrl {
        /// The raw URL string that was invalid.
        raw: String,

        /// The name of the field that contained the invalid URL.
        field: &'static str,
    },

    /// The access token has expired and no refresh path is available
    /// (no refresh token stored, or the refresh attempt was rejected).
    #[error("OAuth2 token expired and could not be refreshed")]
    Expired,

    /// An error occured handling TokenEndpoint settings
    #[error(transparent)]
    Metadata(#[from] MetadataError),

    /// Polling for a device-flow access token gave up before the user
    /// completed authorization. Returned when the server's stated
    /// `expires_in` elapses without a success or an explicit error.
    #[error("device authorization flow timed out client-side")]
    DeviceFlowTimeout,

    /// [`crate::client::OAuth2Client::from_authorization_code`] was
    /// given a [`TokenSet`](oath_types::token::TokenSet) without a `refresh_token`, so
    /// no refresh strategy can be constructed.
    #[error("TokenSet has no refresh_token; cannot build a refreshable OAuth2Client")]
    NoRefreshToken,

    /// The redirect URI built from configuration (e.g. `external_origin`
    /// joined to the callback path) is not a valid URI.
    #[error("invalid redirect URI: {0}")]
    InvalidRedirectUri(#[from] http::uri::InvalidUri),

    /// An error occurred while validating the ID token.
    #[error("ID token error: {0}")]
    IDToken(#[from] OIDCTokenError),

    /// An error occurred while fetching the JWKS from the provider.
    #[error("Fetching JWKS: {0}")]
    FetchJwks(#[from] oath_jwks::Error),
}

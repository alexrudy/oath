//! OAuth2 token types.
//!
//! - [`TokenResponse`] models the wire shape returned by an OAuth2 token
//!   endpoint (RFC 6749 §5.1).
//! - [`TokenType`] is the `token_type` field of a token response.
//! - [`OAuthErrorResponse`] models the wire shape returned by an OAuth2 token
//!   endpoint when an error occurs (RFC 6749 §5.2).
//! - [`OAuthErrorCode`] is the `error` field of a token error response.

use std::convert::Infallible;
use std::str::FromStr;
use std::{fmt, ops::Deref, time::Duration};

use http::header::InvalidHeaderValue;
use http::{HeaderValue, StatusCode};
use jiff::Timestamp;
use secret::Secret;
use serde::{Deserialize, Serialize};

use crate::PreserveFields;
use crate::scopes::ScopeSet;

mod access;
mod identity;
mod introspection;

pub use self::access::OAuthClaims;
pub use self::identity::{Audience, IdentityClaims};
pub use self::introspection::{ClaimInformation, TokenInformation, TokenQuery};

/// A trait for identifying a token.
pub trait TokenIdentifier {
    /// The token ID type.
    type TokenId;

    /// Returns the token ID for this token.
    fn token_id(&self) -> Self::TokenId;
}

impl<C> TokenIdentifier for PreserveFields<C>
where
    C: TokenIdentifier,
{
    type TokenId = C::TokenId;

    fn token_id(&self) -> Self::TokenId {
        self.inner.token_id()
    }
}

impl<C> TokenIdentifier for TokenClaims<C>
where
    C: TokenIdentifier,
{
    type TokenId = C::TokenId;

    fn token_id(&self) -> Self::TokenId {
        self.custom.token_id()
    }
}

/// Token properties for JWT token generation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenProperties {
    /// Token TTL
    pub ttl: Duration,

    /// Issuer
    pub iss: String,

    /// Not-before time (duration since token issuance)
    pub nbf: Option<Duration>,
}

impl TokenProperties {
    /// Creates a new `TokenProperties` with the given issuer.
    pub fn new(iss: String, ttl: Duration) -> Self {
        Self {
            ttl,
            iss,
            nbf: None,
        }
    }

    /// Add a "Not Before" time to the token properties.
    pub fn with_nbf(&self, nbf: Option<Duration>) -> Self {
        Self {
            ttl: self.ttl,
            iss: self.iss.clone(),
            nbf,
        }
    }

    /// Add a new TTL to the token properties.
    ///
    /// Properties will never lengthen the TTL.
    pub fn with_ttl(&self, ttl: Duration) -> Self {
        Self {
            ttl: self.ttl.min(ttl),
            iss: self.iss.clone(),
            nbf: self.nbf,
        }
    }
}

/// JWT token parts in owned form.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Parts {
    /// Issuer
    pub iss: String,

    /// Expiration time (Unix timestamp)
    #[serde(with = "jaws::claims::jiff_jwt_serde")]
    pub exp: Timestamp,

    /// Issued at (Unix timestamp)
    #[serde(with = "jaws::claims::jiff_jwt_serde")]
    pub iat: Timestamp,

    /// Not-before time (Unix timestamp)
    #[serde(
        default,
        with = "jaws::claims::jiff_jwt_serde::opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub nbf: Option<Timestamp>,
}

/// JWT common claims
///
/// These claims are common to all JWTs supported
/// by oath and bastion, and hence are separated
/// into this wrapper type for consistency.
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenClaims<C> {
    /// Issuer
    pub iss: String,

    /// Expiration time (Unix timestamp)
    #[serde(with = "jaws::claims::jiff_jwt_serde")]
    #[cfg_attr(feature = "utoipa", schema(value_type = i64))]
    pub exp: Timestamp,

    /// Issued at (Unix timestamp)
    #[serde(with = "jaws::claims::jiff_jwt_serde")]
    #[cfg_attr(feature = "utoipa", schema(value_type = i64))]
    pub iat: Timestamp,

    /// Not-before time (Unix timestamp)
    #[serde(
        default,
        with = "jaws::claims::jiff_jwt_serde::opt",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<i64>))]
    pub nbf: Option<Timestamp>,

    /// Custom claims
    #[serde(flatten)]
    pub custom: C,
}

impl<C> TokenClaims<C> {
    /// Creates a new `TokenClaims`
    pub fn new_at(now: Timestamp, custom: C, props: &TokenProperties) -> Self {
        Self {
            iss: props.iss.clone(),
            exp: now + props.ttl,
            iat: now,
            nbf: props.nbf.map(|t| now + t),
            custom,
        }
    }

    /// Creates a new `TokenClaims` with the current timestamp
    pub fn new(custom: C, props: &TokenProperties) -> Self {
        Self::new_at(Timestamp::now(), custom, props)
    }

    /// Check if the token is not currently valid: either it has expired, or
    /// its not-before time has not yet been reached.
    pub fn is_expired(&self) -> bool {
        self.is_expired_at(Timestamp::now())
    }

    /// Like [`is_expired`](Self::is_expired), as of `now`.
    pub fn is_expired_at(&self, now: Timestamp) -> bool {
        now >= self.exp || self.nbf.is_some_and(|nbf| now < nbf)
    }

    /// Returns the custom claims of the token.
    pub fn into_inner(self) -> C {
        self.custom
    }

    /// Returns the parts of the token claims as a separate `Parts` struct.
    pub fn into_parts(self) -> (Parts, C) {
        (
            Parts {
                iss: self.iss,
                exp: self.exp,
                iat: self.iat,
                nbf: self.nbf,
            },
            self.custom,
        )
    }

    /// Creates a new `TokenClaims` from the given `Parts` and custom claims.
    pub fn from_parts(parts: Parts, custom: C) -> Self {
        TokenClaims {
            iss: parts.iss,
            exp: parts.exp,
            iat: parts.iat,
            nbf: parts.nbf,
            custom,
        }
    }
}

impl<C> Deref for TokenClaims<C> {
    type Target = C;

    fn deref(&self) -> &Self::Target {
        &self.custom
    }
}

impl<C> From<TokenClaims<PreserveFields<C>>> for TokenClaims<C> {
    fn from(claims: TokenClaims<PreserveFields<C>>) -> Self {
        let (parts, claims) = claims.into_parts();
        let (inner, _) = claims.into_parts();

        TokenClaims::from_parts(parts, inner)
    }
}

/// The `token_type` field of an OAuth2 token response (RFC 6749 §7.1).
///
/// `oath` only supports `Bearer` semantics today; unknown types are
/// recorded but treated like `Bearer` when used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenType {
    /// `Bearer` per RFC 6750.
    Bearer,
    /// Any token type not recognized by this crate.
    Other(String),
}

impl<'de> Deserialize<'de> for TokenType {
    fn deserialize<D>(de: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(de)?;
        Ok(if raw.eq_ignore_ascii_case("bearer") {
            TokenType::Bearer
        } else {
            TokenType::Other(raw)
        })
    }
}

impl Serialize for TokenType {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        match self {
            TokenType::Bearer => ser.serialize_str("Bearer"),
            TokenType::Other(s) => ser.serialize_str(s),
        }
    }
}

/// The kind of token returned by the token endpoint.
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
pub enum TokenKind {
    /// An access token used to make authenticated requests.
    #[serde(rename = "urn:ietf:params:oauth:token-type:access_token")]
    AccessToken,
    /// A refresh token used to obtain new access tokens.
    #[serde(rename = "urn:ietf:params:oauth:token-type:refresh_token")]
    RefreshToken,
    /// An ID token used to verify the user's identity.
    #[serde(rename = "urn:ietf:params:oauth:token-type:id_token")]
    IdToken,
    /// A generic JWT token.
    #[serde(rename = "urn:ietf:params:oauth:token-type:jwt")]
    Generic,
}

impl fmt::Display for TokenKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TokenKind::Generic => write!(f, "urn:ietf:params:oauth:token-type:jwt"),
            TokenKind::AccessToken => write!(f, "urn:ietf:params:oauth:token-type:access_token"),
            TokenKind::RefreshToken => write!(f, "urn:ietf:params:oauth:token-type:refresh_token"),
            TokenKind::IdToken => write!(f, "urn:ietf:params:oauth:token-type:id_token"),
        }
    }
}

/// Error returned when an invalid token kind is encountered.
#[derive(Debug, thiserror::Error)]
#[error("invalid token_type value")]
pub struct InvalidTokenKind;

impl FromStr for TokenKind {
    type Err = InvalidTokenKind;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "urn:ietf:params:oauth:token-type:jwt" | "jwt" => Ok(TokenKind::Generic),
            "urn:ietf:params:oauth:token-type:access_token" | "access_token" => {
                Ok(TokenKind::AccessToken)
            }
            "urn:ietf:params:oauth:token-type:refresh_token" | "refresh_token" => {
                Ok(TokenKind::RefreshToken)
            }
            "urn:ietf:params:oauth:token-type:id_token" | "id_token" => Ok(TokenKind::IdToken),
            _ => Err(InvalidTokenKind),
        }
    }
}

/// A token endpoint response (RFC 6749 §5.1).
///
/// Unknown fields are ignored. To keep a provider's extensions, deserialize into
/// `PreserveFields<TokenResponse>`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TokenResponse {
    /// The access token issued by the server.
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub access_token: Secret,

    /// The type of the token (`Bearer` by convention).
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub token_type: TokenType,

    /// Lifetime of the access token in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u64>,

    /// A refresh token that can be used to obtain new access tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub refresh_token: Option<Secret>,

    /// The scopes actually granted, as a space-separated string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub scope: Option<ScopeSet>,

    /// An OIDC ID token, if returned. Not validated by this crate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,

    /// The type of the issued token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_token_type: Option<TokenKind>,
}

/// An OAuth2 error response body (RFC 6749 §5.2).
///
/// The `error` field carries one of the well-known codes, with a free-form
/// `Other` variant for forward compatibility with provider-specific codes.
#[derive(Debug, Clone, Serialize, Deserialize, thiserror::Error)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OAuthErrorResponse {
    /// The error code returned by the server.
    #[serde(rename = "error")]
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub code: OAuthErrorCode,

    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,

    /// Optional URI pointing to a page with more information about the error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_uri: Option<String>,
}

impl fmt::Display for OAuthErrorResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code)?;
        if let Some(desc) = &self.error_description {
            write!(f, ": {desc}")?;
        }
        Ok(())
    }
}

/// Represents an unknown OAuth error code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownOAuthErrorCode(String);

impl Deref for UnknownOAuthErrorCode {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Display for UnknownOAuthErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UnknownOAuthErrorCode {}

/// OAuth2 token error codes defined in RFC 6749 §5.2
/// among others.
///
/// An Other variant for codes not yet supported by this library.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OAuthErrorCode {
    /// The request is missing or invalid
    ///
    /// **Retryable**: No - indicates client error
    /// **Action**: Fix request parameters and retry
    InvalidRequest,

    /// Client authentication failed or client not found
    ///
    /// **Retryable**: No - requires configuration fix
    /// **Action**: Verify client registration and credentials
    InvalidClient,

    /// Authorization grant (code) is invalid, expired, or revoked
    ///
    /// **Retryable**: No - user must re-authorize
    /// **Action**: Redirect user to authorization endpoint
    InvalidGrant,

    /// Redirect URI doesn't match registered client URIs
    ///
    /// **Retryable**: No - requires configuration fix
    /// **Action**: Verify client redirect URI registration
    InvalidRedirect,

    /// Authorization not found or expired
    ///
    /// **Retryable**: No - user must re-authorize
    /// **Action**: Redirect user to authorization endpoint
    AuthorizationNotFound,

    /// Client is not authorized to access the requested resource
    ///
    /// **Retryable**: No - indicates client error
    /// **Action**: Verify client authorization and retry
    UnauthorizedClient,

    /// Access is not permitted
    ///
    /// **Retryable**: No - indicates client error
    /// **Action**: Verify client authorization and retry
    AccessDenied,

    /// The request asked for no page, and the person has to sign in first (OIDC Core 3.1.2.6)
    ///
    /// **Retryable**: No - send the person again, without `prompt=none`
    /// **Action**: Redirect user to authorization endpoint
    LoginRequired,

    /// The request asked for no page, and the person has to consent first (OIDC Core 3.1.2.6)
    ///
    /// **Retryable**: No - send the person again, without `prompt=none`
    /// **Action**: Redirect user to authorization endpoint
    ConsentRequired,

    /// Server error
    ///
    /// **Retryable**: Yes - indicates server error
    /// **Action**: Retry after server maintenance
    ServerError,

    /// Temporarily unavailable - server is overloaded or under maintenance
    ///
    /// **Retryable**: Yes - indicates server error
    /// **Action**: Retry after server maintenance
    TemporarilyUnavailable,

    /// The requested grant type is not supported
    ///
    /// **Retryable**: No - indicates client error
    /// **Action**: Use a supported grant type
    UnsupportedGrantType,

    /// JWT parsing, signing, or validation failed
    ///
    /// **Retryable**: No - indicates malformed token or key mismatch
    /// **Action**: Verify JWT configuration and signing keys
    JwtError,

    /// Token type mismatch (e.g., access token used as refresh token)
    ///
    /// **Retryable**: No - client logic error
    /// **Action**: Use correct token type for operation
    InvalidTokenType,

    /// The requested scope is not permitted, or is malformed
    ///
    /// **Retryable**: No - the request asks for more than is allowed
    /// **Action**: Request a subset of the permitted scopes
    InvalidScope,

    /// The requested resource (RFC 8707) is not valid, is unknown to the server, or the
    /// client may not ask for it
    ///
    /// **Retryable**: No - the request names a resource it may not have
    /// **Action**: Request a resource the client is registered for
    InvalidTarget,

    /// Authorization pending - the user must complete an external authorization flow
    ///
    /// **Retryable**: Yes - indicates the server is temporarily unavailable
    /// **Action**: Retry after a delay
    AuthorizationPending,

    /// The device code or user code (RFC 8628 §3.5) has expired
    ///
    /// **Retryable**: No - the device flow has to start again
    /// **Action**: Start a new device authorization request
    ExpiredToken,

    /// Too many requests have been made in a short period
    ///
    /// **Retryable**: Yes - indicates the server is temporarily unavailable
    /// **Action**: Retry after a delay
    SlowDown,

    /// Any error code not recognized by this crate.
    Other(UnknownOAuthErrorCode),
}

impl OAuthErrorCode {
    /// Returns true if this error might succeed if retried
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            OAuthErrorCode::ServerError | OAuthErrorCode::TemporarilyUnavailable
        )
    }

    /// Returns true if this is a client configuration or usage error
    pub fn is_client_fault(&self) -> bool {
        match self {
            OAuthErrorCode::Other(_) => false,
            _ => !self.is_server_fault(),
        }
    }

    /// Returns true if this is a server-side error
    pub fn is_server_fault(&self) -> bool {
        matches!(
            self,
            OAuthErrorCode::TemporarilyUnavailable | OAuthErrorCode::ServerError
        )
    }

    /// Convert to HTTP status code
    pub fn status_code(&self) -> StatusCode {
        match self {
            OAuthErrorCode::InvalidClient => StatusCode::UNAUTHORIZED,
            OAuthErrorCode::AuthorizationNotFound => StatusCode::NOT_FOUND,
            OAuthErrorCode::TemporarilyUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            OAuthErrorCode::UnauthorizedClient
            | OAuthErrorCode::InvalidGrant
            | OAuthErrorCode::InvalidScope
            | OAuthErrorCode::InvalidTarget
            | OAuthErrorCode::UnsupportedGrantType
            | OAuthErrorCode::InvalidRequest
            | OAuthErrorCode::InvalidRedirect
            | OAuthErrorCode::ExpiredToken
            | OAuthErrorCode::SlowDown
            | OAuthErrorCode::LoginRequired
            | OAuthErrorCode::ConsentRequired
            | OAuthErrorCode::AuthorizationPending => StatusCode::BAD_REQUEST,
            OAuthErrorCode::AccessDenied => StatusCode::FORBIDDEN,

            OAuthErrorCode::JwtError | OAuthErrorCode::ServerError => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
            OAuthErrorCode::InvalidTokenType => StatusCode::BAD_REQUEST,
            OAuthErrorCode::Other(_) => StatusCode::BAD_REQUEST,
        }
    }
}

macro_rules! oauth_error_codes {
    ($($variant:ident => $s:literal | $d:literal),* $(,)?) => {
        impl OAuthErrorCode {

            /// The error code used in error responses.
            pub fn as_str(&self) -> &str {
                match self {
                    $(Self::$variant => $s,)*
                    Self::Other(s) => s,
                }
            }

            /// Minimal text description of the error
            pub fn description(&self) -> &str {
                match self {
                    $(Self::$variant => $d,)*
                    Self::Other(s) => s,
                }
            }
        }

        impl From<&str> for OAuthErrorCode {
            fn from(s: &str) -> Self {
                match s {
                    $($s => Self::$variant,)*
                    _ => Self::Other(UnknownOAuthErrorCode(s.to_owned())),
                }
            }
        }

        impl From<String> for OAuthErrorCode {
            fn from(s: String) -> Self {
                match s.as_str() {
                    $($s => Self::$variant,)*
                    _ => Self::Other(UnknownOAuthErrorCode(s)),
                }
            }
        }
    };
}

oauth_error_codes! {
    InvalidRequest => "invalid_request" | "invalid request",
    InvalidClient => "invalid_client" | "invalid client",
    InvalidGrant => "invalid_grant" | "invalid grant",
    InvalidRedirect => "invalid_redirect" | "invalid redirect",
    AuthorizationNotFound => "authorization_not_found" | "authorization not found",
    UnauthorizedClient => "unauthorized_client" | "unauthorized client",
    UnsupportedGrantType => "unsupported_grant_type" | "unsupported grant type",
    JwtError => "jwt_error" | "jwt error",
    InvalidTokenType => "invalid_token_type" | "invalid token type",
    InvalidScope => "invalid_scope" | "invalid scope",
    InvalidTarget => "invalid_target" | "invalid target",
    AccessDenied => "access_denied" | "access denied",
    LoginRequired => "login_required" | "login required",
    ConsentRequired => "consent_required" | "consent required",
    ServerError => "server_error" | "server error",
    TemporarilyUnavailable => "temporarily_unavailable" | "temporarily unavailable",
    AuthorizationPending => "authorization_pending" | "authorization pending",
    ExpiredToken => "expired_token" | "expired token",
    SlowDown => "slow_down" | "slow down",
}

impl FromStr for OAuthErrorCode {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(s.into())
    }
}

impl Serialize for OAuthErrorCode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for OAuthErrorCode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer).map(OAuthErrorCode::from)
    }
}

impl fmt::Display for OAuthErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OAuthErrorCode::Other(s) => f.write_str(s),
            _ => f.write_str(self.description()),
        }
    }
}

/// An OAuth2 access token.
///
/// This is the credential that gets attached to outgoing requests as a
/// `Bearer` header. It carries an optional `expires_at` so callers can
/// decide whether to refresh before using it.
#[derive(Debug, Clone)]
pub struct AccessToken {
    token: Secret,
    expires_at: Option<Timestamp>,
}

impl AccessToken {
    /// Construct a new access token with an optional absolute expiry.
    ///
    /// `expires_at` should already include any clock-drift offset the
    /// caller wants applied. To build from a relative `expires_in` value
    /// returned by an OAuth2 token endpoint, prefer
    /// [`AccessToken::from_response_at`] or `TokenSet::from(response)`.
    pub fn new(token: impl Into<Secret>, expires_at: Option<Timestamp>) -> Self {
        Self {
            token: token.into(),
            expires_at,
        }
    }

    /// Build an access token from the raw response fields, resolving
    /// `expires_in` against `received_at` and applying the clock-drift
    /// offset. Returns `expires_at = received_at + expires_in - offset`
    /// when `expires_in` is provided, otherwise `None`.
    pub fn from_response_at(
        token: Secret,
        expires_in: Option<Duration>,
        received_at: Timestamp,
        clock_drift_offset: Duration,
    ) -> Self {
        let expires_at = expires_in.map(|when| received_at + when - clock_drift_offset);
        Self { token, expires_at }
    }

    /// Inspect the absolute expiry time, if known.
    pub fn expires_at(&self) -> Option<Timestamp> {
        self.expires_at
    }

    /// Inspect the relative expiry duration, if known.
    pub fn expires_in(&self) -> Option<Duration> {
        self.expires_from(Timestamp::now())
    }

    /// Inspect the relative expiry duration, if known, from a given timestamp.
    pub fn expires_from(&self, now: Timestamp) -> Option<Duration> {
        self.expires_at.and_then(|exp| (exp - now).try_into().ok())
    }

    /// Whether this token should be considered expired at `now`.
    ///
    /// Returns `false` if the token has no recorded expiry — by RFC 6749
    /// §5.1 `expires_in` is RECOMMENDED but not REQUIRED, and a missing
    /// value means the server did not provide a lifetime hint.
    pub fn is_expired(&self, now: Timestamp) -> bool {
        matches!(self.expires_at, Some(exp) if exp <= now)
    }

    /// Reveal the underlying token text. Use sparingly.
    pub fn revealed(&self) -> &str {
        self.token.revealed()
    }

    /// Return the token as a bearer [`HeaderValue`], if available.
    pub fn bearer(&self) -> Result<HeaderValue, InvalidHeaderValue> {
        self.token.bearer()
    }

    /// Convert this token into its underlying [`Secret`].
    pub fn into_inner(self) -> Secret {
        self.token
    }
}

/// An OAuth2 refresh token.
///
/// Kept separate from [`AccessToken`] to prevent accidental swaps in
/// function signatures.
#[derive(Debug, Clone)]
pub struct RefreshToken(Secret);

impl RefreshToken {
    /// Wrap a [`Secret`] as a refresh token.
    pub fn new(secret: impl Into<Secret>) -> Self {
        Self(secret.into())
    }

    /// Reveal the underlying token text. Use only when emitting the value
    /// as part of an outbound request body.
    pub fn revealed(&self) -> &str {
        self.0.revealed()
    }

    /// Convert this refresh token into its underlying [`Secret`].
    pub fn into_inner(self) -> Secret {
        self.0
    }
}

impl From<RefreshToken> for Secret {
    fn from(token: RefreshToken) -> Self {
        token.0
    }
}

/// A processed view of a [`TokenResponse`] with an absolute expiry.
#[derive(Debug, Clone)]
pub struct TokenSet {
    /// The access token to attach to outgoing requests.
    pub access_token: AccessToken,
    /// The refresh token, if the server returned one.
    pub refresh_token: Option<RefreshToken>,
    /// The granted scopes, if the server returned them.
    pub scope: Option<ScopeSet>,
    /// The OIDC ID token, if returned.
    pub id_token: Option<String>,
}

impl TokenSet {
    /// Create a new [`TokenSet`] with the given access token and optional refresh token, scope, and ID token.
    pub fn new(
        access_token: AccessToken,
        refresh_token: Option<RefreshToken>,
        scope: Option<ScopeSet>,
        id_token: Option<String>,
    ) -> Self {
        Self {
            access_token,
            refresh_token,
            scope,
            id_token,
        }
    }

    /// Convert a [`TokenResponse`] into a [`TokenSet`], resolving
    /// `expires_in` against the supplied reception time.
    pub fn from_response_at(
        response: TokenResponse,
        received_at: Timestamp,
        clock_drift: Duration,
    ) -> Self {
        let TokenResponse {
            access_token,
            expires_in,
            refresh_token,
            scope,
            id_token,
            // `token_type` is dropped here — see TokenType docs.
            token_type: _,
            issued_token_type: _,
        } = response;

        Self {
            access_token: AccessToken::from_response_at(
                access_token,
                expires_in.map(Duration::from_secs),
                received_at,
                clock_drift,
            ),
            refresh_token: refresh_token.map(RefreshToken::new),
            scope,
            id_token,
        }
    }

    /// Convert a [`TokenResponse`] into a [`TokenSet`], resolving
    /// `expires_in` against the current time.
    pub fn from_response(response: TokenResponse, clock_drift: Duration) -> Self {
        let now = Timestamp::now();
        Self::from_response_at(response, now, clock_drift)
    }
}

#[cfg(test)]
mod tests {
    use super::OAuthErrorCode;

    #[test]
    fn the_device_flow_error_codes_round_trip() {
        for (code, name, status) in [
            (
                OAuthErrorCode::AuthorizationPending,
                "authorization_pending",
                400,
            ),
            (OAuthErrorCode::SlowDown, "slow_down", 400),
            (OAuthErrorCode::ExpiredToken, "expired_token", 400),
            (OAuthErrorCode::AccessDenied, "access_denied", 403),
            (OAuthErrorCode::LoginRequired, "login_required", 400),
            (OAuthErrorCode::ConsentRequired, "consent_required", 400),
        ] {
            assert_eq!(code.as_str(), name);
            assert_eq!(OAuthErrorCode::from(name), code);
            assert_eq!(code.status_code().as_u16(), status);
            assert!(!code.is_server_fault());
        }
    }

    use crate::{PreserveFields, Scope};

    use super::*;
    use secret::Secret;
    use uuid::Uuid;

    const CLOCK_DRIFT_OFFSET: Duration = Duration::from_mins(1);
    const MAX_TOKEN_TTL: Duration = Duration::from_hours(24 * 7);

    #[test]
    fn access_token_with_no_expiry_is_never_expired() {
        let tok = AccessToken::new(Secret::from("abc"), None);
        assert!(!tok.is_expired(Timestamp::now()));
    }

    #[test]
    fn access_token_expires_at_offset_subtracts_drift() {
        let received = Timestamp::UNIX_EPOCH;
        let tok = AccessToken::from_response_at(
            Secret::from("abc"),
            Some(Duration::from_mins(10)),
            received,
            CLOCK_DRIFT_OFFSET,
        );
        let expected = received + Duration::from_mins(10) - CLOCK_DRIFT_OFFSET;
        assert_eq!(tok.expires_at(), Some(expected));
    }

    #[test]
    fn access_token_is_expired_after_expires_at() {
        let received = Timestamp::UNIX_EPOCH;
        let tok = AccessToken::from_response_at(
            Secret::from("abc"),
            Some(Duration::from_mins(1)),
            received,
            CLOCK_DRIFT_OFFSET,
        );
        // 60s lifetime minus 60s drift = 0s effective; receiver == expiry.
        assert!(tok.is_expired(received));
        // And of course any time later than that.
        assert!(tok.is_expired(received + Duration::from_secs(1)));
    }

    #[test]
    fn access_token_is_fresh_before_expires_at() {
        let received = Timestamp::UNIX_EPOCH;
        let tok = AccessToken::from_response_at(
            Secret::from("abc"),
            Some(Duration::from_mins(10)),
            received,
            CLOCK_DRIFT_OFFSET,
        );
        assert!(!tok.is_expired(received));
        assert!(!tok.is_expired(received + Duration::from_secs(60)));
    }

    #[test]
    fn access_token_missing_expires_in_yields_no_expiry() {
        let tok = AccessToken::from_response_at(
            Secret::from("abc"),
            None,
            Timestamp::UNIX_EPOCH,
            CLOCK_DRIFT_OFFSET,
        );
        assert!(tok.expires_at().is_none());
    }

    #[test]
    fn token_type_bearer_case_insensitive() {
        let bearer: TokenType = serde_json::from_str("\"Bearer\"").unwrap();
        assert_eq!(bearer, TokenType::Bearer);
        let lowercase: TokenType = serde_json::from_str("\"bearer\"").unwrap();
        assert_eq!(lowercase, TokenType::Bearer);
    }

    #[test]
    fn token_type_unknown_falls_into_other() {
        let other: TokenType = serde_json::from_str("\"MAC\"").unwrap();
        assert_eq!(other, TokenType::Other("MAC".into()));
    }

    #[test]
    fn token_response_minimal() {
        let body = r#"{
            "access_token": "abc",
            "token_type": "Bearer"
        }"#;
        let resp: TokenResponse = serde_json::from_str(body).unwrap();
        assert_eq!(resp.access_token.revealed(), "abc");
        assert_eq!(resp.token_type, TokenType::Bearer);
        assert!(resp.expires_in.is_none());
        assert!(resp.refresh_token.is_none());
        assert!(resp.scope.is_none());
        assert!(resp.id_token.is_none());
    }

    #[test]
    fn token_response_full() {
        let body = r#"{
            "access_token": "atok",
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": "rtok",
            "scope": "read write",
            "id_token": "header.payload.sig",
            "vendor_field": "vendor_value"
        }"#;
        let resp: PreserveFields<TokenResponse> = serde_json::from_str(body).unwrap();
        assert_eq!(resp.as_ref().access_token.revealed(), "atok");
        assert_eq!(resp.as_ref().expires_in, Some(3600));
        assert_eq!(
            resp.as_ref().refresh_token.as_ref().unwrap().revealed(),
            "rtok"
        );
        assert_eq!(
            resp.as_ref().scope.as_ref().unwrap().to_string(),
            "read write"
        );
        assert_eq!(
            resp.as_ref().id_token.as_deref(),
            Some("header.payload.sig")
        );
        assert_eq!(
            resp.extra.get("vendor_field"),
            Some(&serde_json::Value::String("vendor_value".into())),
        );
    }

    #[test]
    fn tokenset_from_response_applies_offset() {
        let resp = TokenResponse {
            access_token: Secret::from("a"),
            token_type: TokenType::Bearer,
            expires_in: Some(120),
            refresh_token: Some(Secret::from("r")),
            scope: None,
            id_token: None,
            issued_token_type: None,
        };
        let received = Timestamp::UNIX_EPOCH;
        let set = TokenSet::from_response_at(resp, received, CLOCK_DRIFT_OFFSET);

        let expected = received + Duration::from_secs(120) - CLOCK_DRIFT_OFFSET;
        assert_eq!(set.access_token.expires_at(), Some(expected));
        assert!(set.refresh_token.is_some());
    }

    #[test]
    fn deserialize_known_codes() {
        for (s, expected) in [
            ("invalid_request", OAuthErrorCode::InvalidRequest),
            ("invalid_client", OAuthErrorCode::InvalidClient),
            ("invalid_grant", OAuthErrorCode::InvalidGrant),
            ("unauthorized_client", OAuthErrorCode::UnauthorizedClient),
            (
                "unsupported_grant_type",
                OAuthErrorCode::UnsupportedGrantType,
            ),
            ("invalid_scope", OAuthErrorCode::InvalidScope),
            ("invalid_target", OAuthErrorCode::InvalidTarget),
        ] {
            let json = format!("\"{s}\"");
            let parsed: OAuthErrorCode = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(
                expected.status_code().is_server_error(),
                expected.is_server_fault()
            )
        }
    }

    #[test]
    fn deserialize_unknown_code_falls_into_other() {
        let parsed: OAuthErrorCode = serde_json::from_str("\"vendor_specific_error\"").unwrap();
        assert_eq!(
            parsed,
            OAuthErrorCode::Other(UnknownOAuthErrorCode("vendor_specific_error".into()))
        );
    }

    #[test]
    fn deserialize_full_response() {
        let body = r#"{
            "error": "invalid_grant",
            "error_description": "refresh token expired",
            "error_uri": "https://example.com/docs/errors#invalid_grant"
        }"#;
        let parsed: OAuthErrorResponse = serde_json::from_str(body).unwrap();
        assert_eq!(parsed.code, OAuthErrorCode::InvalidGrant);
        assert_eq!(
            parsed.error_description.as_deref(),
            Some("refresh token expired")
        );
        assert_eq!(
            parsed.error_uri.as_deref(),
            Some("https://example.com/docs/errors#invalid_grant"),
        );
    }

    #[test]
    fn deserialize_minimal_response() {
        let parsed: OAuthErrorResponse =
            serde_json::from_str(r#"{"error":"invalid_scope"}"#).unwrap();
        assert_eq!(parsed.code, OAuthErrorCode::InvalidScope);
        assert!(parsed.error_description.is_none());
        assert!(parsed.error_uri.is_none());
    }

    #[test]
    fn display_includes_description_when_present() {
        let resp = OAuthErrorResponse {
            code: OAuthErrorCode::InvalidGrant,
            error_description: Some("token expired".into()),
            error_uri: None,
        };
        assert_eq!(resp.to_string(), "invalid grant: token expired");
    }

    #[test]
    fn display_without_description() {
        let resp = OAuthErrorResponse {
            code: OAuthErrorCode::InvalidGrant,
            error_description: None,
            error_uri: None,
        };
        assert_eq!(resp.to_string(), "invalid grant");
    }

    #[test]
    fn test_token_expiry() {
        let mut claims = TokenClaims::new(
            OAuthClaims::access_token("user-123".to_string(), "my-app".to_string(), None),
            &TokenProperties::new("https://auth.example.com".to_string(), MAX_TOKEN_TTL)
                .with_ttl(Duration::ZERO),
        );

        // Expired 1 minute ago
        claims.exp -= Duration::from_mins(1);

        assert!(claims.is_expired());
    }

    #[test]
    fn test_token_pair() {
        let pair = TokenSet::new(
            AccessToken::new("access_token_value", Some(Timestamp::UNIX_EPOCH)),
            Some(RefreshToken::new("refresh_token_value")),
            Some("openid".parse().unwrap()),
            None,
        );

        assert_eq!(pair.access_token.revealed(), "access_token_value");
        assert_eq!(
            pair.refresh_token.unwrap().revealed(),
            "refresh_token_value"
        );
    }

    #[test]
    fn test_token_serialization() {
        let claims = TokenClaims::new(
            OAuthClaims::access_token(
                "user-123".to_string(),
                "my-app".to_string(),
                Some("openid".parse().unwrap()),
            ),
            &TokenProperties::new("https://auth.example.com".to_string(), MAX_TOKEN_TTL)
                .with_ttl(Duration::from_hours(1)),
        );

        let json = serde_json::to_string(&claims).unwrap();
        let deserialized: OAuthClaims = serde_json::from_str(&json).unwrap();

        assert_eq!(claims.sub, deserialized.sub);
        assert_eq!(claims.jti, deserialized.jti);
        assert_eq!(claims.token_type, deserialized.token_type);
    }

    #[test]
    fn test_account_id_is_the_subject_when_it_is_an_account() {
        let id = Uuid::now_v7();
        let claims = TokenClaims::new(
            OAuthClaims::access_token(id.to_string(), "aud".into(), None),
            &TokenProperties::new("iss".into(), MAX_TOKEN_TTL).with_ttl(Duration::from_hours(1)),
        );
        assert_eq!(claims.account_id(), Some(id));

        let workload = TokenClaims::new(
            OAuthClaims::access_token("workload:github:1".into(), "aud".into(), None),
            &TokenProperties::new("iss".into(), MAX_TOKEN_TTL).with_ttl(Duration::from_hours(1)),
        );
        assert_eq!(workload.account_id(), None);
    }

    #[test]
    fn test_has_scope() {
        let claims = TokenClaims::new(
            OAuthClaims::access_token(
                "sub".into(),
                "aud".into(),
                Some("openid publish".parse().unwrap()),
            ),
            &TokenProperties::new("iss".into(), MAX_TOKEN_TTL).with_ttl(Duration::from_hours(1)),
        );
        assert!(claims.has_scope(&Scope::OPENID));
        assert!(!claims.has_scope(&Scope::EMAIL));

        let none = TokenClaims::new(
            OAuthClaims::access_token("sub".into(), "aud".into(), None),
            &TokenProperties::new("iss".into(), MAX_TOKEN_TTL).with_ttl(Duration::from_hours(1)),
        );
        assert!(!none.has_scope(&Scope::OPENID));
    }

    #[test]
    fn test_id_token_claims_serialization() {
        let claims = TokenClaims::new(
            IdentityClaims {
                sub: "user-uuid".to_string(),
                aud: "my-app".into(),
                nonce: Some("nonce-1".to_string()),
                email: Some("test@example.com".to_string()),
                email_verified: Some(true),
                ..Default::default()
            },
            &TokenProperties::new("iss".into(), MAX_TOKEN_TTL).with_ttl(Duration::from_hours(1)),
        );

        let json = serde_json::to_string(&claims).unwrap();
        let back: IdentityClaims = serde_json::from_str(&json).unwrap();

        assert_eq!(back.sub, "user-uuid");
        assert_eq!(back.aud, "my-app");
        assert_eq!(back.nonce.as_deref(), Some("nonce-1"));
        assert_eq!(back.email.as_deref(), Some("test@example.com"));
        assert_eq!(back.email_verified, Some(true));
        // Omitted optional claims must not be serialized
        assert!(!json.contains("auth_time"));
    }

    #[test]
    fn claims_without_not_before_omit_the_nbf_key() {
        let claims = TokenClaims::new_at(
            Timestamp::UNIX_EPOCH,
            IdentityClaims {
                sub: "user-uuid".to_string(),
                aud: "my-app".into(),
                ..Default::default()
            },
            &TokenProperties::new("iss".into(), MAX_TOKEN_TTL),
        );

        let json = serde_json::to_value(&claims).unwrap();
        assert!(json.get("nbf").is_none(), "unexpected nbf in {json}");

        let (parts, _) = claims.into_parts();
        let json = serde_json::to_value(&parts).unwrap();
        assert!(json.get("nbf").is_none(), "unexpected nbf in {json}");
    }

    #[test]
    fn claims_with_not_before_serialize_it_as_a_number_and_round_trip() {
        let now = Timestamp::UNIX_EPOCH + Duration::from_secs(1_000);
        let props = TokenProperties::new("iss".into(), MAX_TOKEN_TTL)
            .with_nbf(Some(Duration::from_secs(60)));
        let claims = TokenClaims::new_at(
            now,
            IdentityClaims {
                sub: "user-uuid".to_string(),
                aud: "my-app".into(),
                ..Default::default()
            },
            &props,
        );

        let json = serde_json::to_value(&claims).unwrap();
        assert_eq!(json["nbf"], serde_json::json!(1_060));

        let back: TokenClaims<IdentityClaims> = serde_json::from_value(json).unwrap();
        assert_eq!(back.nbf, Some(now + Duration::from_secs(60)));
    }

    #[test]
    fn null_not_before_deserializes_to_none() {
        // Tokens issued before nbf was omitted carry `"nbf": null`.
        let json = serde_json::json!({
            "iss": "iss",
            "exp": 2_000,
            "iat": 1_000,
            "nbf": null,
            "sub": "user-uuid",
            "aud": "my-app",
        });

        let claims: TokenClaims<IdentityClaims> = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(claims.nbf, None);

        let parts: Parts = serde_json::from_value(json).unwrap();
        assert_eq!(parts.nbf, None);
    }
}

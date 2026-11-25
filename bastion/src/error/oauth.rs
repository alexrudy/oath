//! OAuth-specific errors

use axum::http::StatusCode;
use std::backtrace::Backtrace;
use std::error::Error as StdError;
use std::fmt;
use tracing_error::SpanTrace;

/// OAuth error kinds - semantic categorization aligned with RFC 6749
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OAuthErrorKind {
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

    /// Token generation or validation failed
    ///
    /// **Retryable**: Maybe - depends on underlying cause
    /// **Action**: Check JWT signing keys and configuration
    TokenError,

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
}

impl OAuthErrorKind {
    /// Returns true if this error might succeed if retried
    pub fn is_retryable(&self) -> bool {
        matches!(self, OAuthErrorKind::TokenError)
    }

    /// Returns true if this is a client configuration or usage error
    pub fn is_client_fault(&self) -> bool {
        matches!(
            self,
            OAuthErrorKind::InvalidClient
                | OAuthErrorKind::InvalidGrant
                | OAuthErrorKind::InvalidScope
                | OAuthErrorKind::InvalidRedirect
                | OAuthErrorKind::InvalidTokenType
                | OAuthErrorKind::JwtError
        )
    }

    /// Returns true if this is a server-side error
    pub fn is_server_fault(&self) -> bool {
        matches!(self, OAuthErrorKind::TokenError)
    }

    /// Convert to OAuth2 error code (RFC 6749)
    pub fn oauth_error_code(&self) -> &'static str {
        match self {
            OAuthErrorKind::InvalidClient => "invalid_client",
            OAuthErrorKind::InvalidGrant => "invalid_grant",
            OAuthErrorKind::InvalidScope => "invalid_scope",
            OAuthErrorKind::InvalidRedirect => "invalid_request",
            OAuthErrorKind::AuthorizationNotFound => "invalid_grant",
            OAuthErrorKind::TokenError => "server_error",
            OAuthErrorKind::JwtError => "invalid_token",
            OAuthErrorKind::InvalidTokenType => "invalid_token",
        }
    }

    /// Convert to HTTP status code
    pub fn status_code(&self) -> StatusCode {
        match self {
            OAuthErrorKind::InvalidClient | OAuthErrorKind::AuthorizationNotFound => {
                StatusCode::NOT_FOUND
            }
            OAuthErrorKind::InvalidRedirect => StatusCode::UNAUTHORIZED,
            OAuthErrorKind::InvalidGrant | OAuthErrorKind::InvalidScope => StatusCode::BAD_REQUEST,
            OAuthErrorKind::TokenError | OAuthErrorKind::JwtError => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
            OAuthErrorKind::InvalidTokenType => StatusCode::BAD_REQUEST,
        }
    }

    pub fn description(&self) -> &str {
        match self {
            OAuthErrorKind::InvalidClient => "invalid client",
            OAuthErrorKind::InvalidGrant => "invalid grant",
            OAuthErrorKind::InvalidRedirect => "invalid redirect",
            OAuthErrorKind::InvalidScope => "invalid scope",
            OAuthErrorKind::AuthorizationNotFound => "authorization not found",
            OAuthErrorKind::TokenError => "token error",
            OAuthErrorKind::JwtError => "jwt error",
            OAuthErrorKind::InvalidTokenType => "invalid token type",
        }
    }
}

impl fmt::Display for OAuthErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OAuthErrorKind::InvalidClient => write!(f, "invalid client"),
            OAuthErrorKind::InvalidGrant => write!(f, "invalid grant"),
            OAuthErrorKind::InvalidScope => write!(f, "invalid scope"),
            OAuthErrorKind::InvalidRedirect => write!(f, "invalid redirect"),
            OAuthErrorKind::AuthorizationNotFound => write!(f, "authorization not found"),
            OAuthErrorKind::TokenError => write!(f, "token error"),
            OAuthErrorKind::JwtError => write!(f, "jwt error"),
            OAuthErrorKind::InvalidTokenType => write!(f, "invalid token type"),
        }
    }
}

/// Diagnostic traces for OAuth errors
#[derive(Debug)]
struct ErrorTrace {
    backtrace: Backtrace,
    span_trace: SpanTrace,
}

impl ErrorTrace {
    #[track_caller]
    fn capture() -> Self {
        ErrorTrace {
            backtrace: Backtrace::capture(),
            span_trace: SpanTrace::capture(),
        }
    }
}

/// OAuth-specific error with rich context
pub struct OAuthError {
    kind: OAuthErrorKind,
    info: Box<OAuthErrorInfo>,
}

#[derive(Debug)]
struct OAuthErrorInfo {
    client_id: Option<String>,
    redirect_uri: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    context: Option<String>,
    source: Option<Box<dyn StdError + Send + Sync + 'static>>,
    traces: Box<ErrorTrace>,
}

impl Clone for OAuthErrorInfo {
    fn clone(&self) -> Self {
        Self {
            client_id: self.client_id.clone(),
            redirect_uri: self.redirect_uri.clone(),
            scope: self.scope.clone(),
            state: self.state.clone(),
            context: self.context.clone(),
            source: self.source.as_ref().map(|e| e.to_string().into()),
            traces: Box::new(ErrorTrace::capture()),
        }
    }
}

impl OAuthError {
    /// Create a new OAuth error
    #[track_caller]
    pub fn new(kind: OAuthErrorKind) -> Self {
        Self {
            kind,
            info: Box::new(OAuthErrorInfo {
                client_id: None,
                redirect_uri: None,
                scope: None,
                state: None,
                context: None,
                source: None,
                traces: Box::new(ErrorTrace::capture()),
            }),
        }
    }

    /// Create a new OAuth error with a source error
    #[track_caller]
    pub fn with_source<E>(kind: OAuthErrorKind, source: E) -> Self
    where
        E: Into<Box<dyn StdError + Send + Sync + 'static>>,
    {
        Self {
            kind,
            info: Box::new(OAuthErrorInfo {
                client_id: None,
                redirect_uri: None,
                scope: None,
                state: None,
                context: None,
                source: Some(source.into()),
                traces: Box::new(ErrorTrace::capture()),
            }),
        }
    }

    /// Start building an OAuth error with context
    pub fn builder(kind: OAuthErrorKind) -> OAuthErrorBuilder {
        OAuthErrorBuilder::new(kind)
    }

    // Accessor methods
    pub fn kind(&self) -> OAuthErrorKind {
        self.kind
    }

    pub fn client_id(&self) -> Option<&str> {
        self.info.client_id.as_deref()
    }

    pub fn redirect_uri(&self) -> Option<&str> {
        self.info.redirect_uri.as_deref()
    }

    pub fn scope(&self) -> Option<&str> {
        self.info.scope.as_deref()
    }

    pub fn state(&self) -> Option<&str> {
        self.info.state.as_deref()
    }

    pub fn context(&self) -> Option<&str> {
        self.info.context.as_deref()
    }

    pub fn backtrace(&self) -> &Backtrace {
        &self.info.traces.backtrace
    }

    pub fn span_trace(&self) -> &SpanTrace {
        &self.info.traces.span_trace
    }

    // Actionability methods
    pub fn is_retryable(&self) -> bool {
        self.kind.is_retryable()
    }

    pub fn is_client_fault(&self) -> bool {
        self.kind.is_client_fault()
    }

    pub fn is_server_fault(&self) -> bool {
        self.kind.is_server_fault()
    }

    /// Convert to OAuth2 error code (RFC 6749)
    pub fn oauth_error_code(&self) -> &'static str {
        self.kind.oauth_error_code()
    }

    /// Convert to HTTP status code
    pub fn status_code(&self) -> StatusCode {
        self.kind.status_code()
    }
}

impl fmt::Debug for OAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("OAuthError");
        debug.field("kind", &self.kind);

        if let Some(ref client_id) = self.info.client_id {
            debug.field("client_id", client_id);
        }
        if let Some(ref redirect_uri) = self.info.redirect_uri {
            debug.field("redirect_uri", redirect_uri);
        }
        if let Some(ref scope) = self.info.scope {
            debug.field("scope", scope);
        }
        if let Some(ref state) = self.info.state {
            debug.field("state", state);
        }
        if let Some(ref context) = self.info.context {
            debug.field("context", context);
        }
        if let Some(ref source) = self.info.source {
            debug.field("source", source);
        }

        debug.finish()
    }
}

impl fmt::Display for OAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OAuth error [{}]", self.kind)?;

        if let Some(ref client_id) = self.info.client_id {
            write!(f, " (client: {})", client_id)?;
        }
        if let Some(ref redirect_uri) = self.info.redirect_uri {
            write!(f, " (redirect: {})", redirect_uri)?;
        }
        if let Some(ref scope) = self.info.scope {
            write!(f, " (scope: {})", scope)?;
        }
        if let Some(ref context) = self.info.context {
            write!(f, " ({})", context)?;
        }

        if let Some(ref source) = self.info.source {
            write!(f, ": {}", source)?;
        }

        Ok(())
    }
}

impl StdError for OAuthError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.info
            .source
            .as_ref()
            .map(|e| &**e as &(dyn StdError + 'static))
    }
}

impl Clone for OAuthError {
    fn clone(&self) -> Self {
        // Clone everything except traces (re-capture them)
        Self {
            kind: self.kind,
            info: self.info.clone(),
        }
    }
}

/// Builder for constructing OAuth errors with rich context
#[derive(Debug)]
pub struct OAuthErrorBuilder {
    kind: OAuthErrorKind,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    context: Option<String>,
    source: Option<Box<dyn StdError + Send + Sync + 'static>>,
}

impl OAuthErrorBuilder {
    pub fn new(kind: OAuthErrorKind) -> Self {
        Self {
            kind,
            client_id: None,
            redirect_uri: None,
            scope: None,
            state: None,
            context: None,
            source: None,
        }
    }

    pub fn client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());
        self
    }

    pub fn redirect_uri(mut self, redirect_uri: impl Into<String>) -> Self {
        self.redirect_uri = Some(redirect_uri.into());
        self
    }

    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    pub fn state(mut self, state: impl Into<String>) -> Self {
        self.state = Some(state.into());
        self
    }

    pub fn context(mut self, context: impl Into<String>) -> Self {
        self.context = Some(context.into());
        self
    }

    pub fn source<E>(mut self, error: E) -> Self
    where
        E: Into<Box<dyn StdError + Send + Sync + 'static>>,
    {
        self.source = Some(error.into());
        self
    }

    #[track_caller]
    pub fn build(self) -> OAuthError {
        OAuthError {
            kind: self.kind,
            info: Box::new(OAuthErrorInfo {
                client_id: self.client_id,
                redirect_uri: self.redirect_uri,
                scope: self.scope,
                state: self.state,
                context: self.context,
                source: self.source,
                traces: Box::new(ErrorTrace::capture()),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_oauth_error_codes() {
        assert_eq!(
            OAuthErrorKind::InvalidClient.oauth_error_code(),
            "invalid_client"
        );
        assert_eq!(
            OAuthErrorKind::InvalidGrant.oauth_error_code(),
            "invalid_grant"
        );
        assert_eq!(
            OAuthErrorKind::TokenError.oauth_error_code(),
            "server_error"
        );
    }

    #[test]
    fn test_oauth_status_codes() {
        assert_eq!(
            OAuthErrorKind::InvalidClient.status_code(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            OAuthErrorKind::InvalidRedirect.status_code(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            OAuthErrorKind::InvalidGrant.status_code(),
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn test_retryability() {
        assert!(!OAuthErrorKind::InvalidClient.is_retryable());
        assert!(!OAuthErrorKind::InvalidGrant.is_retryable());
        assert!(OAuthErrorKind::TokenError.is_retryable());
    }

    #[test]
    fn test_fault_classification() {
        assert!(OAuthErrorKind::InvalidClient.is_client_fault());
        assert!(!OAuthErrorKind::InvalidClient.is_server_fault());
        assert!(OAuthErrorKind::TokenError.is_server_fault());
        assert!(!OAuthErrorKind::TokenError.is_client_fault());
    }

    #[test]
    fn test_builder() {
        let error = OAuthError::builder(OAuthErrorKind::InvalidClient)
            .client_id("test-client")
            .redirect_uri("https://example.com/callback")
            .context("during authorization")
            .build();

        assert_eq!(error.kind(), OAuthErrorKind::InvalidClient);
        assert_eq!(error.client_id(), Some("test-client"));
        assert_eq!(error.redirect_uri(), Some("https://example.com/callback"));
        assert_eq!(error.context(), Some("during authorization"));
    }

    #[test]
    fn test_display() {
        let error = OAuthError::builder(OAuthErrorKind::InvalidClient)
            .client_id("test-client")
            .context("token exchange")
            .build();

        let display = error.to_string();
        assert!(display.contains("invalid client"));
        assert!(display.contains("test-client"));
        assert!(display.contains("token exchange"));
    }

    #[test]
    fn test_clone() {
        let error = OAuthError::builder(OAuthErrorKind::InvalidClient)
            .client_id("test")
            .build();
        let cloned = error.clone();
        assert_eq!(error.kind(), cloned.kind());
        assert_eq!(error.client_id(), cloned.client_id());
    }
}

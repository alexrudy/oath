//! OAuth-specific errors

use axum::http::StatusCode;
use oath_types::token::OAuthErrorCode;
use std::backtrace::Backtrace;
use std::error::Error as StdError;
use std::fmt;
use tracing_error::SpanTrace;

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
    kind: OAuthErrorCode,
    info: Box<OAuthErrorInfo>,
}

#[derive(Debug)]
struct OAuthErrorInfo {
    client_id: Option<String>,
    redirect_uri: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    context: Option<String>,
    status: Option<StatusCode>,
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
            status: self.status,
            source: self.source.as_ref().map(|e| e.to_string().into()),
            traces: Box::new(ErrorTrace::capture()),
        }
    }
}

impl OAuthError {
    /// Create a new OAuth error
    #[track_caller]
    pub fn new(kind: OAuthErrorCode) -> Self {
        Self {
            kind,
            info: Box::new(OAuthErrorInfo {
                client_id: None,
                redirect_uri: None,
                scope: None,
                state: None,
                context: None,
                status: None,
                source: None,
                traces: Box::new(ErrorTrace::capture()),
            }),
        }
    }

    /// Create a new OAuth error with a source error
    #[track_caller]
    pub fn with_source<E>(kind: OAuthErrorCode, source: E) -> Self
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
                status: None,
                source: Some(source.into()),
                traces: Box::new(ErrorTrace::capture()),
            }),
        }
    }

    /// Start building an OAuth error with context
    pub fn builder(kind: OAuthErrorCode) -> OAuthErrorBuilder {
        OAuthErrorBuilder::new(kind)
    }

    // Accessor methods
    /// Get the OAuth Error Code
    pub fn kind(&self) -> &OAuthErrorCode {
        &self.kind
    }

    /// Get the client ID for request that caused the OAuth error
    pub fn client_id(&self) -> Option<&str> {
        self.info.client_id.as_deref()
    }

    /// Get the redirect URI for request that caused the OAuth error
    pub fn redirect_uri(&self) -> Option<&str> {
        self.info.redirect_uri.as_deref()
    }

    /// Get the scope for request that caused the OAuth error
    pub fn scope(&self) -> Option<&str> {
        self.info.scope.as_deref()
    }

    /// Get the state for request that caused the OAuth error
    pub fn state(&self) -> Option<&str> {
        self.info.state.as_deref()
    }

    /// Get the error context message
    pub fn context(&self) -> Option<&str> {
        self.info.context.as_deref()
    }

    /// Get the error backtrace
    pub fn backtrace(&self) -> &Backtrace {
        &self.info.traces.backtrace
    }

    /// Get the error span trace
    pub fn span_trace(&self) -> &SpanTrace {
        &self.info.traces.span_trace
    }

    // Actionability methods
    /// Should clients retry the request?
    pub fn is_retryable(&self) -> bool {
        self.kind.is_retryable()
    }

    /// Was the request caused by the client? Can it be fixed by the client?
    pub fn is_client_fault(&self) -> bool {
        self.kind.is_client_fault()
    }

    /// Was the request caused by the server?
    pub fn is_server_fault(&self) -> bool {
        self.kind.is_server_fault()
    }

    /// Convert to OAuth2 error code (RFC 6749)
    pub fn oauth_error_code(&self) -> &str {
        self.kind.as_str()
    }

    /// Convert to HTTP status code
    pub fn status_code(&self) -> StatusCode {
        self.info.status.unwrap_or_else(|| self.kind.status_code())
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
            kind: self.kind.clone(),
            info: self.info.clone(),
        }
    }
}

/// Builder for constructing OAuth errors with rich context
#[derive(Debug)]
pub struct OAuthErrorBuilder {
    kind: OAuthErrorCode,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    context: Option<String>,
    status: Option<StatusCode>,
    source: Option<Box<dyn StdError + Send + Sync + 'static>>,
}

impl OAuthErrorBuilder {
    pub fn new(kind: OAuthErrorCode) -> Self {
        Self {
            kind,
            client_id: None,
            redirect_uri: None,
            scope: None,
            state: None,
            context: None,
            status: None,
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

    /// Answer with this HTTP status instead of the one the error code usually has. For
    /// protocols which use a code with another status: RFC 8628 answers `access_denied`
    /// from the token endpoint with 400, not 403.
    pub fn status(mut self, status: StatusCode) -> Self {
        self.status = Some(status);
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
                status: self.status,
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
        assert_eq!(OAuthErrorCode::InvalidClient.as_str(), "invalid_client");
        assert_eq!(OAuthErrorCode::InvalidGrant.as_str(), "invalid_grant");
        assert_eq!(OAuthErrorCode::ServerError.as_str(), "server_error");
    }

    #[test]
    fn a_status_may_replace_the_codes_usual_one() {
        let usual = OAuthError::new(OAuthErrorCode::AccessDenied);
        assert_eq!(usual.status_code(), StatusCode::FORBIDDEN);

        let replaced = OAuthError::builder(OAuthErrorCode::AccessDenied)
            .status(StatusCode::BAD_REQUEST)
            .build();
        assert_eq!(replaced.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(replaced.oauth_error_code(), "access_denied");
        assert_eq!(replaced.clone().status_code(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_oauth_status_codes() {
        assert_eq!(
            OAuthErrorCode::InvalidClient.status_code(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            OAuthErrorCode::InvalidRedirect.status_code(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            OAuthErrorCode::InvalidGrant.status_code(),
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn test_retryability() {
        assert!(!OAuthErrorCode::InvalidClient.is_retryable());
        assert!(!OAuthErrorCode::InvalidGrant.is_retryable());
        assert!(OAuthErrorCode::ServerError.is_retryable());
    }

    #[test]
    fn test_fault_classification() {
        assert!(OAuthErrorCode::InvalidClient.is_client_fault());
        assert!(!OAuthErrorCode::InvalidClient.is_server_fault());
        assert!(OAuthErrorCode::ServerError.is_server_fault());
        assert!(!OAuthErrorCode::ServerError.is_client_fault());
    }

    #[test]
    fn test_builder() {
        let error = OAuthError::builder(OAuthErrorCode::InvalidClient)
            .client_id("test-client")
            .redirect_uri("https://example.com/callback")
            .context("during authorization")
            .build();

        assert_eq!(error.kind(), &OAuthErrorCode::InvalidClient);
        assert_eq!(error.client_id(), Some("test-client"));
        assert_eq!(error.redirect_uri(), Some("https://example.com/callback"));
        assert_eq!(error.context(), Some("during authorization"));
    }

    #[test]
    fn test_display() {
        let error = OAuthError::builder(OAuthErrorCode::InvalidClient)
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
        let error = OAuthError::builder(OAuthErrorCode::InvalidClient)
            .client_id("test")
            .build();
        let cloned = error.clone();
        assert_eq!(error.kind(), cloned.kind());
        assert_eq!(error.client_id(), cloned.client_id());
    }
}

//! Authentication and WebAuthn errors

use crate::models::AccountId;
use crate::passwords::Password;
use axum::http::StatusCode;
use oath_types::token::OAuthErrorCode;
use std::backtrace::Backtrace;
use std::error::Error as StdError;
use std::fmt;
use tracing_error::SpanTrace;

/// Authentication error kinds - semantic categorization
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthErrorKind {
    /// WebAuthn ceremony failed (registration or authentication)
    ///
    /// **Retryable**: Maybe - depends on the nature of the failure
    /// **Action**: Check WebAuthn configuration and client implementation
    WebAuthnCeremony,

    /// Account not found in the database
    ///
    /// **Retryable**: No - account doesn't exist
    /// **Action**: Verify account exists or trigger registration
    AccountNotFound,

    /// Registration link is invalid or expired
    ///
    /// **Retryable**: No - link must be regenerated
    /// **Action**: Request a new registration link
    RegistrationLinkInvalid,

    /// Registration link has already been used
    ///
    /// **Retryable**: No - link is single-use
    /// **Action**: Account likely already exists, try login
    RegistrationLinkUsed,

    /// Credentials don't match (password or passkey verification failed)
    ///
    /// **Retryable**: Yes - user can retry with correct credentials
    /// **Action**: Re-prompt user for credentials
    InvalidCredentials,

    /// Too many wrong guesses, so further ones are refused for a while
    ///
    /// **Retryable**: No - not until the window ends
    /// **Action**: Wait a few minutes, or ask for a new link
    TooManyAttempts,

    /// Session not found or expired (registration or authentication session)
    ///
    /// **Retryable**: No - session expired, must restart ceremony
    /// **Action**: Restart WebAuthn ceremony from beginning
    SessionExpired,

    /// Account exists but is disabled/inactive
    ///
    /// **Retryable**: No - requires admin action
    /// **Action**: Contact administrator to enable account
    AccountDisabled,

    /// Password authentication is disabled
    ///
    /// **Retryable**: No - requires admin action
    /// **Action**: Contact administrator to enable passwords
    PasswordsDisabled,

    /// Password Confirmation Mismatch
    ///
    /// **Retryable**: Yes - user can retry with correct credentials
    /// **Action**: Re-enter password and confirm it matches
    PasswordMismatch,

    /// A new password has fewer characters than [`Password::MIN_LENGTH`]
    ///
    /// **Retryable**: No - the same password is always refused
    /// **Action**: Choose a longer password
    PasswordTooShort,
}

impl AuthErrorKind {
    /// Returns true if this error might succeed if retried
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            AuthErrorKind::InvalidCredentials | AuthErrorKind::WebAuthnCeremony
        )
    }

    /// Returns true if this is a client error (user action required)
    pub fn is_client_fault(&self) -> bool {
        matches!(
            self,
            AuthErrorKind::InvalidCredentials
                | AuthErrorKind::RegistrationLinkInvalid
                | AuthErrorKind::RegistrationLinkUsed
                | AuthErrorKind::SessionExpired
                | AuthErrorKind::TooManyAttempts
        )
    }

    /// Returns true if this is a server-side error
    pub fn is_server_fault(&self) -> bool {
        matches!(self, AuthErrorKind::WebAuthnCeremony)
    }

    /// Convert to HTTP status code
    pub fn status_code(&self) -> StatusCode {
        match self {
            AuthErrorKind::AccountNotFound | AuthErrorKind::SessionExpired => StatusCode::NOT_FOUND,
            AuthErrorKind::PasswordMismatch | AuthErrorKind::PasswordTooShort => {
                StatusCode::BAD_REQUEST
            }
            AuthErrorKind::InvalidCredentials
            | AuthErrorKind::RegistrationLinkInvalid
            | AuthErrorKind::RegistrationLinkUsed
            | AuthErrorKind::PasswordsDisabled
            | AuthErrorKind::AccountDisabled => StatusCode::UNAUTHORIZED,
            AuthErrorKind::WebAuthnCeremony => StatusCode::INTERNAL_SERVER_ERROR,
            AuthErrorKind::TooManyAttempts => StatusCode::TOO_MANY_REQUESTS,
        }
    }

    /// Convert to OAuth2 error code (for consistency with OAuth endpoints)
    pub fn oauth_error_code(&self) -> OAuthErrorCode {
        match self {
            AuthErrorKind::InvalidCredentials
            | AuthErrorKind::TooManyAttempts
            | AuthErrorKind::RegistrationLinkInvalid
            | AuthErrorKind::RegistrationLinkUsed
            | AuthErrorKind::PasswordsDisabled
            | AuthErrorKind::AccountDisabled => OAuthErrorCode::AccessDenied,
            AuthErrorKind::PasswordTooShort => OAuthErrorCode::InvalidRequest,
            _ => OAuthErrorCode::ServerError,
        }
    }
}

impl fmt::Display for AuthErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthErrorKind::WebAuthnCeremony => write!(f, "webauthn ceremony failed"),
            AuthErrorKind::AccountNotFound => write!(f, "account not found"),
            AuthErrorKind::RegistrationLinkInvalid => write!(f, "registration link invalid"),
            AuthErrorKind::RegistrationLinkUsed => write!(f, "registration link used"),
            AuthErrorKind::InvalidCredentials => write!(f, "invalid credentials"),
            AuthErrorKind::TooManyAttempts => {
                write!(f, "too many attempts, wait a few minutes and try again")
            }
            AuthErrorKind::SessionExpired => write!(f, "session expired"),
            AuthErrorKind::AccountDisabled => write!(f, "account disabled"),
            AuthErrorKind::PasswordsDisabled => write!(f, "passwords disabled"),
            AuthErrorKind::PasswordMismatch => write!(f, "password mismatch"),
            AuthErrorKind::PasswordTooShort => write!(
                f,
                "a password needs at least {} characters",
                Password::MIN_LENGTH
            ),
        }
    }
}

/// Diagnostic traces for authentication errors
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

/// Authentication and WebAuthn error with rich context
pub struct AuthError {
    kind: AuthErrorKind,
    email: Option<String>,
    account_id: Option<AccountId>,
    credential_id: Option<String>,
    ceremony_type: Option<CeremonyType>,
    context: Option<String>,
    source: Option<Box<dyn StdError + Send + Sync + 'static>>,
    traces: Box<ErrorTrace>,
}

/// Type of WebAuthn ceremony
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeremonyType {
    /// Register a new credential
    Registration,

    /// Authenticate an existing credential
    Authentication,
}

impl fmt::Display for CeremonyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CeremonyType::Registration => write!(f, "registration"),
            CeremonyType::Authentication => write!(f, "authentication"),
        }
    }
}

impl AuthError {
    /// Create a new authentication error
    #[track_caller]
    pub fn new(kind: AuthErrorKind) -> Self {
        Self {
            kind,
            email: None,
            account_id: None,
            credential_id: None,
            ceremony_type: None,
            context: None,
            source: None,
            traces: Box::new(ErrorTrace::capture()),
        }
    }

    /// Create a new authentication error with a source error
    #[track_caller]
    pub fn with_source<E>(kind: AuthErrorKind, source: E) -> Self
    where
        E: Into<Box<dyn StdError + Send + Sync + 'static>>,
    {
        Self {
            kind,
            email: None,
            account_id: None,
            credential_id: None,
            ceremony_type: None,
            context: None,
            source: Some(source.into()),
            traces: Box::new(ErrorTrace::capture()),
        }
    }

    /// Start building an authentication error with context
    pub fn builder(kind: AuthErrorKind) -> AuthErrorBuilder {
        AuthErrorBuilder::new(kind)
    }

    /// Get the error kind
    pub fn kind(&self) -> AuthErrorKind {
        self.kind
    }

    /// Get the associated account email
    pub fn email(&self) -> Option<&str> {
        self.email.as_deref()
    }

    /// Get the associated account ID
    pub fn account_id(&self) -> Option<AccountId> {
        self.account_id
    }

    /// Get the associated credential ID
    pub fn credential_id(&self) -> Option<&str> {
        self.credential_id.as_deref()
    }

    /// Get the associated ceremony type
    pub fn ceremony_type(&self) -> Option<CeremonyType> {
        self.ceremony_type
    }

    /// Get the error context
    pub fn context(&self) -> Option<&str> {
        self.context.as_deref()
    }

    /// Get the error backtrace
    pub fn backtrace(&self) -> &Backtrace {
        &self.traces.backtrace
    }

    /// Get the error span trace
    pub fn span_trace(&self) -> &SpanTrace {
        &self.traces.span_trace
    }

    /// Check if the error is retryable
    pub fn is_retryable(&self) -> bool {
        self.kind.is_retryable()
    }

    /// Check if the error is a client fault
    pub fn is_client_fault(&self) -> bool {
        self.kind.is_client_fault()
    }

    /// Check if the error is a server fault
    pub fn is_server_fault(&self) -> bool {
        self.kind.is_server_fault()
    }

    /// Convert to HTTP status code
    pub fn status_code(&self) -> StatusCode {
        self.kind.status_code()
    }

    /// Convert to OAuth2 error code (for consistency)
    pub fn oauth_error_code(&self) -> OAuthErrorCode {
        self.kind.oauth_error_code()
    }
}

impl fmt::Debug for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("AuthError");
        debug.field("kind", &self.kind);

        if let Some(account_id) = self.account_id {
            debug.field("account_id", &account_id);
        }
        if let Some(ref credential_id) = self.credential_id {
            debug.field("credential_id", credential_id);
        }
        if let Some(ceremony_type) = self.ceremony_type {
            debug.field("ceremony_type", &ceremony_type);
        }
        if let Some(ref context) = self.context {
            debug.field("context", context);
        }
        if let Some(ref source) = self.source {
            debug.field("source", source);
        }

        debug.finish()
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Authentication error [{}]", self.kind)?;

        if let Some(account_id) = self.account_id {
            write!(f, " (account: {})", account_id)?;
        }
        if let Some(ref credential_id) = self.credential_id {
            write!(f, " (credential: {})", credential_id)?;
        }
        if let Some(ceremony_type) = self.ceremony_type {
            write!(f, " (ceremony: {})", ceremony_type)?;
        }
        if let Some(ref context) = self.context {
            write!(f, " ({})", context)?;
        }

        if let Some(ref source) = self.source {
            write!(f, ": {}", source)?;
        }

        Ok(())
    }
}

impl StdError for AuthError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.source
            .as_ref()
            .map(|e| &**e as &(dyn StdError + 'static))
    }
}

impl Clone for AuthError {
    fn clone(&self) -> Self {
        // Clone everything except traces (re-capture them)
        Self {
            kind: self.kind,
            email: self.email.clone(),
            account_id: self.account_id,
            credential_id: self.credential_id.clone(),
            ceremony_type: self.ceremony_type,
            context: self.context.clone(),
            source: self.source.as_ref().map(|e| e.to_string().into()),
            traces: Box::new(ErrorTrace::capture()),
        }
    }
}

impl From<webauthn_rs::prelude::WebauthnError> for AuthError {
    fn from(error: webauthn_rs::prelude::WebauthnError) -> Self {
        AuthError::with_source(AuthErrorKind::WebAuthnCeremony, error)
    }
}

/// Builder for constructing authentication errors with rich context
#[derive(Debug)]
pub struct AuthErrorBuilder {
    kind: AuthErrorKind,
    email: Option<String>,
    account_id: Option<AccountId>,
    credential_id: Option<String>,
    ceremony_type: Option<CeremonyType>,
    context: Option<String>,
    source: Option<Box<dyn StdError + Send + Sync + 'static>>,
}

impl AuthErrorBuilder {
    pub fn new(kind: AuthErrorKind) -> Self {
        Self {
            kind,
            email: None,
            account_id: None,
            credential_id: None,
            ceremony_type: None,
            context: None,
            source: None,
        }
    }

    pub fn email(mut self, email: impl Into<String>) -> Self {
        self.email = Some(email.into());
        self
    }

    /// The account the error is about. Prefer this to [`Self::email`] whenever
    /// the account is known; an email is for when only a login attempt is.
    pub fn account_id(mut self, account_id: AccountId) -> Self {
        self.account_id = Some(account_id);
        self
    }

    pub fn credential_id(mut self, credential_id: impl Into<String>) -> Self {
        self.credential_id = Some(credential_id.into());
        self
    }

    pub fn ceremony_type(mut self, ceremony_type: CeremonyType) -> Self {
        self.ceremony_type = Some(ceremony_type);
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
    pub fn build(self) -> AuthError {
        AuthError {
            kind: self.kind,
            email: self.email,
            account_id: self.account_id,
            credential_id: self.credential_id,
            ceremony_type: self.ceremony_type,
            context: self.context,
            source: self.source,
            traces: Box::new(ErrorTrace::capture()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auth_error_codes() {
        assert_eq!(
            AuthErrorKind::InvalidCredentials.oauth_error_code(),
            OAuthErrorCode::AccessDenied
        );
        assert_eq!(
            AuthErrorKind::WebAuthnCeremony.oauth_error_code(),
            OAuthErrorCode::ServerError
        );
    }

    #[test]
    fn test_auth_status_codes() {
        assert_eq!(
            AuthErrorKind::AccountNotFound.status_code(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            AuthErrorKind::InvalidCredentials.status_code(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            AuthErrorKind::WebAuthnCeremony.status_code(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn test_retryability() {
        assert!(AuthErrorKind::InvalidCredentials.is_retryable());
        assert!(!AuthErrorKind::AccountNotFound.is_retryable());
        assert!(AuthErrorKind::WebAuthnCeremony.is_retryable());
    }

    #[test]
    fn test_fault_classification() {
        assert!(AuthErrorKind::InvalidCredentials.is_client_fault());
        assert!(!AuthErrorKind::InvalidCredentials.is_server_fault());
        assert!(AuthErrorKind::WebAuthnCeremony.is_server_fault());
    }

    #[test]
    fn test_builder() {
        let error = AuthError::builder(AuthErrorKind::InvalidCredentials)
            .email("test@example.com")
            .ceremony_type(CeremonyType::Authentication)
            .context("passkey verification failed")
            .build();

        assert_eq!(error.kind(), AuthErrorKind::InvalidCredentials);
        assert_eq!(error.email(), Some("test@example.com"));
        assert_eq!(error.ceremony_type(), Some(CeremonyType::Authentication));
        assert_eq!(error.context(), Some("passkey verification failed"));
    }

    #[test]
    fn test_display() {
        let error = AuthError::builder(AuthErrorKind::AccountNotFound)
            .email("test@example.com")
            .context("account lookup")
            .build();

        let display = error.to_string();
        assert!(display.contains("account not found"));
        // Errors are logged, so they leave out the email.
        assert!(!display.contains("test@example.com"));
        assert!(display.contains("account lookup"));
    }

    #[test]
    fn test_clone() {
        let error = AuthError::builder(AuthErrorKind::InvalidCredentials)
            .email("test@example.com")
            .build();
        let cloned = error.clone();
        assert_eq!(error.kind(), cloned.kind());
        assert_eq!(error.email(), cloned.email());
    }

    #[test]
    fn test_account_id_context() {
        let id = AccountId::generate();
        let error = AuthError::builder(AuthErrorKind::AccountNotFound)
            .account_id(id)
            .build();

        assert_eq!(error.account_id(), Some(id));
        assert_eq!(error.email(), None);
        assert!(error.to_string().contains(&id.to_string()));
        assert_eq!(error.clone().account_id(), Some(id));
    }
}

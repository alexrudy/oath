//! Common infrastructure errors used across all domains

use thiserror::Error;

/// Common infrastructure errors
#[derive(Debug, Error, Clone)]
pub enum CommonError {
    /// Database operation failed
    #[error("database error: {0}")]
    Database(String),

    /// Serialization/deserialization error
    #[error("serialization error: {0}")]
    Serialization(String),

    /// Configuration error
    #[error("configuration error: {0}")]
    Config(String),

    /// Invalid request (generic)
    #[error("invalid request: {0}")]
    InvalidRequest(String),

    /// Unauthorized (generic) — the caller is not authenticated
    #[error("unauthorized")]
    Unauthorized,

    /// Forbidden — the caller is authenticated but lacks permission
    #[error("forbidden")]
    Forbidden,

    /// The caller is signed in, but not recently enough for what was asked
    #[error("a recent sign-in is required")]
    ReauthenticationRequired,

    /// Internal server error
    #[error("internal server error: {0}")]
    Internal(String),

    /// CSRF error
    #[error("csrf error: {0}")]
    Csrf(String),

    /// Mail error
    #[error("mail error: {0}")]
    Mail(String),
}

// Convert from external error types to preserve Clone
impl From<toasty::Error> for CommonError {
    fn from(error: toasty::Error) -> Self {
        CommonError::Database(error.to_string())
    }
}

impl From<serde_json::Error> for CommonError {
    fn from(error: serde_json::Error) -> Self {
        CommonError::Serialization(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_display() {
        let error = CommonError::Config("test config".to_string());
        assert_eq!(error.to_string(), "configuration error: test config");
    }

    #[test]
    fn test_clone() {
        let error = CommonError::Database("test".to_string());
        let cloned = error.clone();
        assert_eq!(error.to_string(), cloned.to_string());
    }
}

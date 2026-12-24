//! Why the store could not do what was asked.

use thiserror::Error;

use crate::models::AccountId;

/// An error from the store or from a model's own rules.
#[derive(Debug, Error, Clone)]
pub enum Error {
    /// Database operation failed.
    #[error("database error: {0}")]
    Database(String),

    /// Serialization or deserialization failed.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// The database cannot be opened as configured.
    #[error("configuration error: {0}")]
    Config(String),

    /// What was asked is not valid. The message is written for the person who asked.
    #[error("invalid request: {0}")]
    InvalidRequest(String),

    /// What was asked is not allowed.
    #[error("forbidden")]
    Forbidden,

    /// Something which should not happen did.
    #[error("internal server error: {0}")]
    Internal(String),

    /// A sign-in named a passkey which the account does not have.
    #[error("account {0} has no such passkey")]
    UnknownPasskey(AccountId),
}

impl Error {
    /// An [`Error::InvalidRequest`].
    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::InvalidRequest(message.into())
    }

    /// An [`Error::Forbidden`].
    pub fn forbidden() -> Self {
        Self::Forbidden
    }

    /// An [`Error::Internal`].
    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal(message.into())
    }

    /// An [`Error::Config`].
    pub fn config(message: impl Into<String>) -> Self {
        Self::Config(message.into())
    }
}

impl From<toasty::Error> for Error {
    fn from(error: toasty::Error) -> Self {
        Self::Database(error.to_string())
    }
}

impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self::Serialization(error.to_string())
    }
}

/// The result of an operation on the store.
pub type Result<T, E = Error> = std::result::Result<T, E>;

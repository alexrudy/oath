//! WebAuthn credential storage models
//!
//! Since WebAuthn state objects implement serde, we can serialize them directly.
//! However, we wrap them in our own types to add metadata.

use crate::models::{AccountId, SessionId};
use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::{DiscoverableAuthentication, PasskeyAuthentication};

// Note: We don't import the WebAuthn types here directly since they're generic.
// Instead, we'll use them via the auth module when needed.

/// WebAuthn session for registration ceremony
///
/// This is stored in-memory or in a temporary cache during the registration flow.
/// The actual WebAuthn state is kept in the auth module.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrationSession {
    /// Session ID
    pub session_id: SessionId,

    /// The account being created, or changed, by this ceremony
    pub account_id: AccountId,

    /// When this session was created
    pub created_at: Timestamp,

    /// When this session expires
    pub expires_at: Timestamp,

    /// User-defined passkey name
    pub passkey: String,

    /// Where to redirect the user after successful registration
    #[serde(default)]
    pub return_to: Option<String>,
}

impl RegistrationSession {
    /// Create a new registration session
    pub fn new(
        account_id: AccountId,
        passkey: String,
        ttl: Duration,
        return_to: Option<String>,
        now: Timestamp,
    ) -> Self {
        Self {
            session_id: SessionId::generate(),
            account_id,
            created_at: now,
            expires_at: now + ttl,
            passkey,
            return_to,
        }
    }

    /// Check if session is expired
    pub fn is_expired(&self, now: Timestamp) -> bool {
        now > self.expires_at
    }
}

/// WebAuthn session for authentication ceremony
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticationSession {
    /// Session ID
    pub session_id: SessionId,

    /// The account being authenticated. `None` for a discoverable ceremony,
    /// where the authenticator says which account it is for.
    pub account_id: Option<AccountId>,

    /// When this session was created
    pub created_at: Timestamp,

    /// When this session expires
    pub expires_at: Timestamp,

    /// Return URL to redirect to after successful authentication
    pub return_to: Option<String>,
}

/// The WebAuthn state of an authentication ceremony.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuthenticationState {
    /// The person said which account they are signing in to.
    Account(PasskeyAuthentication),
    /// The authenticator will say which account the passkey is for.
    Discoverable(DiscoverableAuthentication),
}

impl AuthenticationSession {
    /// Create a new authentication session
    pub fn new(
        account_id: AccountId,
        ttl: Duration,
        return_to: Option<String>,
        now: Timestamp,
    ) -> Self {
        Self {
            session_id: SessionId::generate(),
            account_id: Some(account_id),
            created_at: now,
            expires_at: now + ttl,
            return_to,
        }
    }

    /// Create a session for a ceremony that does not know the account yet
    pub fn new_discoverable(ttl: Duration, return_to: Option<String>, now: Timestamp) -> Self {
        Self {
            session_id: SessionId::generate(),
            account_id: None,
            created_at: now,
            expires_at: now + ttl,
            return_to,
        }
    }

    /// Check if session is expired
    pub fn is_expired(&self, now: Timestamp) -> bool {
        now > self.expires_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_registration_session() {
        let account_id = AccountId::generate();
        let session = RegistrationSession::new(
            account_id,
            "Passkey".to_string(),
            Duration::from_mins(10),
            None,
            Timestamp::now(),
        );
        assert_eq!(session.account_id, account_id);
        assert!(!session.is_expired(Timestamp::now()));
    }

    #[test]
    fn test_authentication_session() {
        let account_id = AccountId::generate();
        let session =
            AuthenticationSession::new(account_id, Duration::from_mins(10), None, Timestamp::now());
        assert_eq!(session.account_id, Some(account_id));
        assert!(!session.is_expired(Timestamp::now()));
    }

    #[test]
    fn a_discoverable_session_has_no_account() {
        let session = AuthenticationSession::new_discoverable(
            Duration::from_mins(10),
            None,
            Timestamp::now(),
        );
        assert_eq!(session.account_id, None);
    }

    #[test]
    fn test_session_expiry() {
        let mut session = RegistrationSession::new(
            AccountId::generate(),
            "Passkey".to_string(),
            Duration::ZERO,
            None,
            Timestamp::now(),
        );
        // Expired 1 minute ago
        session.expires_at -= Duration::from_mins(1);

        assert!(session.is_expired(Timestamp::now()));
    }
}

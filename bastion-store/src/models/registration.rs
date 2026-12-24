//! Registration link model for account creation

use crate::models::{AccountId, RegistrationToken};
use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::models::account::normalize_email;
use crate::passwords::PasswordHash;

/// What a registration link does, and for which account.
///
/// Every mode names the account by id. A new account's id is chosen when the
/// link is created, so the WebAuthn user handle, the ceremony and the saved
/// account all agree on it. Only a new account needs an email, because an
/// existing account already has one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RegistrationMode {
    /// Create an account.
    NewAccount {
        /// The id the new account will have.
        account: AccountId,
        /// The new account's email address.
        email: String,
        /// The hash of the code needed to use the link, if it needs one.
        code_hash: Option<PasswordHash>,

        /// Whether the new account is an administrator.
        #[serde(default)]
        admin: bool,
    },
    /// Add a passkey to an existing account.
    AddPasskey {
        /// The account.
        account: AccountId,
    },
    /// Replace a person's passkeys.
    ResetPasskey {
        /// The account.
        account: AccountId,
        /// The hash of the code needed to use the link.
        code_hash: PasswordHash,
    },
    /// Replace a person's password.
    ResetPassword {
        /// The account.
        account: AccountId,
        /// The hash of the code needed to use the link, if it needs one.
        code_hash: Option<PasswordHash>,
    },
    /// A signed-in person setting the password on their own account. Unlike a
    /// reset, this is not a recovery, so the account's API tokens survive it.
    SetPassword {
        /// The account.
        account: AccountId,
    },
}

/// A registration link for creating a new account
///
/// Contains a temporary password that allows the user to complete
/// the WebAuthn registration ceremony. After registration, the
/// password is no longer valid.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrationLink {
    /// Unique token for this registration link
    pub token: RegistrationToken,

    /// How this registration link/token should be used
    pub registration: RegistrationMode,

    /// Whether this link has been used
    pub used: bool,

    /// When this link was created
    pub created_at: Timestamp,

    /// When this link expires
    pub expires_at: Timestamp,
}

impl RegistrationLink {
    fn with_mode(registration: RegistrationMode, ttl: Duration, now: Timestamp) -> Self {
        Self {
            token: RegistrationToken::generate(),
            registration,
            used: false,
            created_at: now,
            expires_at: now + ttl,
        }
    }

    /// Create a new registration link for an account that does not exist yet.
    /// The email is normalized; see [`normalize_email`].
    pub fn new(email: String, password_hash: PasswordHash, ttl: Duration, now: Timestamp) -> Self {
        Self::with_mode(
            RegistrationMode::NewAccount {
                account: AccountId::generate(),
                email: normalize_email(&email),
                code_hash: Some(password_hash),
                admin: false,
            },
            ttl,
            now,
        )
    }

    /// A link which creates an account and needs no code, for servers which allow that.
    pub fn new_insecure(email: String, ttl: Duration, now: Timestamp) -> Self {
        Self::with_mode(
            RegistrationMode::NewAccount {
                account: AccountId::generate(),
                email: normalize_email(&email),
                code_hash: None,
                admin: false,
            },
            ttl,
            now,
        )
    }

    /// A link which creates an administrator, using the code hashed as `password_hash`.
    pub fn new_admin_account(
        email: String,
        password_hash: PasswordHash,
        ttl: Duration,
        now: Timestamp,
    ) -> Self {
        Self::with_mode(
            RegistrationMode::NewAccount {
                account: AccountId::generate(),
                email: normalize_email(&email),
                code_hash: Some(password_hash),
                admin: true,
            },
            ttl,
            now,
        )
    }

    /// A link which adds a passkey to `account`.
    pub fn add_passkey(account: AccountId, ttl: Duration, now: Timestamp) -> Self {
        Self::with_mode(RegistrationMode::AddPasskey { account }, ttl, now)
    }

    /// A link which replaces the passkeys of `account`.
    pub fn reset_passkey(
        account: AccountId,
        code_hash: PasswordHash,
        ttl: Duration,
        now: Timestamp,
    ) -> Self {
        Self::with_mode(
            RegistrationMode::ResetPasskey { account, code_hash },
            ttl,
            now,
        )
    }

    /// A link which replaces the password of `account`.
    pub fn reset_password(
        account: AccountId,
        code_hash: Option<PasswordHash>,
        ttl: Duration,
        now: Timestamp,
    ) -> Self {
        Self::with_mode(
            RegistrationMode::ResetPassword { account, code_hash },
            ttl,
            now,
        )
    }

    /// A link with which a signed-in person sets their own password.
    pub fn set_password(account: AccountId, ttl: Duration, now: Timestamp) -> Self {
        Self::with_mode(RegistrationMode::SetPassword { account }, ttl, now)
    }

    /// The account this link creates or changes.
    pub fn account_id(&self) -> AccountId {
        match &self.registration {
            RegistrationMode::NewAccount { account, .. }
            | RegistrationMode::AddPasskey { account }
            | RegistrationMode::ResetPasskey { account, .. }
            | RegistrationMode::ResetPassword { account, .. }
            | RegistrationMode::SetPassword { account } => *account,
        }
    }

    /// The email of the account to create, for a link that creates one. Links for
    /// existing accounts have none: look the account up by [`Self::account_id`].
    pub fn new_account_email(&self) -> Option<&str> {
        match &self.registration {
            RegistrationMode::NewAccount { email, .. } => Some(email.as_str()),
            _ => None,
        }
    }

    /// Check if the link is expired
    pub fn is_expired(&self, now: Timestamp) -> bool {
        now > self.expires_at
    }

    /// Check if the link is valid (not used and not expired)
    pub fn is_valid(&self, now: Timestamp) -> bool {
        !self.used && !self.is_expired(now)
    }

    /// Mark the link as used
    pub fn mark_used(&mut self) {
        self.used = true;
    }

    /// Check if the link requires a code (password reset or new account)
    pub fn requires_code(&self) -> bool {
        matches!(
            &self.registration,
            RegistrationMode::NewAccount {
                code_hash: Some(_),
                ..
            } | RegistrationMode::ResetPasskey { .. }
                | RegistrationMode::ResetPassword {
                    code_hash: Some(_),
                    ..
                }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn test_new_registration_link() {
        let link = RegistrationLink::new(
            "test@example.com".to_string(),
            "hashed_password".to_string().into(),
            Duration::from_hours(24 * 7),
            Timestamp::now(),
        );

        assert_eq!(link.new_account_email(), Some("test@example.com"));
        assert!(!link.used);
        assert!(link.is_valid(Timestamp::now()));
        assert!(!link.is_expired(Timestamp::now()));
    }

    #[test]
    fn test_registration_link_expiry() {
        let mut link = RegistrationLink::new(
            "test@example.com".to_string(),
            "hashed_password".to_string().into(),
            Duration::ZERO,
            Timestamp::now(),
        );

        link.expires_at -= Duration::from_hours(24); // Expired 1 day ago

        assert!(link.is_expired(Timestamp::now()));
        assert!(!link.is_valid(Timestamp::now()));
    }

    #[test]
    fn test_registration_link_used() {
        let mut link = RegistrationLink::new(
            "test@example.com".to_string(),
            "hashed_password".to_string().into(),
            Duration::from_hours(24 * 7),
            Timestamp::now(),
        );

        assert!(link.is_valid(Timestamp::now()));

        link.mark_used();
        assert!(link.used);
        assert!(!link.is_valid(Timestamp::now()));
    }

    #[test]
    fn test_registration_link_serialization() {
        let link = RegistrationLink::new(
            "test@example.com".to_string(),
            "hashed_password".to_string().into(),
            Duration::from_hours(24 * 7),
            Timestamp::now(),
        );

        let json = serde_json::to_string(&link).unwrap();
        let deserialized: RegistrationLink = serde_json::from_str(&json).unwrap();

        assert_eq!(link.token, deserialized.token);
        assert_eq!(link.account_id(), deserialized.account_id());
        assert_eq!(link.new_account_email(), deserialized.new_account_email());
        assert_eq!(link.used, deserialized.used);
    }

    #[test]
    fn a_new_account_link_normalizes_the_email_and_fixes_the_id() {
        let link = RegistrationLink::new_insecure(
            "  Alice@Example.COM ".to_string(),
            Duration::from_hours(1),
            Timestamp::now(),
        );
        assert_eq!(link.new_account_email(), Some("alice@example.com"));
        assert_ne!(link.account_id(), AccountId::new(Uuid::nil()));
    }

    #[test]
    fn a_link_for_an_existing_account_names_only_the_account() {
        let account = AccountId::generate();
        let link =
            RegistrationLink::add_passkey(account, Duration::from_hours(1), Timestamp::now());
        assert_eq!(link.account_id(), account);
        assert_eq!(link.new_account_email(), None);
    }
}

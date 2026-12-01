//! Account model for Bastion OAuth2 provider

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::{AuthenticationResult, CredentialID, Passkey};

use crate::error::{AuthError, AuthErrorKind, Result};
use crate::models::AccountId;
use crate::passwords::{Password, PasswordError, PasswordHash};

/// The canonical form of an email address.
///
/// An account is identified by its id, never its email. The email is unique and
/// is how a person says which account they mean at login, so it is compared in
/// this form.
///
/// Addresses are trimmed and lower-cased so `Alice@Example.com` and
/// `alice@example.com` are the same account. (The local part is technically
/// case-sensitive, but no mail provider treats it that way, and treating them as
/// distinct accounts would be a way to impersonate by look-alike.)
pub fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

/// User account
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    /// The account's identity. Refer to an account by this, not by its email.
    pub id: AccountId,

    /// Email address. Unique, and normalized; see [`normalize_email`]. Used to
    /// find an account at login and for display, not as an identifier.
    pub email: String,

    /// Registered passkeys for this account
    pub passkeys: Vec<StoredPasskey>,

    /// Password hash for this account
    pub password: Option<PasswordHash>,

    /// When the account was created
    pub created_at: Timestamp,

    /// Account status
    pub status: AccountStatus,

    /// Is this account an admin
    pub admin: bool,
}

impl Account {
    /// Create a new account. The email is normalized; see [`normalize_email`].
    pub fn new(email: String) -> Self {
        Self::with_id(AccountId::generate(), email)
    }

    /// Create a new account with an id that was chosen earlier, such as the one
    /// recorded in its registration link. The email is normalized.
    pub fn with_id(id: AccountId, email: String) -> Self {
        Self {
            id,
            email: normalize_email(&email),
            password: None,
            passkeys: Vec::new(),
            created_at: Timestamp::now(),
            status: AccountStatus::Active,
            admin: false,
        }
    }

    /// Set the password for this account. Apply a plain-text password. The hash will be computed and recorded.
    pub fn set_password(&mut self, password: &Password) -> Result<(), crate::error::Error> {
        self.password = Some(password.hash()?);
        Ok(())
    }

    /// Verify that the password is correct.
    pub fn verify_password(&self, password: &Password) -> Result<(), PasswordError> {
        match &self.password {
            Some(hash) => hash.verify(password),
            None => Err(PasswordError::Invalid),
        }
    }

    /// Add a passkey to the account
    pub fn add_passkey(&mut self, passkey: Passkey, name: String) {
        self.passkeys.push(StoredPasskey {
            passkey,
            created_at: Timestamp::now(),
            name,
        });
    }

    /// Minimal Account Information
    pub fn info(&self) -> AccountInfo {
        AccountInfo {
            email: self.email.clone(),
            id: self.id,
            passkeys: self.passkeys.iter().map(|pk| pk.info()).collect(),
            admin: self.admin,
            status: self.status,
            password: self.password.is_some(),
        }
    }

    /// Get all passkeys for authentication
    pub fn passkeys(&self) -> Vec<Passkey> {
        self.passkeys.iter().map(|sp| sp.passkey.clone()).collect()
    }

    /// Check if account is active
    pub fn is_active(&self) -> bool {
        matches!(self.status, AccountStatus::Active)
    }

    pub fn update_passkey(&mut self, auth_result: &AuthenticationResult) -> Result<()> {
        if let Some(stored) = self
            .passkeys
            .iter_mut()
            .find(|sp| sp.passkey.cred_id().as_ref() == auth_result.cred_id())
        {
            match stored.passkey.update_credential(auth_result) {
                None => tracing::error!("Credential mismatch"),
                Some(true) => {
                    tracing::debug!("Credential updated");
                    return Ok(());
                }
                Some(false) => {
                    tracing::debug!("Credential not updated");
                    return Ok(());
                }
            }
        }

        Err(AuthError::builder(AuthErrorKind::InvalidCredentials)
            .account_id(self.id)
            .context("credential ID not found in account passkeys")
            .build()
            .into())
    }
}

/// Status of an account
#[derive(utoipa::ToSchema, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccountStatus {
    /// Account is active and can be used
    Active,

    /// Account is disabled and cannot be used
    Disabled,
}

impl AccountStatus {
    pub fn is_active(&self) -> bool {
        matches!(self, AccountStatus::Active)
    }
}

/// A stored passkey with metadata
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPasskey {
    /// The passkey credential
    pub passkey: Passkey,

    /// When this passkey was registered
    pub created_at: Timestamp,

    /// User-friendly name for this passkey
    pub name: String,
}

impl StoredPasskey {
    pub fn info(&self) -> PasskeyInfo {
        PasskeyInfo {
            id: self.passkey.cred_id().clone(),
            name: self.name.clone(),
            created_at: self.created_at,
        }
    }
}

/// Information we might show to the user
#[derive(utoipa::ToSchema, Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyInfo {
    /// Passkey credential ID
    #[schema(value_type = String)]
    pub id: CredentialID,

    /// User-friendly name for this passkey
    pub name: String,

    /// When this passkey was registered
    #[schema(value_type = String, format = DateTime)]
    pub created_at: Timestamp,
}

/// An account, as the account administration API returns it
#[derive(utoipa::ToSchema, Debug, Serialize)]
pub struct AccountInfo {
    /// The account's id
    pub id: AccountId,

    /// Email address of the account
    pub email: String,

    /// Is this user an admin
    pub admin: bool,

    /// Account Status
    pub status: AccountStatus,

    /// Passkey Information
    pub passkeys: Vec<PasskeyInfo>,

    /// Password Information
    pub password: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new_account() {
        let account = Account::new("test@example.com".to_string());
        assert_eq!(account.email, "test@example.com");
        assert!(account.passkeys.is_empty());
        assert_eq!(account.status, AccountStatus::Active);
        assert!(account.is_active());
    }

    #[test]
    fn test_new_account_normalizes_email() {
        let account = Account::new("  Alice@Example.COM ".to_string());
        assert_eq!(account.email, "alice@example.com");
        assert_eq!(normalize_email("Bob@Example.com"), "bob@example.com");
    }

    #[test]
    fn test_account_with_chosen_id() {
        let id = AccountId::generate();
        let account = Account::with_id(id, " Test@Example.com ".to_string());
        assert_eq!(account.id, id);
        assert_eq!(account.email, "test@example.com");
    }

    #[test]
    fn test_account_serialization() {
        let account = Account::new("test@example.com".to_string());
        let json = serde_json::to_string(&account).unwrap();
        let deserialized: Account = serde_json::from_str(&json).unwrap();
        assert_eq!(account.email, deserialized.email);
        assert_eq!(account.status, deserialized.status);
    }

    #[test]
    fn test_account_status() {
        let mut account = Account::new("test@example.com".to_string());
        assert!(account.is_active());

        account.status = AccountStatus::Disabled;
        assert!(!account.is_active());
    }
}

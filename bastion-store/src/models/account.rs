//! Account model for Bastion OAuth2 provider

use bastion_api::PasskeyId;
pub use bastion_api::{AccountInfo, AccountStatus, PasskeyInfo};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::{AuthenticationResult, Passkey};

use crate::error::{Error, Result};
use crate::models::AccountId;
use crate::passwords::{HashSecret as _, Password, PasswordError, PasswordHash};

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

/// The longest display name, in characters.
pub const MAX_DISPLAY_NAME_CHARS: usize = 100;

/// Clean up a typed display name. Returns `None` for a blank name, which clears
/// it, and an error message if the name is too long or has control characters.
pub fn normalize_display_name(name: &str) -> std::result::Result<Option<String>, &'static str> {
    let name = name.trim();
    if name.is_empty() {
        return Ok(None);
    }
    if name.chars().count() > MAX_DISPLAY_NAME_CHARS {
        return Err("display name is too long");
    }
    if name.chars().any(char::is_control) {
        return Err("display name can't contain control characters");
    }
    Ok(Some(name.to_string()))
}

/// User account
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    /// The account's identity. Refer to an account by this, not by its email.
    pub id: AccountId,

    /// Email address. Unique, and normalized; see [`normalize_email`]. Used to
    /// find an account at login and for display, not as an identifier.
    pub email: String,

    /// Name to show for this account instead of its email, if the person set
    /// one. Free text, not unique, and never an identifier.
    #[serde(default)]
    pub display_name: Option<String>,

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
            display_name: None,
            password: None,
            passkeys: Vec::new(),
            created_at: Timestamp::now(),
            status: AccountStatus::Active,
            admin: false,
        }
    }

    /// Set the password for this account. Apply a plain-text password. The hash will be computed and recorded.
    pub async fn set_password(&mut self, password: &Password) -> Result<(), crate::error::Error> {
        self.password = Some(password.hash().await?);
        Ok(())
    }

    /// Verify that the password is correct.
    pub async fn verify_password(&self, password: &Password) -> Result<(), PasswordError> {
        match &self.password {
            Some(hash) => hash.verify(password).await,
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

    /// Get the display name or email if no display name is set
    pub fn display_or_email(&self) -> &str {
        self.display_name.as_deref().unwrap_or(&self.email)
    }

    /// Minimal Account Information
    pub fn info(&self) -> AccountInfo {
        AccountInfo {
            email: self.email.clone(),
            display_name: self.display_name.clone(),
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

    /// Record a successful authentication with one of the account's passkeys.
    ///
    /// Fails with [`Error::UnknownPasskey`] if the account does not hold the passkey used, or the
    /// result does not match it.
    pub fn update_passkey(&mut self, auth_result: &AuthenticationResult) -> Result<()> {
        if let Some(stored) = self
            .passkeys
            .iter_mut()
            .find(|sp| sp.passkey.cred_id() == auth_result.cred_id())
        {
            match stored.passkey.update_credential(auth_result) {
                None => tracing::warn!("Credential mismatch"),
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

        Err(Error::UnknownPasskey(self.id))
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
    /// What may be shown of this passkey.
    pub fn info(&self) -> PasskeyInfo {
        PasskeyInfo {
            id: PasskeyId::new(self.passkey.cred_id().clone()),
            name: self.name.clone(),
            created_at: self.created_at,
        }
    }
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

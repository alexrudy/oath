//! Account management operations

use crate::db::Database;
use crate::error::{AuthError, AuthErrorKind, Error, Result};
use crate::models::AccountId;
use crate::models::account::normalize_display_name;
use crate::models::{Account, AccountStatus};
use webauthn_rs::prelude::{CredentialID, Passkey};

/// Manages account CRUD operations and modifications
///
/// Accounts are addressed by id. [`AccountManager::load_account_by_email`] is
/// for turning what a person typed (a login, or an argument to the CLI) into an
/// account; after that, use its id.
///
/// Accounts live in the database. Every modification goes through
/// [`Accounts::update`](crate::db::repos::Accounts::update), so it is applied
/// atomically to the stored account rather than to a copy that may be stale.
#[derive(Debug)]
pub struct AccountManager {}

impl AccountManager {
    /// Create a new account manager
    pub fn new() -> Self {
        Self {}
    }

    /// Load an account by id
    #[tracing::instrument(skip_all, fields(account_id = %account_id))]
    pub async fn load_account(&self, db: &Database, account_id: AccountId) -> Result<Account> {
        tracing::debug!("Loading account");

        db.accounts()
            .get_by_id(account_id)
            .await?
            .ok_or_else(|| account_not_found(account_id, "account not found in database"))
    }

    /// Load an account by email, for turning a typed address into an account.
    #[tracing::instrument(skip_all)]
    pub async fn load_account_by_email(&self, db: &Database, email: &str) -> Result<Account> {
        tracing::debug!("Loading account by email");

        db.accounts().get_by_email(email).await?.ok_or_else(|| {
            AuthError::builder(AuthErrorKind::AccountNotFound)
                .email(email)
                .context("no account has this email")
                .build()
                .into()
        })
    }

    /// Save an account (used after modifications)
    ///
    /// Creates the account if it does not exist. Prefer the targeted methods
    /// below for changing an existing account: this overwrites every field with
    /// the caller's copy.
    #[tracing::instrument(skip_all, fields(account_id = %account.id))]
    pub async fn save_account(&self, db: &Database, account: &Account) -> Result<()> {
        tracing::debug!("Saving account");

        db.accounts().save(account).await?;

        tracing::info!("Account saved successfully");
        Ok(())
    }

    /// Check if an account exists
    #[tracing::instrument(skip_all, fields(account_id = %account_id))]
    pub async fn account_exists(&self, db: &Database, account_id: AccountId) -> Result<bool> {
        tracing::debug!("Checking if account exists");

        Ok(db.accounts().exists(account_id).await?)
    }

    /// List all accounts in the system
    #[tracing::instrument(skip_all)]
    pub async fn list_accounts(&self, db: &Database) -> Result<Vec<Account>> {
        tracing::debug!("Listing all accounts");

        let accounts = db.accounts().list().await?;

        tracing::debug!(count = accounts.len(), "Accounts listed successfully");
        Ok(accounts)
    }

    /// Delete an account and all related data
    ///
    /// The database removes the account's passkeys and authorizations with it.
    #[tracing::instrument(skip_all, fields(account_id = %account_id))]
    pub async fn delete_account(&self, db: &Database, account_id: AccountId) -> Result<()> {
        tracing::debug!("Deleting account");

        if !db.accounts().delete(account_id).await? {
            return Err(account_not_found(
                account_id,
                "account not found for deletion",
            ));
        }

        tracing::info!("Account deleted successfully");
        Ok(())
    }

    /// Add a passkey to an account
    #[tracing::instrument(skip_all, fields(account_id = %account_id))]
    pub async fn add_passkey(
        &self,
        db: &Database,
        account_id: AccountId,
        passkey: Passkey,
        name: String,
    ) -> Result<()> {
        tracing::debug!(%account_id, "Adding passkey to account");

        self.modify(
            db,
            account_id,
            "account not found to add a passkey",
            |account| {
                account.add_passkey(passkey, name);
                Ok(())
            },
        )
        .await?;

        tracing::info!(%account_id, "Passkey added successfully");
        Ok(())
    }

    /// Remove a passkey from an account
    #[tracing::instrument(skip_all, fields(account_id = %account_id))]
    pub async fn remove_passkey(
        &self,
        db: &Database,
        account_id: AccountId,
        credential_id: &CredentialID,
    ) -> Result<()> {
        tracing::debug!(%account_id, "Removing passkey from account");

        self.modify(
            db,
            account_id,
            "account not found to remove a passkey",
            |account| {
                let initial_count = account.passkeys.len();
                account
                    .passkeys
                    .retain(|pk| pk.passkey.cred_id() != credential_id);

                if account.passkeys.len() == initial_count {
                    return Err(AuthError::builder(AuthErrorKind::InvalidCredentials)
                        .account_id(account_id)
                        .credential_id(format!("{:?}", credential_id))
                        .context("passkey not found in account")
                        .build()
                        .into());
                }
                Ok(())
            },
        )
        .await?;

        tracing::info!(%account_id, "Passkey removed successfully");
        Ok(())
    }

    /// Set the display name of an account. A blank name clears it.
    ///
    /// Returns the name as stored, or `None` if it was cleared.
    #[tracing::instrument(skip_all, fields(account_id = %account_id))]
    pub async fn set_display_name(
        &self,
        db: &Database,
        account_id: AccountId,
        name: &str,
    ) -> Result<Option<String>> {
        let name = normalize_display_name(name).map_err(Error::invalid_request)?;

        self.modify(
            db,
            account_id,
            "account not found to set a display name",
            |account| {
                account.display_name = name.clone();
                Ok(())
            },
        )
        .await?;

        tracing::info!(%account_id, "Display name updated");
        Ok(name)
    }

    /// Disable an account (prevent authentication)
    #[tracing::instrument(skip_all, fields(account_id = %account_id))]
    pub async fn disable_account(&self, db: &Database, account_id: AccountId) -> Result<()> {
        tracing::debug!(%account_id, "Disabling account");

        self.modify(db, account_id, "account not found to disable", |account| {
            account.status = AccountStatus::Disabled;
            Ok(())
        })
        .await?;

        tracing::info!(%account_id, "Account disabled successfully");
        Ok(())
    }

    /// Enable a previously disabled account
    #[tracing::instrument(skip_all, fields(account_id = %account_id))]
    pub async fn enable_account(&self, db: &Database, account_id: AccountId) -> Result<()> {
        tracing::debug!(%account_id, "Enabling account");

        self.modify(db, account_id, "account not found to enable", |account| {
            account.status = AccountStatus::Active;
            Ok(())
        })
        .await?;

        tracing::info!(%account_id, "Account enabled successfully");
        Ok(())
    }

    /// Promote an account to admin status
    #[tracing::instrument(skip_all, fields(account_id = %account_id))]
    pub async fn promote_to_admin(&self, db: &Database, account_id: AccountId) -> Result<()> {
        tracing::debug!(%account_id, "Promoting account to admin");

        self.modify(db, account_id, "account not found to promote", |account| {
            account.admin = true;
            Ok(())
        })
        .await?;

        tracing::info!(%account_id, "Account promoted to admin successfully");
        Ok(())
    }

    /// Demote an account from admin status
    #[tracing::instrument(skip_all, fields(account_id = %account_id))]
    pub async fn demote_from_admin(&self, db: &Database, account_id: AccountId) -> Result<()> {
        tracing::debug!(%account_id, "Demoting account from admin");

        self.modify(db, account_id, "account not found to demote", |account| {
            account.admin = false;
            Ok(())
        })
        .await?;

        tracing::info!(%account_id, "Account demoted from admin successfully");
        Ok(())
    }

    /// Revoke the password of an account
    #[tracing::instrument(skip_all, fields(account_id = %account_id))]
    pub async fn revoke_password(&self, db: &Database, account_id: AccountId) -> Result<()> {
        tracing::debug!(%account_id, "Revoking password");

        self.modify(
            db,
            account_id,
            "account not found to revoke a password",
            |account| {
                account.password = None;
                Ok(())
            },
        )
        .await?;

        tracing::info!(%account_id, "Password revoked successfully");
        Ok(())
    }

    /// Apply `change` to the stored account atomically, or fail with
    /// `AccountNotFound` (described by `missing`) if there is no such account.
    async fn modify<T, F>(
        &self,
        db: &Database,
        account_id: AccountId,
        missing: &str,
        change: F,
    ) -> Result<T>
    where
        F: FnOnce(&mut Account) -> Result<T> + Send,
        T: Send,
    {
        db.accounts()
            .update(account_id, change)
            .await?
            .ok_or_else(|| account_not_found(account_id, missing))
    }
}

/// The error for an account id that names no account.
pub(crate) fn account_not_found(account_id: AccountId, context: &str) -> Error {
    AuthError::builder(AuthErrorKind::AccountNotFound)
        .account_id(account_id)
        .context(context)
        .build()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn test_database() -> Database {
        let database = Database::in_memory().await.unwrap();
        database.migrate().await.unwrap();
        database
    }

    /// Save an account with this email and return it.
    async fn save(manager: &AccountManager, db: &Database, email: &str) -> Account {
        let account = Account::new(email.to_string());
        manager.save_account(db, &account).await.unwrap();
        account
    }

    #[test]
    fn test_account_manager_creation() {
        let _manager = AccountManager::new();
    }

    #[tokio::test]
    async fn test_load_account_not_found() {
        let manager = AccountManager::new();
        let db = test_database().await;

        assert!(
            manager
                .load_account(&db, AccountId::generate())
                .await
                .is_err()
        );
        assert!(
            manager
                .load_account_by_email(&db, "nonexistent@example.com")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn test_set_display_name() {
        let manager = AccountManager::new();
        let db = test_database().await;
        let account = save(&manager, &db, "name@example.com").await;

        let stored = manager
            .set_display_name(&db, account.id, "  Alex  ")
            .await
            .unwrap();
        assert_eq!(stored.as_deref(), Some("Alex"));
        let loaded = manager.load_account(&db, account.id).await.unwrap();
        assert_eq!(loaded.display_name.as_deref(), Some("Alex"));

        // Too long, or with control characters: refused, and the name is unchanged.
        let long = "x".repeat(101);
        assert!(
            manager
                .set_display_name(&db, account.id, &long)
                .await
                .is_err()
        );
        assert!(
            manager
                .set_display_name(&db, account.id, "a\nb")
                .await
                .is_err()
        );
        let loaded = manager.load_account(&db, account.id).await.unwrap();
        assert_eq!(loaded.display_name.as_deref(), Some("Alex"));

        // Blank clears it.
        assert_eq!(
            manager
                .set_display_name(&db, account.id, " ")
                .await
                .unwrap(),
            None
        );
        let loaded = manager.load_account(&db, account.id).await.unwrap();
        assert_eq!(loaded.display_name, None);

        assert!(
            manager
                .set_display_name(&db, AccountId::generate(), "Nobody")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn test_account_lifecycle() {
        let manager = AccountManager::new();
        let db = test_database().await;

        let account = save(&manager, &db, "test@example.com").await;

        // Load it back, by id and by email
        let loaded = manager.load_account(&db, account.id).await.unwrap();
        assert_eq!(loaded.email, "test@example.com");
        assert!(loaded.is_active());
        assert!(!loaded.admin);
        let by_email = manager
            .load_account_by_email(&db, "Test@Example.com")
            .await
            .unwrap();
        assert_eq!(by_email.id, account.id);

        // Delete it
        manager.delete_account(&db, account.id).await.unwrap();

        // Verify deleted
        assert!(!manager.account_exists(&db, account.id).await.unwrap());
    }

    #[tokio::test]
    async fn test_promote_to_admin() {
        let manager = AccountManager::new();
        let db = test_database().await;
        let account = save(&manager, &db, "test@example.com").await;

        manager.promote_to_admin(&db, account.id).await.unwrap();

        let loaded = manager.load_account(&db, account.id).await.unwrap();
        assert!(loaded.admin);
    }

    #[tokio::test]
    async fn test_demote_from_admin() {
        let manager = AccountManager::new();
        let db = test_database().await;

        // Create and save an admin account
        let mut account = Account::new("test@example.com".to_string());
        account.admin = true;
        manager.save_account(&db, &account).await.unwrap();

        // Demote from admin
        manager.demote_from_admin(&db, account.id).await.unwrap();

        // Verify admin status was removed
        let loaded = manager.load_account(&db, account.id).await.unwrap();
        assert!(!loaded.admin);
    }

    #[tokio::test]
    async fn test_disable_enable_account() {
        let manager = AccountManager::new();
        let db = test_database().await;
        let account = save(&manager, &db, "test@example.com").await;

        // Disable
        manager.disable_account(&db, account.id).await.unwrap();

        let loaded = manager.load_account(&db, account.id).await.unwrap();
        assert!(!loaded.is_active());

        // Enable
        manager.enable_account(&db, account.id).await.unwrap();

        let loaded = manager.load_account(&db, account.id).await.unwrap();
        assert!(loaded.is_active());
    }

    #[tokio::test]
    async fn test_list_accounts() {
        let manager = AccountManager::new();
        let db = test_database().await;

        // Create multiple accounts
        save(&manager, &db, "test1@example.com").await;
        save(&manager, &db, "test2@example.com").await;

        // List them
        let accounts = manager.list_accounts(&db).await.unwrap();
        assert_eq!(accounts.len(), 2);

        let emails: Vec<&str> = accounts.iter().map(|a| a.email.as_str()).collect();
        assert!(emails.contains(&"test1@example.com"));
        assert!(emails.contains(&"test2@example.com"));
    }

    #[tokio::test]
    async fn test_delete_account_not_found() {
        let manager = AccountManager::new();
        let db = test_database().await;

        let result = manager.delete_account(&db, AccountId::generate()).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_missing_account_errors_are_not_found() {
        let manager = AccountManager::new();
        let db = test_database().await;

        let error = manager
            .promote_to_admin(&db, AccountId::generate())
            .await
            .unwrap_err();
        assert_eq!(error.status_code(), axum::http::StatusCode::NOT_FOUND);

        let error = manager
            .revoke_password(&db, AccountId::generate())
            .await
            .unwrap_err();
        assert_eq!(error.status_code(), axum::http::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_add_and_remove_passkey() {
        let manager = AccountManager::new();
        let db = test_database().await;
        let account = save(&manager, &db, "test@example.com").await;

        let key = crate::db::testing::passkey(b"credential");
        manager
            .add_passkey(&db, account.id, key.clone(), "laptop".to_string())
            .await
            .unwrap();
        let loaded = manager.load_account(&db, account.id).await.unwrap();
        assert_eq!(loaded.passkeys.len(), 1);
        assert_eq!(loaded.passkeys[0].name, "laptop");

        // Removing an unknown credential is an error and changes nothing.
        let unknown = crate::db::testing::passkey(b"someone-else");
        let error = manager
            .remove_passkey(&db, account.id, unknown.cred_id())
            .await
            .unwrap_err();
        assert_eq!(error.status_code(), axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(
            manager
                .load_account(&db, account.id)
                .await
                .unwrap()
                .passkeys
                .len(),
            1
        );

        manager
            .remove_passkey(&db, account.id, key.cred_id())
            .await
            .unwrap();
        assert!(
            manager
                .load_account(&db, account.id)
                .await
                .unwrap()
                .passkeys
                .is_empty()
        );
    }

    #[tokio::test]
    async fn test_revoke_password() {
        let manager = AccountManager::new();
        let db = test_database().await;

        let mut account = Account::new("test@example.com".to_string());
        account
            .set_password(&crate::passwords::Password::from("hunter2".to_string()))
            .await
            .unwrap();
        manager.save_account(&db, &account).await.unwrap();

        manager.revoke_password(&db, account.id).await.unwrap();
        let loaded = manager.load_account(&db, account.id).await.unwrap();
        assert!(loaded.password.is_none());
    }

    /// An account deleted and registered again under the same email is a
    /// different account: the old id must not reach it.
    #[tokio::test]
    async fn test_old_id_does_not_reach_a_re_registered_email() {
        let manager = AccountManager::new();
        let db = test_database().await;
        let old = save(&manager, &db, "test@example.com").await;
        manager.delete_account(&db, old.id).await.unwrap();
        let new = save(&manager, &db, "test@example.com").await;

        assert!(manager.load_account(&db, old.id).await.is_err());
        assert!(manager.promote_to_admin(&db, old.id).await.is_err());
        assert!(!manager.load_account(&db, new.id).await.unwrap().admin);
    }
}

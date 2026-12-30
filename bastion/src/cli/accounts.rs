//! Account management CLI commands

use crate::auth::{AccountManager, RegistrationManager};
use crate::config::Config;
use crate::db::Database;
use crate::error::{OAuthError, Result};
use crate::models::AccountId;
use crate::models::{Account, RegistrationLink};
use crate::passwords::Passcode;
use crate::passwords::{GenerateSecret as _, HashSecret as _};

use clap::{Args, Subcommand};
use oath_types::token::OAuthErrorCode;
use std::time::Duration;

/// The account an operator means by `account`: an id, or an email address.
///
/// Everything after this works on the account's id, so a command acts on the
/// account that was found, whichever way it was named.
pub(super) async fn resolve_account(db: &Database, account: &str) -> Result<Account> {
    let manager = AccountManager::new();
    match account.trim().parse::<AccountId>() {
        Ok(id) => manager.load_account(db, id).await,
        Err(_) => manager.load_account_by_email(db, account).await,
    }
}

/// Create a new account registration link
#[derive(Debug, Args)]
pub struct NewAccountCommand {
    /// Email address for the new account
    pub email: String,
}

impl NewAccountCommand {
    /// Execute the new account command
    pub async fn execute(self, config: &Config, db: &Database) -> Result<()> {
        tracing::debug!("Creating new account registration link");

        let manager = RegistrationManager::new(config);

        let link = manager.new_account(db, &self.email).await?;
        // Output results
        println!("Registration link created successfully!");
        println!();
        println!("Account: {}", link.account);
        println!("Email: {}", link.email);
        println!(
            "Registration URL: {}/register/{}",
            config.server.origin,
            link.token.reveal()
        );

        if let Some(code) = link.code {
            println!("Registration code: {}", code);
            println!();
        }

        println!("The password can only be used once during registration.");

        Ok(())
    }
}

/// Account management subcommands
#[derive(Debug, Subcommand)]
pub enum AccountsCommand {
    /// List all accounts
    List,

    /// Delete an account
    Delete(DeleteAccountCommand),

    /// Revoke authorization for a specific service
    Revoke(RevokeAuthorizationCommand),

    /// Promote an account to admin status
    PromoteAdmin(PromoteAdminCommand),

    /// Generate a credential reset for an account
    #[clap(subcommand)]
    Reset(ResetCommand),
}

impl AccountsCommand {
    /// Execute the accounts command
    pub async fn execute(self, config: &Config, db: &Database) -> Result<()> {
        match self {
            AccountsCommand::List => list_accounts(db).await,
            AccountsCommand::Delete(cmd) => cmd.execute(db).await,
            AccountsCommand::Revoke(cmd) => cmd.execute(db).await,
            AccountsCommand::PromoteAdmin(cmd) => cmd.execute(db).await,
            AccountsCommand::Reset(ResetCommand::Passkey(cmd)) => cmd.execute(config, db).await,
            AccountsCommand::Reset(ResetCommand::Password(cmd)) => cmd.execute(config, db).await,
        }
    }
}

/// Reset account credentials subcommand
#[derive(Debug, Subcommand)]
pub enum ResetCommand {
    Passkey(ResetPasskey),
    Password(ResetPassword),
}

/// Delete an account
#[derive(Debug, Args)]
pub struct DeleteAccountCommand {
    /// Id or email address of the account to delete
    pub account: String,
}

impl DeleteAccountCommand {
    async fn execute(self, db: &Database) -> Result<()> {
        let account = resolve_account(db, &self.account).await?;
        tracing::debug!(account_id = %account.id, "Deleting account");

        let account_manager = AccountManager::new();
        account_manager.delete_account(db, account.id).await?;

        println!("Account deleted: {} ({})", account.email, account.id);

        Ok(())
    }
}

/// Revoke authorization for a specific service
#[derive(Debug, Args)]
pub struct RevokeAuthorizationCommand {
    /// Id or email address of the account
    pub account: String,

    /// Client ID of the service to revoke
    #[arg(long)]
    pub client_id: String,
}

impl RevokeAuthorizationCommand {
    async fn execute(self, db: &Database) -> Result<()> {
        let account = resolve_account(db, &self.account).await?;
        tracing::info!(
            account_id = %account.id,
            client_id = %self.client_id,
            "Revoking authorization"
        );

        // Delete authorization
        if !db
            .authorizations()
            .revoke(account.id, &self.client_id)
            .await?
        {
            return Err(OAuthError::builder(OAuthErrorCode::AuthorizationNotFound)
                .client_id(&self.client_id)
                .context("authorization not found for revocation")
                .build()
                .into());
        }

        println!(
            "Authorization revoked for {} on account {}",
            self.client_id, account.email
        );

        Ok(())
    }
}

/// List all accounts
async fn list_accounts(db: &Database) -> Result<()> {
    tracing::debug!("Listing all accounts");

    let account_manager = AccountManager::new();
    let accounts = account_manager.list_accounts(db).await?;

    if accounts.is_empty() {
        println!("No accounts found.");
        return Ok(());
    }

    println!("Accounts:");
    for account in accounts {
        println!(
            "  {} - {} - {} passkey(s) - {} - created {} - {}",
            account.id,
            account.email,
            account.passkeys.len(),
            match account.status {
                crate::models::AccountStatus::Active => "active",
                crate::models::AccountStatus::Disabled => "disabled",
            },
            account.created_at,
            if account.admin { "admin" } else { "user" }
        );
    }

    Ok(())
}

#[derive(Debug, Args)]
pub struct PromoteAdminCommand {
    /// Account id or email
    account: String,
}

impl PromoteAdminCommand {
    async fn execute(self, db: &Database) -> Result<()> {
        let account = resolve_account(db, &self.account).await?;
        tracing::debug!(account_id = %account.id, "Promoting to admin");

        let account_manager = AccountManager::new();
        account_manager.promote_to_admin(db, account.id).await?;

        println!("Promoted {} to admin", account.email);
        Ok(())
    }
}

#[derive(Debug, Args)]
pub struct ResetPasskey {
    /// Account id or email
    account: String,

    /// Registration link expiry in minutes (default: 15)
    #[arg(long, default_value = "15")]
    pub ttl_minutes: u64,
}

impl ResetPasskey {
    async fn execute(self, config: &Config, db: &Database) -> Result<()> {
        let account = resolve_account(db, &self.account).await?;
        tracing::info!(account_id = %account.id, "Generating a reset link");

        // Generate random password
        let passcode = Passcode::generate();

        let passcode_hash = passcode.hash().await?;

        // Create registration link
        let link = RegistrationLink::reset_passkey(
            account.id,
            passcode_hash,
            Duration::from_mins(self.ttl_minutes),
            db.clock().now(),
        );

        // Save registration link
        db.registration_links().save(&link).await?;

        // Output results
        println!("Reset link created successfully!");
        println!();
        println!("Account: {} ({})", account.email, account.id);
        println!(
            "Reset URL: {}/register/{}",
            config.server.origin,
            link.token.reveal()
        );
        println!("Registration code: {}", passcode);
        println!();
        println!("This link expires in {} minutes.", self.ttl_minutes);
        println!("The registration code can only be used once during reset.");

        Ok(())
    }
}

#[derive(Debug, Args)]
pub struct ResetPassword {
    /// Account id or email
    account: String,

    /// Registration link expiry in minutes (default: 15)
    #[arg(long, default_value = "15")]
    pub ttl_minutes: u64,
}

impl ResetPassword {
    async fn execute(self, config: &Config, db: &Database) -> Result<()> {
        let account = resolve_account(db, &self.account).await?;
        tracing::info!(account_id = %account.id, "Generating a reset link");

        let code = if config.registration.allow_insecure {
            None
        } else {
            Some(Passcode::generate())
        };

        // Create registration link
        let code_hash = match &code {
            Some(code) => Some(code.hash().await?),
            None => None,
        };
        let link = RegistrationLink::reset_password(
            account.id,
            code_hash,
            Duration::from_mins(self.ttl_minutes),
            db.clock().now(),
        );

        // Save registration link
        db.registration_links().save(&link).await?;

        // Output results
        println!("Reset password link created successfully!");
        println!();
        println!("Account: {} ({})", account.email, account.id);
        println!(
            "Reset URL: {}/register/{}",
            config.server.origin,
            link.token.reveal()
        );
        if let Some(code) = code {
            println!("Reset Code: {}", code);
        }
        println!("This link expires in {} minutes.", self.ttl_minutes);

        Ok(())
    }
}

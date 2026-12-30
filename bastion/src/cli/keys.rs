//! Key generation utilities for JWT signing

use crate::auth::middleware::cookie_key_to_pem;
use crate::db::COOKIE_KEY;
use crate::db::Database;
use crate::error::{Error, Result};
use crate::keyring::KEY_COUNT;
use crate::models::keys::PEMKey;
use axum_extra::extract::cookie::Key;
use clap::{Args, Subcommand};
use jaws::crypto::rsa::PrivateKey;
use jaws::crypto::rsa::pkcs8::{DecodePrivateKey, EncodePublicKey, LineEnding};

/// Key management subcommands
#[derive(Debug, Subcommand)]
pub enum KeysCommand {
    /// Generate new RSA key pair for JWT signing
    Generate(GenerateKeysCommand),

    /// Show public key information
    Info,
}

impl KeysCommand {
    /// Execute the keys command
    pub async fn execute(self, database: &Database) -> Result<()> {
        match self {
            KeysCommand::Generate(cmd) => cmd.execute(database).await,
            KeysCommand::Info => show_key_info(database).await,
        }
    }
}

/// Generate new RSA key pair
#[derive(Debug, Args)]
pub struct GenerateKeysCommand {
    /// RSA key size in bits (default: 2048)
    #[arg(long, default_value = "2048")]
    pub bits: usize,

    /// Force overwrite existing keys
    #[arg(long)]
    pub force: bool,
}

impl GenerateKeysCommand {
    async fn execute(self, database: &Database) -> Result<()> {
        tracing::info!(bits = self.bits, "Generating RSA key pair");

        // Check if keys already exist
        if !self.force && !database.keys().signing_keys().await?.is_empty() {
            return Err(crate::error::Error::invalid_request(
                "Keys already exist. Use --force to overwrite.".to_string(),
            ));
        }

        println!("Generating {}-bit RSA key pair...", self.bits);

        let cookie_pem = cookie_key_to_pem(&Key::generate())?;

        // The cookie key is stored beside the signing key, so a failure never leaves a
        // new signing key beside an old cookie key.
        crate::keyring::generate_keys(database, self.bits).await?;
        database
            .keys()
            .put_all(&[(COOKIE_KEY, PEMKey::new(cookie_pem))])
            .await?;

        println!("Keys generated successfully!");
        println!("Stored {KEY_COUNT} signing keys and '{COOKIE_KEY}' in the database.");
        println!("A running server picks up the new signing keys within an hour.");
        println!(
            "Restart it to use them at once. The cookie key is read only at startup, so a restart is needed for it too."
        );
        println!("Run 'bastion keys info' to show the public key.");

        Ok(())
    }
}

/// Show the public keys, oldest first, with the role each plays in the rotation
async fn show_key_info(database: &Database) -> Result<()> {
    let entries = database.keys().signing_keys().await?;
    if entries.is_empty() {
        return Err(Error::config(
            "No private key found. Run 'bastion keys generate' first.",
        ));
    }

    let current = entries.len().saturating_sub(2);
    for (position, entry) in entries.iter().enumerate() {
        let private_key = PrivateKey::from_pkcs8_pem(&entry.key.pem)
            .map_err(|e| Error::config(format!("Failed to parse private key: {e}")))?;
        let public_pem = private_key
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .map_err(|e| Error::internal(format!("Failed to encode public key: {e}")))?;

        let role = match position.cmp(&current) {
            std::cmp::Ordering::Less => "previous",
            std::cmp::Ordering::Equal => "current",
            std::cmp::Ordering::Greater => "next",
        };
        println!("Public Key {} ({role}):", entry.key.id);
        println!("{}", public_pem);
    }

    Ok(())
}

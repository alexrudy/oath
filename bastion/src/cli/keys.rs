//! Key generation utilities for JWT signing

use crate::auth::middleware::cookie_key_to_pem;
use crate::db::Database;
use crate::db::entities::{COOKIE_KEY, JWT_PRIVATE_KEY};
use crate::error::{Error, Result};
use crate::models::keys::PEMKey;
use axum_extra::extract::cookie::Key;
use clap::{Args, Subcommand};
use jaws::crypto::rsa::PrivateKey;
use jaws::crypto::rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;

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
        if !self.force && database.keys().exists(JWT_PRIVATE_KEY).await? {
            return Err(crate::error::Error::invalid_request(
                "Keys already exist. Use --force to overwrite.".to_string(),
            ));
        }

        println!("Generating {}-bit RSA key pair...", self.bits);

        // Generate private key
        let mut rng = UnwrapErr(SysRng);
        let private_key = PrivateKey::new(&mut rng, self.bits).map_err(|e| {
            crate::error::Error::internal(format!("Failed to generate private key: {}", e))
        })?;

        // Encode keys to PEM
        let private_pem = private_key.to_pkcs8_pem(LineEnding::LF).map_err(|e| {
            crate::error::Error::internal(format!("Failed to encode private key: {}", e))
        })?;

        let cookie_pem = cookie_key_to_pem(&Key::generate())?;

        // Both keys are stored together, so a failure never leaves a new signing
        // key beside an old cookie key.
        database
            .keys()
            .put_all(&[
                (JWT_PRIVATE_KEY, PEMKey::new(private_pem)),
                (COOKIE_KEY, PEMKey::new(cookie_pem)),
            ])
            .await?;

        println!("Keys generated successfully!");
        println!("Stored in the database as '{JWT_PRIVATE_KEY}' and '{COOKIE_KEY}'.");
        println!("Run 'bastion keys info' to show the public key.");

        Ok(())
    }
}

/// Show public key information
async fn show_key_info(database: &Database) -> Result<()> {
    let private_pem =
        database.keys().get(JWT_PRIVATE_KEY).await?.ok_or_else(|| {
            Error::config("No private key found. Run 'bastion keys generate' first.")
        })?;

    let private_key = PrivateKey::from_pkcs8_pem(&private_pem.pem)
        .map_err(|e| Error::config(format!("Failed to parse private key: {e}")))?;
    let public_pem = private_key
        .to_public_key()
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| Error::internal(format!("Failed to encode public key: {e}")))?;

    println!("Public Key:");
    println!("{}", public_pem);

    Ok(())
}

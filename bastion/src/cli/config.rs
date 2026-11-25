use std::path::PathBuf;

use clap::{Args, Subcommand};

use crate::config::Config;
use crate::error::{CommonError, Error, Result};

/// Configuration commands for the bastion CLI.
#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Write a default configuration file to the specified path
    Default(DefaultCommand),

    /// Validate the configuration file at the specified path
    Validate(ValidateCommand),
}

impl ConfigCommand {
    /// Execute the config command
    pub async fn execute(self) -> Result<()> {
        match self {
            ConfigCommand::Default(cmd) => cmd.execute().await,
            ConfigCommand::Validate(cmd) => cmd.execute().await,
        }
    }
}

#[derive(Debug, Args)]
pub struct DefaultCommand {
    /// Configuration file path
    path: PathBuf,
}

impl DefaultCommand {
    async fn execute(&self) -> Result<()> {
        let default_configuration = Config::default();

        match self.path.extension().map(|ext| ext.as_encoded_bytes()) {
            Some(b"toml") => {
                let contents = toml::to_string_pretty(&default_configuration)
                    .map_err(|error| Error::config(error.to_string()))?;
                tokio::fs::write(&self.path, contents)
                    .await
                    .map_err(|error| Error::config(error.to_string()))?;
            }
            Some(b"json") => {
                let contents = serde_json::to_string_pretty(&default_configuration)?;
                tokio::fs::write(&self.path, contents)
                    .await
                    .map_err(|error| Error::config(error.to_string()))?;
            }
            _ => {
                return Err(Error::Common(CommonError::Config(
                    "Unsupported file extension".into(),
                )));
            }
        }

        Ok(())
    }
}

#[derive(Debug, Args)]
pub struct ValidateCommand {
    /// Configuration file path
    path: PathBuf,
}

impl ValidateCommand {
    async fn execute(&self) -> Result<()> {
        match Config::from_file(&self.path) {
            Ok(_) => Ok(()),
            Err(error) => {
                eprintln!("Configuration at {} is not valid:", self.path.display());
                eprintln!("{}", error);
                Err(Error::Common(CommonError::Config(error.to_string())))
            }
        }
    }
}

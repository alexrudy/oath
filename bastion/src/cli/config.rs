use std::{
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::{Args, Subcommand};

use crate::config::Config;
use crate::error::{CommonError, Error, Result};

/// Configuration commands for the bastion CLI.
#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Write a default configuration file to the specified path
    Default(DefaultCommand),

    /// Check that a configuration file loads, and list the settings which would be ignored
    #[command(visible_alias = "validate")]
    Check(service_config::CheckArgs),
}

impl ConfigCommand {
    /// Execute the config command. `path` is the file to check unless the command names one.
    pub async fn execute(self, path: &Path) -> Result<ExitCode> {
        match self {
            ConfigCommand::Default(cmd) => cmd.execute().await.map(|()| ExitCode::SUCCESS),
            ConfigCommand::Check(args) => service_config::ConfigCommand::Check(args)
                .run(path, |path| Config::from_file(path))
                .map_err(|error| Error::config(error.to_string())),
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

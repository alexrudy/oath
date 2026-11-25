//! Database management commands

use clap::Subcommand;

use crate::config::Config;
use crate::db::Database;
use crate::error::Result;

/// Database management commands
#[derive(Debug, Subcommand)]
pub enum DbCommand {
    /// Apply pending schema migrations (the server also does this on startup).
    Migrate,

    /// Developer tooling for schema migrations (generate, snapshot, drop, reset).
    ///
    /// Arguments are passed to the Toasty migration CLI, for example:
    /// `bastion db migration generate --name add_column`. Run it from the
    /// directory containing `Toasty.toml`.
    #[cfg(feature = "migration-tools")]
    #[command(disable_help_flag = true)]
    Migration {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

impl DbCommand {
    /// Execute the database command
    pub async fn execute(self, config: &Config) -> Result<()> {
        let database = Database::connect(&config.database).await?;

        match self {
            DbCommand::Migrate => {
                let report = database.migrate().await?;
                println!(
                    "Applied {} migration(s); {} already up to date.",
                    report.applied(),
                    report.skipped()
                );
                Ok(())
            }
            #[cfg(feature = "migration-tools")]
            DbCommand::Migration { args } => {
                let toasty_config = toasty_cli::Config::load()
                    .map_err(|error| crate::error::Error::config(format!("{error:#}")))?;
                let cli = toasty_cli::ToastyCli::with_config(database.handle(), toasty_config);
                cli.parse_from(
                    ["toasty".to_string(), "migration".to_string()]
                        .into_iter()
                        .chain(args),
                )
                .await
                .map_err(|error| crate::error::Error::internal(format!("{error:#}")))
            }
        }
    }
}

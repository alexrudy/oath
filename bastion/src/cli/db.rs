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
    /// directory containing `Toasty.toml`, which is `bastion-store`.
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
            DbCommand::Migration { args } => Ok(database.migration_tool(args).await?),
        }
    }
}

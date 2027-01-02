//! Database management commands

use clap::Subcommand;

use crate::config::Config;
use crate::db::Database;
use crate::db::backup::Backups;
use crate::error::{Error, Result};

/// Database management commands
#[derive(Debug, Subcommand)]
pub enum DbCommand {
    /// Apply pending schema migrations (the server also does this on startup).
    Migrate,

    /// Upload a backup now. Needs `[database.backup]`.
    Backup,

    /// List the backups, oldest first.
    List,

    /// Restore a backup to the configured database path, where there must be no database
    ///
    /// Stop the server first, and move the database with its -wal and -shm files out of the
    /// way. See reference/BACKUPS.md.
    Restore {
        /// A name from `list`. Check its date: after a database is lost, the newest backup
        /// may be of its partly refilled replacement.
        name: String,
    },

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
        // Only `migrate` and `migration` open the database: opening a missing one makes an
        // empty one, which would be in the way of a restore.
        match self {
            DbCommand::Backup => {
                println!("{}", backups(config).await?.create().await?);
                Ok(())
            }
            DbCommand::List => {
                for name in backups(config).await?.list().await? {
                    println!("{name}");
                }
                Ok(())
            }
            DbCommand::Restore { name } => {
                let review = backups(config).await?.restore(&name).await?;
                for line in review {
                    println!("{line}");
                }
                println!(
                    "\nRestored {name} to {}. Anything revoked or removed since it was made is \
                     back: check the list above, and correct it once the server is up, before \
                     letting others reach it.",
                    config.database.path.display()
                );
                Ok(())
            }
            DbCommand::Migrate => {
                let database = Database::connect(&config.database).await?;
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
                let database = Database::connect(&config.database).await?;
                Ok(database.migration_tool(args).await?)
            }
        }
    }
}

async fn backups(config: &Config) -> Result<Backups> {
    Backups::open(&config.database)
        .await?
        .ok_or_else(|| Error::config("there is no [database.backup] section"))
}

//! Bastion is a simple OAuth2 Identity provider with Webauthn support

mod auth;
mod cli;
mod config;
mod csrf;
// Not consumed until the managers are ported to the database.
#[allow(dead_code, unused_imports)]
mod db;
mod embed;
mod error;
mod handlers;
mod mail;
mod models;
mod oauth;
mod parameters;
mod passwords;
mod redirect;
mod scope;
mod server;
mod r#static;
mod templates;
mod views;

#[cfg(test)]
mod e2e;

use clap::Parser;
use cli::{Cli, Commands};
use config::Config;
use db::Database;

#[tokio::main]
async fn main() -> error::Result<()> {
    // Initialize tracing
    tracing_subscriber::fmt::init();

    // Parse CLI arguments
    let cli = Cli::parse();

    if let Commands::Config(cmd) = cli.command {
        cmd.execute().await?;
        return Ok(());
    }

    // Load configuration
    let config = if let Some(config_path) = &cli.config {
        Config::from_file(config_path)?
    } else {
        Config::default()
    };

    // Database commands open the database themselves.
    if let Commands::Db(cmd) = cli.command {
        return cmd.execute(&config).await;
    }

    let database = Database::connect(&config.database).await?;
    database.migrate().await?;

    // Execute command
    match cli.command {
        Commands::Server(cmd) => cmd.execute(config, database).await,
        Commands::NewAccount(cmd) => cmd.execute(&config, &database).await,
        Commands::Accounts(cmd) => cmd.execute(&config, &database).await,
        Commands::Keys(cmd) => cmd.execute(&database).await,
        Commands::Clients(cmd) => cmd.execute(&config, &database).await,
        Commands::Sessions(cmd) => cmd.execute(&database).await,
        Commands::Mail(cmd) => cmd.execute(&database).await,
        Commands::Config(_) => unreachable!("This command ran before configuration was parsed"),
        Commands::Db(_) => unreachable!("This command ran before the database was opened"),
    }
}

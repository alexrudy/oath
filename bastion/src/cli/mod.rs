//! CLI commands for Bastion OAuth2 provider

pub mod accounts;
pub mod api_tokens;
pub mod apply;
pub mod client_tokens;
pub mod clients;
pub mod config;
pub mod db;
pub mod keys;
pub mod mail;
pub mod registrars;
pub mod server;
pub mod sessions;
pub mod token;

use clap::{Parser, Subcommand};

/// The package version and the git commit it was built from.
///
/// Uncommitted changes are not reflected in the commit hash.
pub const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (", env!("VERGEN_GIT_SHA"), ")");

/// How Bastion identifies itself in exported traces.
pub const SERVICE: telemetry::Service = telemetry::Service {
    name: "bastion",
    version: env!("CARGO_PKG_VERSION"),
    revision: env!("VERGEN_GIT_SHA"),
};

/// Bastion OAuth2 Provider
#[derive(Debug, Parser)]
#[command(name = "bastion", version = VERSION)]
#[command(about = "Private OAuth2 provider with passkey authentication", long_about = None)]
pub struct Cli {
    /// Path to configuration file
    #[arg(short, long, value_name = "FILE")]
    pub config: Option<String>,

    /// Subcommand to execute
    #[command(subcommand)]
    pub command: Commands,
}

/// Available commands
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Start the OAuth2 server
    Server(server::ServerCommand),

    /// Create a new account registration link
    NewAccount(accounts::NewAccountCommand),

    /// Account management commands
    #[command(subcommand)]
    Accounts(accounts::AccountsCommand),

    /// Make the clients a declaration file describes, as a registrar
    ///
    /// Reads a TOML or JSON file naming the clients an application needs, and its
    /// trusted publishers, and sends what differs to the Bastion at `--url` with a
    /// registrar's credential. It is safe to run again, never removes anything, and
    /// writes the secret of each client it makes to the file the declaration names.
    Apply(apply::ApplyCommand),

    /// Key generation utilities
    #[command(subcommand)]
    Keys(keys::KeysCommand),

    /// Mint a short-lived administrator token for local scripts
    ///
    /// The token is signed with the key in the database, so it works whether or not
    /// the server is running. Use the server's configuration: it only accepts tokens
    /// from its own issuer. A token cannot be listed or withdrawn, so keep its life
    /// short.
    Token(token::TokenCommand),

    /// Create, list and revoke administrators' API tokens
    #[command(subcommand)]
    ApiToken(api_tokens::ApiTokenCommand),

    /// Create, list and revoke tokens for one client, with scopes and grants of their own
    #[command(subcommand)]
    ClientToken(client_tokens::ClientTokenCommand),

    /// Create, inspect and revoke registrars: hosts which manage their own clients
    #[command(subcommand)]
    Registrars(registrars::RegistrarsCommand),

    /// Client management utilities
    #[command(subcommand)]
    Clients(clients::ClientsCommand),

    /// Session management utilities
    #[command(subcommand)]
    Sessions(sessions::SessionsCommand),

    /// Database management commands
    #[command(subcommand)]
    Db(db::DbCommand),

    /// Inspect mail recorded by the database mailer
    #[command(subcommand)]
    Mail(mail::MailCommand),

    /// Configuration utilities
    #[command(subcommand)]
    Config(config::ConfigCommand),
}

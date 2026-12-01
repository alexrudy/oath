//! `bastion api-token`: create, list and revoke administrators' API tokens on the server.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Subcommand};
use jiff::Timestamp;
use oath_types::ScopeSet;
use secret::Secret;

use super::accounts::resolve_account;
use crate::auth::api_tokens::{self, NewApiToken};
use crate::bootstrap;
use crate::config::Config;
use crate::db::Database;
use crate::error::{Error, Result};
use crate::models::{ApiTokenInfo, TokenId};

/// API token subcommands
#[derive(Debug, Subcommand)]
pub enum ApiTokenCommand {
    /// Create a token for an administrator, and print it. This is the only time it is shown
    Create(CreateApiTokenCommand),

    /// List the tokens on record
    List(ListApiTokensCommand),

    /// Revoke a token
    Revoke(RevokeApiTokenCommand),
}

impl ApiTokenCommand {
    /// Execute the api-token command
    pub async fn execute(self, config: &Config, db: &Database) -> Result<()> {
        match self {
            ApiTokenCommand::Create(command) => command.execute(config, db).await,
            ApiTokenCommand::List(command) => command.execute(db).await,
            ApiTokenCommand::Revoke(command) => command.execute(db).await,
        }
    }
}

/// The arguments of `bastion api-token create`.
#[derive(Debug, Args)]
pub struct CreateApiTokenCommand {
    /// Id or email address of the administrator the token is for
    #[arg(long)]
    pub account: String,

    /// A label for the token
    #[arg(long)]
    pub name: String,

    /// An administrative scope for the token (repeatable)
    #[arg(long = "scope", value_name = "SCOPE", required = true)]
    pub scopes: Vec<ScopeSet>,

    /// How long the token lasts, such as `30d`. Defaults to 30 days
    #[arg(long, value_parser = humantime::parse_duration)]
    pub ttl: Option<Duration>,

    /// Write the token to this file, readable only by you, instead of printing it
    #[arg(long, value_name = "FILE")]
    pub output: Option<PathBuf>,
}

impl CreateApiTokenCommand {
    async fn execute(self, config: &Config, db: &Database) -> Result<()> {
        let output = self.output.clone();
        let (info, token) = self.create(config, db).await?;
        match output {
            Some(path) => bootstrap::write_token(path, &token).await?,
            // Only the token goes to stdout, so that `$(...)` is the token.
            None => println!("{}", token.revealed()),
        }
        eprintln!("Token {} expires {}", info.id, info.expires_at);
        Ok(())
    }

    async fn create(self, config: &Config, db: &Database) -> Result<(ApiTokenInfo, Secret)> {
        let account = resolve_account(db, &self.account).await?;
        let new = NewApiToken {
            account: account.id,
            name: self.name,
            scope: self
                .scopes
                .iter()
                .flat_map(|set| set.iter().cloned())
                .collect(),
            ttl: self.ttl,
        };
        api_tokens::issue(&config.api_tokens, db, new).await
    }
}

/// The arguments of `bastion api-token list`.
#[derive(Debug, Args)]
pub struct ListApiTokensCommand {
    /// Only the tokens of the account with this id or email address
    #[arg(long)]
    pub account: Option<String>,
}

impl ListApiTokensCommand {
    async fn execute(self, db: &Database) -> Result<()> {
        let tokens = match &self.account {
            Some(account) => {
                let account = resolve_account(db, account).await?;
                db.api_tokens().list_for(account.id).await?
            }
            None => db.api_tokens().list().await?,
        };

        if tokens.is_empty() {
            println!("No API tokens.");
        }
        let now = Timestamp::now();
        for token in tokens {
            let status = match token.revoked_at {
                Some(at) => format!("revoked {at}"),
                None if now >= token.expires_at => format!("expired {}", token.expires_at),
                None => format!("expires {}", token.expires_at),
            };
            println!("{}  {}", token.id, token.name);
            println!("  account:   {}", token.account);
            println!("  scope:     {}", token.scope);
            println!("  created:   {}", token.created_at);
            println!("  status:    {status}");
            match token.last_used_at {
                Some(at) => println!("  last used: {at}"),
                None => println!("  last used: never"),
            }
        }
        Ok(())
    }
}

/// The arguments of `bastion api-token revoke`.
#[derive(Debug, Args)]
pub struct RevokeApiTokenCommand {
    /// Id of the token
    pub id: TokenId,
}

impl RevokeApiTokenCommand {
    async fn execute(self, db: &Database) -> Result<()> {
        if !db.api_tokens().revoke(self.id).await? {
            return Err(Error::invalid_request("no such API token"));
        }
        println!("Revoked {}", self.id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;
    use crate::cli::{Cli, Commands};
    use crate::testing::TestApp;

    const ADMIN: &str = "admin@example.com";

    fn command(args: &[&str]) -> ApiTokenCommand {
        let cli = Cli::try_parse_from(["bastion", "api-token"].iter().chain(args))
            .expect("valid arguments");
        match cli.command {
            Commands::ApiToken(command) => command,
            other => panic!("parsed {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_token_is_created_listed_and_revoked() {
        let app = TestApp::builder()
            .configure(|config| config.api_tokens.enabled = true)
            .account(ADMIN, "pw-12345678", true)
            .build()
            .await;
        let (config, db) = (&app.state.config, &app.state.db);

        let ApiTokenCommand::Create(create) = command(&[
            "create",
            "--account",
            ADMIN,
            "--name",
            "deploy",
            "--scope",
            "bastion:admin:clients",
            "--ttl",
            "7d",
        ]) else {
            panic!("not a create");
        };
        let (info, token) = create.create(config, db).await.unwrap();
        assert!(token.revealed().starts_with(api_tokens::PREFIX));
        assert_eq!(info.name, "deploy");
        assert_eq!(info.scope.to_string(), "bastion:admin:clients");

        command(&["list", "--account", ADMIN])
            .execute(config, db)
            .await
            .unwrap();
        command(&["revoke", &info.id.to_string()])
            .execute(config, db)
            .await
            .unwrap();

        let stored = db.api_tokens().list().await.unwrap();
        assert!(stored[0].revoked_at.is_some());
    }

    #[test]
    fn a_scope_must_be_given() {
        let args = [
            "bastion",
            "api-token",
            "create",
            "--account",
            ADMIN,
            "--name",
            "deploy",
        ];
        assert!(Cli::try_parse_from(args).is_err());
    }
}

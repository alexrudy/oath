//! `bastion client-token`: create, list and revoke tokens for one client on the server.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Subcommand};
use oath_grants::Grants;
use oath_types::ScopeSet;
use secret::Secret;

use super::accounts::resolve_account;
use crate::bootstrap;
use crate::config::Config;
use crate::db::Database;
use crate::error::{Error, Result};
use crate::models::{ClientTokenInfo, TokenId};
use crate::oauth::client_tokens::{self, NewClientToken};

/// Client token subcommands
#[derive(Debug, Subcommand)]
pub enum ClientTokenCommand {
    /// Create a token for a client, and print it. This is the only time it is shown
    Create(CreateClientTokenCommand),

    /// List the tokens on record
    List(ListClientTokensCommand),

    /// Revoke a token, and every JWT it was exchanged for
    Revoke(RevokeClientTokenCommand),
}

impl ClientTokenCommand {
    /// Execute the client-token command
    pub async fn execute(self, config: &Config, db: &Database) -> Result<()> {
        match self {
            ClientTokenCommand::Create(command) => command.execute(config, db).await,
            ClientTokenCommand::List(command) => command.execute(db).await,
            ClientTokenCommand::Revoke(command) => command.execute(db).await,
        }
    }
}

/// The arguments of `bastion client-token create`.
#[derive(Debug, Args)]
pub struct CreateClientTokenCommand {
    /// Id of the client the token is for
    #[arg(long)]
    pub client: String,

    /// Id or email address of the administrator creating it. The token does not act for them
    #[arg(long)]
    pub account: String,

    /// A label for the token
    #[arg(long)]
    pub name: String,

    /// A scope for the token, in the client's own vocabulary (repeatable)
    #[arg(
        long = "scope",
        value_name = "SCOPE",
        required_unless_present = "grants"
    )]
    pub scopes: Vec<ScopeSet>,

    /// A grant for the token, such as `org/repo=read,write` or `host:name=deploy`, which must
    /// fit the client's grants schema (repeatable)
    #[arg(long = "grant", value_name = "GRANT")]
    pub grants: Vec<String>,

    /// How long the token lasts, such as `30d`. Defaults to 90 days
    #[arg(long, value_parser = humantime::parse_duration)]
    pub ttl: Option<Duration>,

    /// Write the token to this file, readable only by you, instead of printing it
    #[arg(long, value_name = "FILE")]
    pub output: Option<PathBuf>,
}

impl CreateClientTokenCommand {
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

    async fn create(self, config: &Config, db: &Database) -> Result<(ClientTokenInfo, Secret)> {
        let account = resolve_account(db, &self.account).await?;
        let grants = if self.grants.is_empty() {
            Vec::new()
        } else {
            // A grant is written in the words of the schema, so it can't be read without one.
            let schema = db.grant_schemas().get(&self.client).await?.ok_or_else(|| {
                Error::invalid_request("the client does not exist, or has no grants schema")
            })?;
            Grants::parse(&schema, self.grants.iter().map(String::as_str))
                .map_err(|error| Error::invalid_request(format!("Invalid grants: {error}")))?
                .to_details(&schema)
        };
        let new = NewClientToken {
            client: self.client,
            created_by: account.id,
            name: self.name,
            scope: self
                .scopes
                .iter()
                .flat_map(|set| set.iter().cloned())
                .collect(),
            grants,
            ttl: self.ttl,
        };
        client_tokens::issue(&config.client_tokens, db, new).await
    }
}

/// The arguments of `bastion client-token list`.
#[derive(Debug, Args)]
pub struct ListClientTokensCommand {
    /// Only the tokens for the client with this id
    #[arg(long)]
    pub client: Option<String>,

    /// Only the tokens created by the account with this id or email address. An account which
    /// was deleted is named by its id
    #[arg(long)]
    pub account: Option<String>,
}

impl ListClientTokensCommand {
    async fn execute(self, db: &Database) -> Result<()> {
        let mut tokens = match &self.account {
            Some(account) => {
                // Tokens outlive the account, so an id need not be one which still exists.
                let account = match account.parse() {
                    Ok(id) => id,
                    Err(_) => resolve_account(db, account).await?.id,
                };
                db.client_tokens().created_by(account).await?
            }
            None => db.client_tokens().list().await?,
        };
        if let Some(client) = &self.client {
            tokens.retain(|token| token.client == *client);
        }

        if tokens.is_empty() {
            println!("No client tokens.");
        }
        let now = db.clock().now();
        for token in tokens {
            let status = match token.revoked_at {
                Some(at) => format!("revoked {at}"),
                None if now >= token.expires_at => format!("expired {}", token.expires_at),
                None => format!("expires {}", token.expires_at),
            };
            println!("{}  {}", token.id, token.name);
            println!("  client:     {}", token.client);
            println!("  created by: {}", token.created_by);
            if !token.scope.is_empty() {
                println!("  scope:      {}", token.scope);
            }
            for grant in &token.grants {
                println!(
                    "  grant:      {}:{}={}",
                    grant.kind,
                    grant.identifier,
                    grant.actions.join(",")
                );
            }
            println!("  created:    {}", token.created_at);
            println!("  status:     {status}");
            match token.last_used_at {
                Some(at) => println!("  last used:  {at}"),
                None => println!("  last used:  never"),
            }
        }
        Ok(())
    }
}

/// The arguments of `bastion client-token revoke`.
#[derive(Debug, Args)]
pub struct RevokeClientTokenCommand {
    /// Id of the token
    pub id: TokenId,
}

impl RevokeClientTokenCommand {
    async fn execute(self, db: &Database) -> Result<()> {
        if db.client_tokens().revoke(self.id, None).await?.is_none() {
            return Err(Error::invalid_request("no such client token"));
        }
        println!("Revoked {}", self.id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;
    use oath_grants::{PatternKind, Schema};

    use super::*;
    use crate::cli::{Cli, Commands};
    use crate::testing::TestApp;

    const ADMIN: &str = "admin@example.com";

    fn command(args: &[&str]) -> ClientTokenCommand {
        let cli = Cli::try_parse_from(["bastion", "client-token"].iter().chain(args))
            .expect("valid arguments");
        match cli.command {
            Commands::ClientToken(command) => command,
            other => panic!("parsed {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_token_is_created_listed_and_revoked() {
        let app = TestApp::builder()
            .configure(|config| config.client_tokens.enabled = true)
            .account(ADMIN, "pw-12345678", true)
            .build()
            .await;
        app.register_client("registry", "registry.example.com", "Registry", true)
            .await;
        let (config, db) = (&app.state.config, &app.state.db);
        let schema = Schema::new()
            .kind("repository", PatternKind::Repository, ["read", "push"])
            .default_kind("repository");
        db.grant_schemas()
            .set("registry", &schema, false)
            .await
            .unwrap();

        let ClientTokenCommand::Create(create) = command(&[
            "create",
            "--client",
            "registry",
            "--account",
            ADMIN,
            "--name",
            "mirror",
            "--grant",
            "me/*=read",
        ]) else {
            panic!("not a create");
        };
        let (info, token) = create.create(config, db).await.unwrap();
        assert!(token.revealed().starts_with("bastion_client_"));
        assert_eq!(info.grants[0].kind, "repository");
        assert_eq!(info.grants[0].identifier, "me/*");
        assert_eq!(info.grants[0].actions, ["read"]);

        command(&["list", "--account", ADMIN, "--client", "registry"])
            .execute(config, db)
            .await
            .unwrap();
        command(&["revoke", &info.id.to_string()])
            .execute(config, db)
            .await
            .unwrap();
        let stored = db.client_tokens().list().await.unwrap();
        assert!(stored[0].revoked_at.is_some());
    }

    #[test]
    fn a_scope_or_a_grant_must_be_given() {
        let args = [
            "bastion",
            "client-token",
            "create",
            "--client",
            "registry",
            "--account",
            ADMIN,
            "--name",
            "mirror",
        ];
        assert!(Cli::try_parse_from(args).is_err());
    }
}

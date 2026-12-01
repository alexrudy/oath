use crate::config::Config;
use crate::db::Database;
use crate::error::{Error, OAuthError, Result};
use crate::oauth::OAuth2Manager;
use clap::Subcommand;
use oath_types::token::OAuthErrorCode;

#[derive(Debug, Subcommand)]
pub enum ClientsCommand {
    Register {
        id: String,
        name: String,
        /// The domains redirects may go to; the first is the default
        #[arg(required = true)]
        domains: Vec<String>,
        /// Register a confidential client and generate a client secret
        #[arg(long)]
        confidential: bool,
    },
    Revoke {
        id: String,
    },
    List,
}

impl ClientsCommand {
    pub async fn execute(self, config: &Config, db: &Database) -> Result<()> {
        match self {
            ClientsCommand::Register {
                id,
                name,
                domains,
                confidential,
            } => handle_register_client(config, db, id, name, domains, confidential).await,
            ClientsCommand::Revoke { id } => handle_revoke_client(config, db, &id).await,
            ClientsCommand::List => list_clients(db).await,
        }
    }
}

async fn handle_register_client(
    config: &Config,
    db: &Database,
    id: String,
    name: String,
    domains: Vec<String>,
    confidential: bool,
) -> Result<()> {
    let secret = OAuth2Manager::new(config)
        .register_service_client(db, &id, &domains, &name, confidential, Default::default())
        .await?;

    println!("Registered client {name}");
    if let Some(secret) = secret {
        println!("Client secret (shown once): {}", secret.as_ref());
    }

    Ok(())
}

async fn handle_revoke_client(config: &Config, db: &Database, client_id: &str) -> Result<()> {
    if !OAuth2Manager::new(config)
        .delete_client(db, client_id)
        .await?
    {
        return Err(Error::from(
            OAuthError::builder(OAuthErrorCode::InvalidClient)
                .client_id(client_id)
                .context("client not found for revocation")
                .build(),
        ));
    }

    println!("Deleted client {client_id} and revoked its authorizations");

    Ok(())
}

async fn list_clients(db: &Database) -> Result<()> {
    let clients = db.clients().list().await?;
    if clients.is_empty() {
        println!("No clients found.");
        return Ok(());
    }

    println!("Client ID  Name  Domains  Type");
    for client in &clients {
        println!(
            "{}  {}  {}  {}",
            client.client_id,
            client.name,
            client.domains.join(","),
            if client.is_confidential() {
                "confidential"
            } else {
                "public"
            }
        );
    }

    Ok(())
}

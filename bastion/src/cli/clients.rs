use crate::config::Config;
use crate::db::Database;
use crate::error::{Error, OAuthError, Result};
use crate::oauth::OAuth2Manager;
use crate::oauth::flows::ClientScopes;
use crate::scope::BastionScope as _;
use clap::Subcommand;
use oath_types::Scope;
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
        /// Let the client issue device codes (RFC 8628)
        #[arg(long)]
        device: bool,
    },
    /// Allow or forbid a registered client to issue device codes (RFC 8628)
    Device {
        id: String,
        /// Forbid it instead
        #[arg(long)]
        off: bool,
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
                device,
            } => handle_register_client(config, db, id, name, domains, confidential, device).await,
            ClientsCommand::Device { id, off } => {
                if !OAuth2Manager::new(config)
                    .set_device_flow(db, &id, !off)
                    .await?
                {
                    return Err(Error::invalid_request(format!("no client named '{id}'")));
                }
                println!(
                    "Client {id} {} issue device codes",
                    if off { "may no longer" } else { "may" }
                );
                Ok(())
            }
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
    device: bool,
) -> Result<()> {
    let scopes = ClientScopes {
        capabilities: if device {
            [Scope::BASTION_DEVICE].into_iter().collect()
        } else {
            Default::default()
        },
        ..Default::default()
    };
    let secret = OAuth2Manager::new(config)
        .register_service_client(db, &id, &domains, &name, confidential, scopes)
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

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
        /// A resource server the client may ask for tokens for (RFC 8707). May be repeated
        #[arg(long = "resource")]
        resources: Vec<String>,
    },
    /// Replace the resource servers a registered client may ask for tokens for (RFC 8707)
    ///
    /// Name none to take them all away. Tokens already issued keep their audience until
    /// they expire.
    Resources {
        id: String,
        /// The resources, as absolute URIs with no fragment
        resources: Vec<String>,
    },
    /// Allow or forbid a registered client to issue device codes (RFC 8628)
    Device {
        id: String,
        /// Forbid it instead
        #[arg(long)]
        off: bool,
    },
    /// Give a public client a service secret, with which its service asks what accounts may
    /// do. Replaces any it has, and prints the new one. The client stays public
    ServiceSecret {
        id: String,
        /// Take the secret away instead
        #[arg(long)]
        remove: bool,
    },
    /// Enable a client which a registrar's revocation disabled
    ///
    /// A confidential client's secret, or a public one's service secret, is rotated, since whoever held the credential may have
    /// read it, and the new secret is printed. `--keep-secret` keeps it, once you have looked
    /// at what the registrar changed (`bastion registrars activity`).
    Enable {
        /// The client to enable. Or use `--namespace`
        id: Option<String>,
        /// Enable every disabled client in this namespace instead
        #[arg(long, conflicts_with = "id")]
        namespace: Option<String>,
        /// Keep the secret as it is
        #[arg(long)]
        keep_secret: bool,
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
                resources,
            } => {
                handle_register_client(
                    config,
                    db,
                    id,
                    name,
                    domains,
                    confidential,
                    device,
                    resources,
                )
                .await
            }
            ClientsCommand::Resources { id, resources } => {
                if !OAuth2Manager::new(config)
                    .patch_client(
                        db,
                        &id,
                        None,
                        None,
                        None,
                        None,
                        None,
                        Some(&resources),
                        false,
                    )
                    .await?
                {
                    return Err(Error::invalid_request(format!("no client named '{id}'")));
                }
                if resources.is_empty() {
                    println!("Client {id} may ask for no resources");
                } else {
                    println!("Client {id} may ask for: {}", resources.join(" "));
                }
                Ok(())
            }
            ClientsCommand::Enable {
                id,
                namespace,
                keep_secret,
            } => enable(config, db, id, namespace, keep_secret).await,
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
            ClientsCommand::ServiceSecret { id, remove } => {
                service_secret(config, db, &id, remove).await
            }
            ClientsCommand::Revoke { id } => handle_revoke_client(config, db, &id).await,
            ClientsCommand::List => list_clients(db).await,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_register_client(
    config: &Config,
    db: &Database,
    id: String,
    name: String,
    domains: Vec<String>,
    confidential: bool,
    device: bool,
    resources: Vec<String>,
) -> Result<()> {
    let scopes = ClientScopes {
        resources,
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

async fn service_secret(
    config: &Config,
    db: &Database,
    client_id: &str,
    remove: bool,
) -> Result<()> {
    let manager = OAuth2Manager::new(config);
    if remove {
        if !manager.remove_service_secret(db, client_id).await? {
            return Err(Error::invalid_request(format!(
                "no client named '{client_id}' with a service secret"
            )));
        }
        println!("Removed the service secret of {client_id}");
    } else {
        let secret = manager
            .set_service_secret(db, client_id)
            .await?
            .ok_or_else(|| Error::invalid_request(format!("no client named '{client_id}'")))?;
        println!("Service secret (shown once): {}", secret.as_ref());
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

/// Enable a disabled client, or every one in a namespace.
async fn enable(
    config: &Config,
    db: &Database,
    id: Option<String>,
    namespace: Option<String>,
    keep_secret: bool,
) -> Result<()> {
    let ids: Vec<String> = match (id, namespace) {
        (Some(id), None) => vec![id],
        (None, Some(namespace)) => db
            .clients()
            .list()
            .await?
            .into_iter()
            .filter(|client| client.namespace == namespace && client.is_disabled())
            .map(|client| client.client_id)
            .collect(),
        _ => return Err(Error::invalid_request("name a client, or --namespace")),
    };
    let manager = OAuth2Manager::new(config);
    for id in ids {
        let secret = manager
            .enable_client(db, &id, keep_secret)
            .await?
            .ok_or_else(|| Error::invalid_request(format!("no client named '{id}'")))?;
        super::registrars::record_enable(
            db,
            &id,
            if keep_secret {
                "secret kept"
            } else {
                "secret rotated"
            }
            .to_owned(),
        )
        .await;
        println!("Enabled {id}");
        if let Some(secret) = secret {
            println!("  new secret: {}", secret.as_ref());
        }
    }
    Ok(())
}

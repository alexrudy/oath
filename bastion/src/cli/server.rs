//! Server command to start the OAuth2 provider

use clap::Args;

use crate::db::Database;

/// Start the OAuth2 server
#[derive(Debug, Args)]
pub struct ServerCommand {
    /// Override server host
    #[arg(long)]
    pub host: Option<String>,

    /// Override server port
    #[arg(long)]
    pub port: Option<u16>,
}

impl ServerCommand {
    /// Execute the server command
    pub async fn execute(
        self,
        mut config: crate::config::Config,
        database: Database,
    ) -> crate::error::Result<()> {
        // Override config with CLI flags if provided
        if let Some(host) = self.host {
            config.server.host = host;
        }
        if let Some(port) = self.port {
            config.server.port = port;
        }

        tracing::info!("Starting Bastion OAuth2 server");

        crate::server::start_server(config, database).await
    }
}

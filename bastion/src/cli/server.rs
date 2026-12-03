//! Server command to start the OAuth2 provider

use std::path::PathBuf;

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

    /// Listen on this unix domain socket too
    #[arg(long, value_name = "PATH")]
    pub socket: Option<PathBuf>,

    /// Serve the sockets systemd passes in, instead of binding any
    #[arg(long, conflicts_with_all = ["host", "port", "socket"])]
    pub systemd: bool,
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
        if let Some(socket) = self.socket {
            config.server.socket = Some(socket);
        }
        config.server.systemd |= self.systemd;

        tracing::info!(version = super::VERSION, "Starting Bastion OAuth2 server");

        crate::server::start_server(config, database).await
    }
}

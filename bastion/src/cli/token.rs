//! `bastion token`: mint a local access token on demand.

use std::path::PathBuf;
use std::time::Duration;

use clap::Args;
use oath_types::ScopeSet;
use secret::Secret;

use crate::bootstrap;
use crate::config::Config;
use crate::db::Database;
use crate::error::Result;
use crate::oauth::TokenManager;

/// The arguments of `bastion token`.
#[derive(Debug, Args)]
pub struct TokenCommand {
    /// An administrative scope for the token (repeatable). Defaults to `bootstrap.scopes`
    #[arg(long = "scope", value_name = "SCOPE")]
    pub scopes: Vec<ScopeSet>,

    /// How long the token lasts, such as `10m`. Defaults to `bootstrap.ttl`
    #[arg(long, value_parser = humantime::parse_duration)]
    pub ttl: Option<Duration>,

    /// Write the token to this file, readable only by you, instead of printing it
    #[arg(long, value_name = "FILE")]
    pub output: Option<PathBuf>,
}

impl TokenCommand {
    /// Execute the token command
    pub async fn execute(self, config: &Config, db: &Database) -> Result<()> {
        let token = self.mint(config, db).await?;
        match self.output {
            Some(path) => bootstrap::write_token(path, &token).await?,
            // Only the token goes to stdout, so that `$(bastion token)` is the token.
            None => println!("{}", token.revealed()),
        }
        Ok(())
    }

    async fn mint(&self, config: &Config, db: &Database) -> Result<Secret> {
        let scopes: ScopeSet = if self.scopes.is_empty() {
            config.bootstrap.scopes.clone()
        } else {
            let mut scopes = ScopeSet::new();
            for scope in self.scopes.iter().flat_map(|set| set.iter()) {
                scopes.push(scope.clone());
            }
            scopes
        };
        let ttl = self.ttl.unwrap_or(config.bootstrap.ttl);
        bootstrap::validate(&scopes, ttl)?;

        // This may be the first thing ever run against the database.
        crate::keystore::ensure_keys(&config.keys, db).await?;
        let tokens = TokenManager::new(&config.into(), db).await?;
        let (token, jti) = bootstrap::mint(&tokens, db, &scopes, ttl).await?;
        tracing::info!(%jti, %scopes, ttl = %humantime::format_duration(ttl),
            "Minted a local access token");
        Ok(token)
    }
}

#[cfg(test)]
mod tests {
    use axum_test::TestServer;
    use clap::Parser as _;
    use http::StatusCode;
    use oath_types::token::OAuthClaims;

    use super::*;
    use crate::cli::{Cli, Commands};
    use crate::server::{AppState, create_router};
    use crate::testing::TestApp;

    fn command(args: &[&str]) -> TokenCommand {
        let cli =
            Cli::try_parse_from(["bastion", "token"].iter().chain(args)).expect("valid arguments");
        match cli.command {
            Commands::Token(command) => command,
            other => panic!("parsed {other:?}"),
        }
    }

    async fn status(server: &TestServer, path: &str, token: &str) -> StatusCode {
        server
            .get(path)
            .authorization_bearer(token)
            .await
            .status_code()
    }

    /// The seconds a token lasts, according to the server it is for.
    async fn lifetime(state: &AppState, token: &str) -> i64 {
        let claims = state
            .token_manager
            .verify_token::<OAuthClaims>(token, &state.db)
            .await;
        let claims = claims.expect("a valid token");
        claims.exp.as_second() - claims.iat.as_second()
    }

    #[tokio::test]
    async fn a_token_has_the_configured_scopes_and_lifetime_by_default() {
        // Local access need not be on: this is a command someone ran.
        let app = TestApp::spawn().await;
        let server = TestServer::new(app.router.clone()).expect("test server");

        let token = command(&[])
            .mint(&app.state.config, &app.state.db)
            .await
            .unwrap();

        for path in ["/api/clients", "/api/accounts"] {
            let status = status(&server, path, token.revealed()).await;
            assert_eq!(status, StatusCode::OK, "{path}");
        }
        assert_eq!(lifetime(&app.state, token.revealed()).await, 3600);
    }

    #[tokio::test]
    async fn the_scopes_and_lifetime_can_be_chosen() {
        let app = TestApp::spawn().await;
        let server = TestServer::new(app.router.clone()).expect("test server");

        let token = command(&["--scope", "bastion:admin:clients", "--ttl", "10m"])
            .mint(&app.state.config, &app.state.db)
            .await
            .unwrap();

        let token = token.revealed();
        assert_eq!(status(&server, "/api/clients", token).await, StatusCode::OK);
        assert_eq!(
            status(&server, "/api/accounts", token).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(lifetime(&app.state, token).await, 600);
    }

    #[tokio::test]
    async fn scopes_may_be_repeated_or_given_together() {
        let app = TestApp::spawn().await;
        let server = TestServer::new(app.router.clone()).expect("test server");

        for args in [
            &[
                "--scope",
                "bastion:admin:clients",
                "--scope",
                "bastion:admin:accounts",
            ][..],
            &["--scope", "bastion:admin:clients bastion:admin:accounts"],
        ] {
            let token = command(args)
                .mint(&app.state.config, &app.state.db)
                .await
                .unwrap();

            for path in ["/api/clients", "/api/accounts"] {
                let status = status(&server, path, token.revealed()).await;
                assert_eq!(status, StatusCode::OK, "{path}");
            }
        }
    }

    #[tokio::test]
    async fn only_administrative_scopes_and_sensible_lifetimes_are_minted() {
        let app = TestApp::spawn().await;

        for args in [
            ["--scope", "openid"],
            ["--scope", "bastion:account"],
            ["--scope", ""],
            ["--ttl", "1s"],
            ["--ttl", "8days"],
        ] {
            let result = command(&args).mint(&app.state.config, &app.state.db).await;

            assert!(result.is_err(), "{args:?}");
        }
    }

    #[tokio::test]
    async fn a_token_can_be_minted_before_the_server_has_ever_run() {
        let db = Database::in_memory().await.unwrap();
        db.migrate().await.unwrap();
        let config = Config::default();

        let token = command(&[]).mint(&config, &db).await.unwrap();

        let state = AppState::new(config, db).await.unwrap();
        let server = TestServer::new(create_router(state)).expect("test server");
        let status = status(&server, "/api/clients", token.revealed()).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn the_output_file_holds_the_token_and_only_its_owner_can_read_it() {
        let app = TestApp::spawn().await;
        let server = TestServer::new(app.router.clone()).expect("test server");
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("token");
        let mut command = command(&[]);
        command.output = Some(path.clone());

        command
            .execute(&app.state.config, &app.state.db)
            .await
            .unwrap();

        let contents = std::fs::read_to_string(&path).expect("token file");
        let token = contents.strip_suffix('\n').expect("a trailing newline");
        assert_eq!(status(&server, "/api/clients", token).await, StatusCode::OK);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}

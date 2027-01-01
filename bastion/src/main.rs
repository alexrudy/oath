//! Bastion is a simple OAuth2 Identity provider with Webauthn support

use bastion::Config;
use bastion::Database;

use bastion::{Cli, Commands, RegistrarsCommand};
use clap::Parser;

#[tokio::main]
async fn main() -> bastion::error::Result<()> {
    oath_tls::install_default_provider();
    // Parse CLI arguments
    let cli = Cli::parse();

    // Applying a declaration is a client of a Bastion server: it has no database or
    // configuration of its own to open.
    if let Commands::Apply(cmd) = cli.command {
        let _ = telemetry::TracingConfig::default().init(bastion::SERVICE);
        // Returning the error would print its `Debug` form, with a declaration's parse error
        // escaped onto one line.
        if let Err(error) = cmd.execute().await {
            eprintln!("error: {error}");
            std::process::exit(1);
        }
        return Ok(());
    }

    // A registrar key is made on whatever machine will hold it.
    if let Commands::Registrars(RegistrarsCommand::Keygen(cmd)) = cli.command {
        if let Err(error) = cmd.execute() {
            eprintln!("error: {error}");
            std::process::exit(1);
        }
        return Ok(());
    }

    if let Commands::Config(cmd) = cli.command {
        let _ = telemetry::TracingConfig::default().init(bastion::SERVICE);
        cmd.execute().await?;
        return Ok(());
    }

    // Load configuration
    let config = if let Some(config_path) = &cli.config {
        Config::from_file(config_path)?
    } else {
        Config::default()
    };

    let _tracing = config.init_tracing()?;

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
        Commands::Token(cmd) => cmd.execute(&config, &database).await,
        Commands::ApiToken(cmd) => cmd.execute(&config, &database).await,
        Commands::Registrars(cmd) => cmd.execute(&config, &database).await,
        Commands::Clients(cmd) => cmd.execute(&config, &database).await,
        Commands::Sessions(cmd) => cmd.execute(&database).await,
        Commands::Mail(cmd) => cmd.execute(&database).await,
        Commands::Apply(_) => unreachable!("This command ran before configuration was parsed"),
        Commands::Config(_) => unreachable!("This command ran before configuration was parsed"),
        Commands::Db(_) => unreachable!("This command ran before the database was opened"),
    }
}

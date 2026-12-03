//! Runs Bastion (an identity provider) and ott (a relying party built on oath) as real
//! processes, wired together.
//!
//! ```text
//! cargo run -p oath-e2e -- up      # start both and leave them running for a browser
//! cargo run -p oath-e2e -- smoke   # start both, sign in through them, and exit
//! ```
//!
//! The `just e2e` and `just e2e-smoke` recipes build everything first. This tool starts the
//! binaries that sit next to it (`target/debug/bastion` and `target/debug/ott`), so it uses
//! the real command lines and configuration files, which the in-process interop tests do not.
//!
//! State lives in `target/e2e/` and is recreated on every run: both configuration files
//! (holding a client secret and cookie key made for the run) and the logs. The exception is
//! the Bastion database, which is kept if `bastion.db` is there. Delete it to start fresh.
//!
//! Bastion is served at `http://localhost:PORT` and ott at `http://127.0.0.1:PORT`. The hosts
//! differ on purpose: a browser shares cookies between the ports of one host, so serving both
//! on `localhost` would let their session cookies overwrite each other.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use eyre::{Context as _, Result};

mod smoke;
mod stack;
mod tailscale;

use self::stack::{Options, Stack};

#[derive(Debug, Parser)]
#[command(about, version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start Bastion and ott and leave them running for a browser (Ctrl-C stops both).
    Up(Up),

    /// Start Bastion and ott, sign in through them over HTTP, then stop. Fails if the login does.
    Smoke(Setup),
}

#[derive(Debug, Args)]
struct Up {
    #[command(flatten)]
    setup: Setup,

    /// Restart Bastion whenever its binary is rebuilt (`cargo build -p bastion`), keeping its
    /// database, so a change can be tried in the browser without restarting the whole stack.
    #[arg(long, env = "E2E_WATCH")]
    watch: bool,
}

#[derive(Debug, Args)]
struct Setup {
    /// Port Bastion listens on, as `http://localhost:PORT`.
    #[arg(long, env = "E2E_BASTION_PORT", default_value_t = 3100)]
    bastion_port: u16,

    /// Port ott listens on, as `http://127.0.0.1:PORT`.
    #[arg(long, env = "E2E_OTT_PORT", default_value_t = 3000)]
    ott_port: u16,

    /// Directory holding the `bastion` and `ott` binaries. Defaults to the one this tool is in.
    #[arg(long, env = "E2E_BIN")]
    bin_dir: Option<PathBuf>,

    /// Where configuration, the database and logs go. Defaults to `e2e/` beside that directory.
    #[arg(long, env = "E2E_WORK")]
    work_dir: Option<PathBuf>,

    /// Log filter for both servers' log files, in `RUST_LOG` syntax (e.g. `debug`, or
    /// `info,oath=trace`). Without it, `config/*.toml` decides.
    #[arg(long, env = "E2E_LOG")]
    log_filter: Option<String>,
}

impl Setup {
    /// `tailscale` turns on Bastion's sign-in with Tailscale, against a stand-in `tailscaled`.
    fn options(self, tailscale: bool) -> Result<Options> {
        let bin_dir = match self.bin_dir {
            Some(dir) => dir,
            None => std::env::current_exe()
                .wrap_err("finding this executable")?
                .parent()
                .ok_or_else(|| eyre::eyre!("this executable has no directory"))?
                .to_owned(),
        };
        let work_dir = self.work_dir.unwrap_or_else(|| {
            bin_dir
                .parent()
                .map_or_else(|| PathBuf::from("e2e"), |target| target.join("e2e"))
        });

        Ok(Options {
            bastion_port: self.bastion_port,
            ott_port: self.ott_port,
            bin_dir,
            work_dir,
            log_filter: self.log_filter,
            tailscale,
        })
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    oath_tls::install_default_provider();
    let (smoke, watch, setup) = match Cli::parse().command {
        Command::Up(up) => (false, up.watch, up.setup),
        Command::Smoke(setup) => (true, false, setup),
    };

    let mut stack = match setup.options(smoke).and_then(Stack::new) {
        Ok(stack) => stack,
        Err(error) => {
            eprintln!("\x1b[31merror:\x1b[0m {error:#}");
            return ExitCode::FAILURE;
        }
    };
    let result = run(&mut stack, smoke, watch).await;

    let code = match &result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("\n\x1b[31merror:\x1b[0m {error:#}");
            stack.print_log_tails();
            ExitCode::FAILURE
        }
    };
    stack.shutdown().await;
    code
}

async fn run(stack: &mut Stack, smoke: bool, watch: bool) -> Result<()> {
    stack.start().await?;
    if smoke {
        smoke::run(stack).await
    } else {
        stack.print_banner();
        stack.wait(watch).await
    }
}

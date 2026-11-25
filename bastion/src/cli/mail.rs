//! Mail inspection CLI commands

use clap::Subcommand;

use crate::db::Database;
use crate::error::Result;

/// Mail commands
#[derive(Debug, Subcommand)]
pub enum MailCommand {
    /// Show mail recorded by the database mailer, oldest first.
    ///
    /// Bastion does not deliver mail; registration and reset links that would
    /// have been emailed are recorded here instead.
    Outbox {
        /// Only show messages sent to this address
        #[arg(long)]
        to: Option<String>,
    },
}

impl MailCommand {
    /// Execute the mail command
    pub async fn execute(self, db: &Database) -> Result<()> {
        match self {
            MailCommand::Outbox { to } => {
                let messages = db.outbox().list(to.as_deref()).await?;
                if messages.is_empty() {
                    println!("No mail found.");
                    return Ok(());
                }

                for message in messages {
                    println!("To: {}", message.recipient);
                    println!("From: {}", message.from);
                    println!("Subject: {}", message.subject);
                    println!("Sent: {}", message.sent);
                    println!();
                    println!("{}", message.text.trim_end());
                    println!();
                    println!("------------------------------------------------------------");
                    println!();
                }
                Ok(())
            }
        }
    }
}

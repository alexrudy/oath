use clap::Subcommand;

use crate::db::Database;
use crate::error::Result;

#[derive(Debug, Subcommand)]
pub enum SessionsCommand {
    /// Remove everything that has expired: ceremony sessions, authorization
    /// codes and registration links.
    Expire,
}

impl SessionsCommand {
    pub async fn execute(self, db: &Database) -> Result<()> {
        match self {
            Self::Expire => Ok(db.purge_expired().await?),
        }
    }
}

use crate::db::Database;
use crate::error::Error;

use super::{Mailer, Message};

/// Records mail in the database's outbox instead of delivering it.
///
/// Read it back with `bastion mail outbox`.
#[derive(Debug, Clone)]
pub struct DatabaseMailer {
    db: Database,
}

impl DatabaseMailer {
    pub fn new(db: Database) -> Self {
        Self { db }
    }
}

#[async_trait::async_trait]
impl Mailer for DatabaseMailer {
    async fn send(&self, message: &Message) -> Result<(), Error> {
        Ok(self.db.outbox().record(message).await?)
    }
}

use std::time::Duration;

use jiff::Timestamp;
use uuid::Uuid;

use crate::db::entities::AuditRow;
use crate::db::{Database, time};
use crate::error::Result;
use crate::models::{AuditEvent, NewAuditEvent};

/// How long an entry is kept.
const RETENTION: Duration = Duration::from_hours(24 * 365);

/// The audit log of administrative actions. Append-only.
#[derive(Debug, Clone, Copy)]
pub struct Audit<'a> {
    database: &'a Database,
}

impl<'a> Audit<'a> {
    pub(super) fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// Append an entry, stamped with the database clock's time.
    pub async fn record(&self, event: &NewAuditEvent) -> Result<()> {
        let mut db = self.database.handle();
        AuditRow::create()
            .id(Uuid::now_v7())
            .at(time::to_db(self.database.clock().now()))
            .actor_account(event.actor_account.map(|account| account.uuid()))
            .actor(&event.actor)
            .action(event.action.as_str())
            .target(&event.target)
            .detail(event.detail.clone())
            .exec(&mut db)
            .await?;
        Ok(())
    }

    /// The newest `limit` entries, newest first, and how many there are in all.
    pub async fn recent(&self, limit: usize) -> Result<(Vec<AuditEvent>, usize)> {
        let mut db = self.database.handle();
        let rows = AuditRow::all().exec(&mut db).await?;
        let total = rows.len();
        let mut events = rows.into_iter().map(from_row).collect::<Result<Vec<_>>>()?;
        events.sort_by_key(|event| std::cmp::Reverse((event.at, event.id)));
        events.truncate(limit);
        Ok((events, total))
    }

    /// Delete entries older than the retention period.
    pub async fn delete_expired(&self) -> Result<()> {
        let mut db = self.database.handle();
        let before = time::to_db(Timestamp::now() - RETENTION);
        AuditRow::filter(AuditRow::fields().at().le(before))
            .delete()
            .exec(&mut db)
            .await?;
        Ok(())
    }
}

fn from_row(row: AuditRow) -> Result<AuditEvent> {
    Ok(AuditEvent {
        id: row.id,
        at: time::from_db(row.at)?,
        actor_account: row.actor_account,
        actor: row.actor,
        action: row.action,
        target: row.target,
        detail: row.detail,
    })
}

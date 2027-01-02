use std::time::Duration;

use jiff::Timestamp;
use uuid::Uuid;

use crate::db::entities::AuditRow;
use crate::db::{Database, time};
use crate::error::Result;
use crate::models::{AuditCursor, AuditEvent, AuditPage, NewAuditEvent};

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

    /// The newest `limit` entries, newest first.
    pub async fn recent(&self, limit: usize) -> Result<Vec<AuditEvent>> {
        Ok(self.page(None, limit).await?.events)
    }

    /// Up to `limit` entries older than `before`, or the newest if there is none, newest
    /// first. Only these are read from the database.
    pub async fn page(&self, before: Option<AuditCursor>, limit: usize) -> Result<AuditPage> {
        let mut db = self.database.handle();
        let fields = AuditRow::fields;
        let query = match before {
            Some(AuditCursor { at, id }) => AuditRow::filter(
                // The first condition is implied by the second, and lets SQLite start at the
                // right place in the index.
                fields().at().le(at).and(
                    fields()
                        .at()
                        .lt(at)
                        .or(fields().at().eq(at).and(fields().id().lt(id))),
                ),
            ),
            None => AuditRow::all(),
        };
        // One more than is wanted, to see whether there are older ones.
        let mut rows = query
            .order_by((fields().at().desc(), fields().id().desc()))
            .limit(limit + 1)
            .exec(&mut db)
            .await?;
        let more = rows.len() > limit;
        rows.truncate(limit);
        let older = rows.last().filter(|_| more).map(|row| AuditCursor {
            at: row.at,
            id: row.id,
        });
        Ok(AuditPage {
            events: rows.into_iter().map(from_row).collect::<Result<_>>()?,
            older,
        })
    }

    /// Delete entries older than the retention period. One which a service sent is as old as
    /// its arrival, whatever the service's clock said.
    pub async fn delete_expired(&self) -> Result<()> {
        let mut db = self.database.handle();
        let before = time::to_db(Timestamp::now() - RETENTION);
        let fields = AuditRow::fields;
        AuditRow::filter(
            fields()
                .received_at()
                .is_none()
                .and(fields().at().le(before)),
        )
        .delete()
        .exec(&mut db)
        .await?;
        AuditRow::filter(fields().received_at().le(before))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::AuditAction;

    async fn database() -> Database {
        let database = Database::in_memory().await.unwrap();
        database.migrate().await.unwrap();
        database
    }

    async fn add(database: &Database, at: i64, target: &str, received_at: Option<i64>) {
        AuditRow::create()
            .id(Uuid::now_v7())
            .at(at)
            .actor("someone")
            .action("host.edit")
            .target(target)
            .client_id(received_at.map(|_| "app".to_owned()))
            .entry_id(received_at.map(|_| Uuid::now_v7()))
            .received_at(received_at)
            .exec(&mut database.handle())
            .await
            .unwrap();
    }

    fn targets(events: &[AuditEvent]) -> Vec<&str> {
        events.iter().map(|event| event.target.as_str()).collect()
    }

    #[tokio::test]
    async fn pages_go_back_through_every_entry_once() {
        let database = database().await;
        // Three at one time, so that a page ends among them, and one recorded late.
        for (at, target) in [(1, "a"), (3, "c"), (3, "d"), (3, "e"), (4, "f"), (2, "b")] {
            add(&database, at, target, None).await;
        }

        let mut seen = Vec::new();
        let mut before = None;
        loop {
            let page = database.audit().page(before, 2).await.unwrap();
            assert_eq!(page.events.len(), 2);
            seen.extend(page.events);
            // As it is when it comes back from a link.
            before = page
                .older
                .map(|cursor| cursor.to_string().parse().expect("its own text"));
            if before.is_none() {
                break;
            }
        }
        assert_eq!(targets(&seen), ["f", "e", "d", "c", "b", "a"]);
    }

    #[tokio::test]
    async fn an_entry_expires_by_when_it_arrived() {
        let database = database().await;
        let now = time::now();
        let long_ago = time::to_db(Timestamp::now() - RETENTION) - 1;
        add(&database, long_ago, "own, old", None).await;
        add(&database, now, "own, new", None).await;
        add(
            &database,
            now,
            "sent long ago, from the future",
            Some(long_ago),
        )
        .await;
        add(&database, long_ago, "just sent, by a slow clock", Some(now)).await;

        database.audit().delete_expired().await.unwrap();

        let left = database.audit().recent(10).await.unwrap();
        assert_eq!(targets(&left), ["own, new", "just sent, by a slow clock"]);
    }

    #[tokio::test]
    async fn a_client_sends_an_entry_once_and_bastions_own_have_no_such_limit() {
        let database = database().await;
        let entry = Uuid::now_v7();
        let send = async |client: &str| {
            AuditRow::create()
                .id(Uuid::now_v7())
                .at(1)
                .actor("someone")
                .action("host.edit")
                .target("host")
                .client_id(client.to_owned())
                .entry_id(entry)
                .received_at(1)
                .exec(&mut database.handle())
                .await
        };
        send("app").await.unwrap();
        assert!(send("app").await.is_err());
        send("other").await.expect("another client's id is its own");

        let own = NewAuditEvent {
            actor_account: None,
            actor: "someone".into(),
            action: AuditAction::ClientDelete,
            target: "client app".into(),
            detail: None,
        };
        database.audit().record(&own).await.unwrap();
        database.audit().record(&own).await.unwrap();
        assert_eq!(database.audit().recent(10).await.unwrap().len(), 4);
    }
}

use std::time::Duration;

use bastion_api::AuditActor;
use jiff::Timestamp;
use toasty::stmt::Expr;
use uuid::Uuid;

use crate::db::entities::AuditRow;
use crate::db::{Database, time};
use crate::error::Result;
use crate::models::{
    AuditCursor, AuditEvent, AuditFilter, AuditPage, AuditSource, NewAuditEvent, ReceivedAuditEntry,
};

/// How long an entry is kept.
const RETENTION: Duration = Duration::from_hours(24 * 365);

/// How long after it happened an entry is late, in milliseconds.
const LATE_MS: i64 = 60 * 1000;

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

    /// How many entries `client_id` has had recorded since `since`.
    pub async fn received_since(&self, client_id: &str, since: Timestamp) -> Result<u64> {
        let mut db = self.database.handle();
        let fields = AuditRow::fields;
        let query = fields()
            .received_at()
            .gt(time::to_db(since))
            .and(fields().client_id().eq(client_id.to_owned()));
        Ok(AuditRow::filter(query).count().exec(&mut db).await?)
    }

    /// Append entries which the service of `client_id` sent, leaving out those which it sent
    /// before. Returns how many are new. Either all of them are recorded or none is.
    pub async fn receive(&self, client_id: &str, entries: &[ReceivedAuditEntry]) -> Result<usize> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;
        let now = time::to_db(self.database.clock().now());
        let fields = AuditRow::fields;
        let mut new = 0;
        for received in entries {
            let entry = &received.entry;
            let sent_before = AuditRow::filter(
                fields()
                    .client_id()
                    .eq(client_id.to_owned())
                    .and(fields().entry_id().eq(entry.id)),
            )
            .first()
            .exec(&mut tx)
            .await?;
            if sent_before.is_some() {
                continue;
            }
            AuditRow::create()
                .id(Uuid::now_v7())
                .at(time::to_db(entry.at))
                .actor_account(received.actor_account.map(|account| account.uuid()))
                .actor(&received.actor)
                .actor_subject(match &entry.actor {
                    AuditActor::Subject(subject) => Some(subject.clone()),
                    AuditActor::Name(_) => None,
                })
                .action(&entry.action)
                .target(&entry.target)
                .detail(entry.detail.clone())
                .client_id(client_id.to_owned())
                .entry_id(entry.id)
                .received_at(now)
                .via(entry.via.as_str().to_owned())
                .before(entry.before.as_ref().map(ToString::to_string))
                .after(entry.after.as_ref().map(ToString::to_string))
                .exec(&mut tx)
                .await?;
            new += 1;
        }
        tx.commit().await?;
        Ok(new)
    }

    /// The newest `limit` entries, newest first.
    pub async fn recent(&self, limit: usize) -> Result<Vec<AuditEvent>> {
        Ok(self
            .page(&AuditFilter::default(), None, limit)
            .await?
            .events)
    }

    /// The ids of the clients whose services have entries in the log, in order.
    pub async fn services(&self) -> Result<Vec<String>> {
        let mut db = self.database.handle();
        let fields = AuditRow::fields;
        // One read of the index for each service, whatever the number of its entries.
        let mut services: Vec<String> = Vec::new();
        loop {
            let after = services.last().cloned().unwrap_or_default();
            let next = AuditRow::filter(fields().client_id().gt(after))
                .order_by(fields().client_id().asc())
                .first()
                .exec(&mut db)
                .await?;
            match next.and_then(|row| row.client_id) {
                Some(client_id) => services.push(client_id),
                None => return Ok(services),
            }
        }
    }

    /// Up to `limit` entries which match `filter` and are older than `before`, or the newest
    /// of them if there is none, newest first.
    pub async fn page(
        &self,
        filter: &AuditFilter,
        before: Option<AuditCursor>,
        limit: usize,
    ) -> Result<AuditPage> {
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
        let query = matching(filter)
            .into_iter()
            .fold(query, |query, condition| query.filter(condition));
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

/// The conditions which an entry has to meet to match `filter`.
fn matching(filter: &AuditFilter) -> Vec<Expr<bool>> {
    let fields = AuditRow::fields;
    let service = filter.service.as_ref().map(|source| match source {
        AuditSource::Bastion => fields().client_id().is_none(),
        AuditSource::Client(id) => fields().client_id().eq(id.clone()),
    });
    let actor = filter.actor.as_deref().map(|text| {
        fields()
            .actor()
            .like_with_escape(format!("%{}%", literal(text)), '\\')
    });
    let action = filter.action.as_deref().map(|text| {
        fields()
            .action()
            .like_with_escape(format!("{}%", literal(text)), '\\')
    });
    let target = filter.target.as_deref().map(|text| {
        fields()
            .target()
            .like_with_escape(format!("%{}%", literal(text)), '\\')
    });
    let since = filter.since.map(|at| fields().at().ge(time::to_db(at)));
    let until = filter.until.map(|at| fields().at().lt(time::to_db(at)));
    [service, actor, action, target, since, until]
        .into_iter()
        .flatten()
        .collect()
}

/// `text` as a `LIKE` pattern which matches only itself.
fn literal(text: &str) -> String {
    text.replace('\\', r"\\")
        .replace('%', r"\%")
        .replace('_', r"\_")
}

fn from_row(row: AuditRow) -> Result<AuditEvent> {
    Ok(AuditEvent {
        id: row.id,
        at: time::from_db(row.at)?,
        actor_account: row.actor_account,
        actor_claimed: row.client_id.is_some() && row.actor_subject.is_none(),
        actor: row.actor,
        action: row.action,
        target: row.target,
        detail: row.detail,
        client_id: row.client_id,
        received_at: row.received_at.map(time::from_db).transpose()?,
        arrived_late: row
            .received_at
            .is_some_and(|received| received - row.at > LATE_MS),
        via: row.via,
        before: row.before,
        after: row.after,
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
            let page = database
                .audit()
                .page(&AuditFilter::default(), before, 2)
                .await
                .unwrap();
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
    async fn a_filter_keeps_what_meets_every_condition() {
        let database = database().await;
        for (at, target, received_at) in [
            (1, "web_1", None),
            (2, "web-1", Some(2)),
            (3, "WEB_1 again", Some(3)),
        ] {
            add(&database, at, target, received_at).await;
        }
        let matched = async |filter: AuditFilter| {
            let page = database.audit().page(&filter, None, 10).await.unwrap();
            page.events
                .into_iter()
                .map(|event| event.target)
                .collect::<Vec<_>>()
        };

        let target = AuditFilter {
            target: Some("web_".into()),
            ..Default::default()
        };
        assert_eq!(matched(target.clone()).await, ["WEB_1 again", "web_1"]);
        let bastion = AuditFilter {
            service: Some(AuditSource::Bastion),
            ..target
        };
        assert_eq!(matched(bastion).await, ["web_1"]);
        let service = AuditFilter {
            service: Some(AuditSource::Client("app".into())),
            actor: Some("Some".into()),
            action: Some("host.".into()),
            since: Some(Timestamp::from_millisecond(2).unwrap()),
            until: Some(Timestamp::from_millisecond(3).unwrap()),
            ..Default::default()
        };
        assert_eq!(matched(service).await, ["web-1"]);
        let elsewhere = AuditFilter {
            action: Some("edit".into()),
            ..Default::default()
        };
        assert!(matched(elsewhere).await.is_empty());

        assert_eq!(database.audit().services().await.unwrap(), ["app"]);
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

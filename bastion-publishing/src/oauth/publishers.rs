//! Trusted publishers: finding, registering, changing and deleting them.
//!
//! The API and the web pages both write through here, so a change is recorded in the audit
//! log however it was asked for. Who may ask, and what they may ask for, is the caller's to
//! decide first.

use jiff::Timestamp;
use oath_grants::Detail;

use super::trust::PublisherValues;
use crate::auth::access::Caller;
use crate::auth::audit::AuditLog;
use crate::db::Database;
use crate::error::Result;
use crate::models::{AuditAction, PublisherId, TrustedPublisher};

impl PublisherValues {
    /// A new publisher for `client_id` with these settings.
    pub fn into_publisher(self, client_id: String, grants: Vec<Detail>) -> TrustedPublisher {
        TrustedPublisher {
            id: PublisherId::generate(),
            client_id,
            issuer: self.issuer,
            claims: self.claims,
            scopes: self.scopes,
            grants,
            lifetime: self.lifetime,
            created_at: Timestamp::now(),
        }
    }

    /// `publisher` with these settings in place of its own. It keeps its id and its client.
    pub fn replacing(self, publisher: TrustedPublisher, grants: Vec<Detail>) -> TrustedPublisher {
        TrustedPublisher {
            issuer: self.issuer,
            claims: self.claims,
            scopes: self.scopes,
            grants,
            lifetime: self.lifetime,
            ..publisher
        }
    }
}

/// The registered trusted publishers.
#[derive(Debug, Clone)]
pub struct PublisherRegistry {
    db: Database,
    audit: AuditLog,
}

impl PublisherRegistry {
    /// The publishers kept in `db`.
    pub fn new(db: Database) -> Self {
        Self {
            audit: AuditLog::new(db.clone()),
            db,
        }
    }

    /// The publisher `id`, if it is one of `client_id`'s.
    pub async fn find(&self, client_id: &str, id: PublisherId) -> Result<Option<TrustedPublisher>> {
        Ok(self
            .db
            .trusted_publishers()
            .get(id)
            .await?
            .filter(|publisher| publisher.client_id == client_id))
    }

    /// The publisher which would keep `publisher` from being stored. For a dry run:
    /// [`register`](Self::register) and [`update`](Self::update) check this themselves.
    pub async fn find_conflict(
        &self,
        publisher: &TrustedPublisher,
    ) -> Result<Option<TrustedPublisher>> {
        let stored = self
            .db
            .trusted_publishers()
            .for_client(&publisher.client_id)
            .await?;
        Ok(publisher.conflict_in(stored))
    }

    /// Store a new publisher. Nothing is stored if its client has one with the same issuer and
    /// claims already, which is returned.
    pub async fn register(
        &self,
        caller: &Caller,
        publisher: &TrustedPublisher,
    ) -> Result<Option<TrustedPublisher>> {
        self.store(caller, AuditAction::PublisherRegister, publisher)
            .await
    }

    /// Store the changed settings of a publisher. Nothing is stored if the change would make it
    /// the same as another of its client's, which is returned.
    pub async fn update(
        &self,
        caller: &Caller,
        publisher: &TrustedPublisher,
    ) -> Result<Option<TrustedPublisher>> {
        self.store(caller, AuditAction::PublisherUpdate, publisher)
            .await
    }

    async fn store(
        &self,
        caller: &Caller,
        action: AuditAction,
        publisher: &TrustedPublisher,
    ) -> Result<Option<TrustedPublisher>> {
        let conflict = self
            .db
            .trusted_publishers()
            .store_unless_same(publisher)
            .await?;
        if conflict.is_none() {
            self.record(caller, action, publisher).await;
        }
        Ok(conflict)
    }

    /// Delete a publisher.
    pub async fn delete(&self, caller: &Caller, publisher: &TrustedPublisher) -> Result<()> {
        self.db.trusted_publishers().delete(publisher.id).await?;
        self.record(caller, AuditAction::PublisherDelete, publisher)
            .await;
        Ok(())
    }

    async fn record(&self, caller: &Caller, action: AuditAction, publisher: &TrustedPublisher) {
        self.audit
            .record(
                caller,
                action,
                format!("client {}", publisher.client_id),
                Some(format!("issuer {}", publisher.issuer)),
            )
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::TokenId;
    use crate::models::trust::testing::publisher;

    #[test]
    fn a_publisher_may_keep_a_double_it_already_has_but_not_gain_one() {
        let (first, double) = (publisher("app"), publisher("app"));
        let mut other = publisher("app");
        other.claims = [("repository".to_string(), "me/other".to_string())].into();
        let stored = vec![first.clone(), double.clone(), other.clone()];

        assert!(first.conflict_in(stored.clone()).is_none());

        other.claims = first.claims.clone();
        let conflict = other.conflict_in(stored);
        assert_eq!(conflict.map(|existing| existing.id), Some(first.id));
    }

    #[tokio::test]
    async fn each_change_is_recorded_and_a_refused_one_is_not() {
        let db = Database::in_memory().await.unwrap();
        db.migrate().await.unwrap();
        let publishers = PublisherRegistry::new(db.clone());
        let caller = Caller::Local {
            token: TokenId::new(uuid::Uuid::from_u128(1)),
        };
        let first = publisher("app");

        let register = |publisher| publishers.register(&caller, publisher);
        assert!(register(&first).await.unwrap().is_none());
        let refused = register(&publisher("app")).await.unwrap();
        assert_eq!(refused.map(|existing| existing.id), Some(first.id));
        assert!(publishers.update(&caller, &first).await.unwrap().is_none());
        publishers.delete(&caller, &first).await.unwrap();
        assert!(publishers.find("app", first.id).await.unwrap().is_none());

        let (events, _) = db.audit().recent(10).await.unwrap();
        let mut actions: Vec<_> = events.iter().map(|event| event.action.as_str()).collect();
        actions.sort_unstable();
        assert_eq!(
            actions,
            ["publisher.delete", "publisher.register", "publisher.update"]
        );
        assert!(events.iter().all(|event| event.target == "client app"));
    }
}

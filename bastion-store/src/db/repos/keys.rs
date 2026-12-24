use std::sync::Arc;
use std::time::Duration;

use crate::db::entities::SigningKeyRow;
use crate::db::entities::WebKeyRow;
use crate::db::entities::{COOKIE_KEY, JWT_PRIVATE_KEY, KIND_COOKIE, KIND_PRIVATE};
use crate::db::{Database, time};
use crate::error::Error;
use crate::error::Result;
use crate::models::WebKeySet;
use crate::models::keys::PEMKey;

/// Secret keys, stored as PEM text under the well-known names in
/// [`db`](crate::db) (`JWT_PRIVATE_KEY`, `COOKIE_KEY`).
///
/// The repository stores and returns PEM verbatim; parsing and validating it is
/// the caller's job.
#[derive(Debug, Clone, Copy)]
pub struct Keys<'a> {
    database: &'a Database,
}

impl<'a> Keys<'a> {
    pub(super) fn new(database: &'a Database) -> Self {
        Self { database }
    }

    /// The PEM stored under `name`, if any.
    pub async fn get(&self, name: &str) -> Result<Option<PEMKey>> {
        let mut db = self.database.handle();
        let row = SigningKeyRow::filter_by_name(name)
            .first()
            .exec(&mut db)
            .await?;
        Ok(row.map(|row| PEMKey {
            pem: row.pem.into(),
            id: row.kid,
        }))
    }

    /// The JWT signing keys, oldest first.
    ///
    /// Ties in `created_at` are broken by key id, so every reader agrees on the order.
    pub async fn signing_keys(&self) -> Result<Vec<SigningKeyEntry>> {
        let mut db = self.database.handle();
        let rows = SigningKeyRow::all().exec(&mut db).await?;
        Ok(signing_entries(rows))
    }

    /// Store signing keys with the creation times given, which fix their order.
    pub async fn put_signing_keys(&self, keys: &[SigningKeyEntry]) -> Result<()> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;
        for entry in keys {
            insert_signing_key(&mut tx, entry).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Replace every signing key with `keys`.
    pub async fn replace_signing_keys(&self, keys: &[SigningKeyEntry]) -> Result<()> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;
        for row in SigningKeyRow::all().exec(&mut tx).await? {
            if row.kind.as_deref() == Some(KIND_PRIVATE) {
                row.delete().exec(&mut tx).await?;
            }
        }
        for entry in keys {
            insert_signing_key(&mut tx, entry).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Add `key` as the newest signing key, if the newest one is at least `interval` old.
    ///
    /// The oldest keys beyond `keep` are deleted. Returns whether a key was added.
    /// The age is checked inside the write transaction, so two processes sharing a
    /// database never both rotate for the same period.
    pub async fn rotate_signing_key(
        &self,
        key: PEMKey,
        interval: Duration,
        keep: usize,
    ) -> Result<bool> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let now = time::now();
        let rows = SigningKeyRow::all().exec(&mut tx).await?;
        let mut entries = signing_entries(rows);
        let due = match entries.last() {
            Some(newest) => newest.created_at.saturating_add(interval_millis(interval)) <= now,
            None => true,
        };
        if !due {
            return Ok(false);
        }

        let added = SigningKeyEntry::new(key, now);
        insert_signing_key(&mut tx, &added).await?;
        entries.push(added);

        let excess = entries.len().saturating_sub(keep);
        for old in entries.drain(..excess) {
            SigningKeyRow::filter_by_name(&old.name)
                .delete()
                .exec(&mut tx)
                .await?;
        }

        tx.commit().await?;
        Ok(true)
    }

    /// Whether a key is stored under `name`.
    pub async fn exists(&self, name: &str) -> Result<bool> {
        Ok(self.get(name).await?.is_some())
    }

    /// Store several keys, replacing any with the same names.
    ///
    /// All keys are written in one transaction, so a failure part-way never
    /// leaves a mismatched set (for example a new signing key beside an old
    /// cookie key).
    pub async fn put_all(&self, keys: &[(&str, PEMKey)]) -> Result<()> {
        let mut db = self.database.handle();
        let mut tx = Database::write_transaction(&mut db).await?;

        let now = time::to_db(self.database.clock().now());
        for (name, pem) in keys {
            let (kind, algorithm) = match *name {
                JWT_PRIVATE_KEY => (Some(KIND_PRIVATE), Some("RS256")),
                COOKIE_KEY => (Some(KIND_COOKIE), None),
                _ => (None, None),
            };
            SigningKeyRow::upsert_by_name(*name)
                .pem(pem.pem.as_str())
                .kid(pem.id)
                .kind(kind.map(str::to_owned))
                .algorithm(algorithm.map(str::to_owned))
                .created_at(now)
                .exec(&mut tx)
                .await?;
        }

        tx.commit().await?;
        Ok(())
    }
}

/// A JWT signing key and when it was created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningKeyEntry {
    /// The row name. The first key keeps its well-known name, and later ones are
    /// `jwt:{kid}`.
    name: String,
    /// The private key.
    pub key: PEMKey,
    /// Unix milliseconds. Orders the keys: the newest is the next to sign.
    pub created_at: i64,
}

impl SigningKeyEntry {
    /// An entry for `key`, created `created_at` Unix milliseconds after the epoch.
    pub fn new(key: PEMKey, created_at: i64) -> Self {
        Self {
            name: format!("jwt:{}", key.id),
            key,
            created_at,
        }
    }
}

fn interval_millis(interval: Duration) -> i64 {
    i64::try_from(interval.as_millis()).unwrap_or(i64::MAX)
}

fn signing_entries(rows: Vec<SigningKeyRow>) -> Vec<SigningKeyEntry> {
    let mut entries: Vec<_> = rows
        .into_iter()
        .filter(|row| row.kind.as_deref() == Some(KIND_PRIVATE))
        .map(|row| SigningKeyEntry {
            name: row.name,
            key: PEMKey {
                pem: row.pem.into(),
                id: row.kid,
            },
            created_at: row.created_at,
        })
        .collect();
    entries.sort_by_key(|entry| (entry.created_at, entry.key.id));
    entries
}

async fn insert_signing_key(db: &mut impl toasty::Executor, entry: &SigningKeyEntry) -> Result<()> {
    SigningKeyRow::upsert_by_name(&entry.name)
        .pem(entry.key.pem.as_str())
        .kid(entry.key.id)
        .kind(Some(KIND_PRIVATE.to_owned()))
        .algorithm(Some("RS256".to_owned()))
        .created_at(entry.created_at)
        .exec(db)
        .await?;
    Ok(())
}

/// JWK Sets as already fetched from the JWKS endpoint.
#[derive(Debug, Clone, Copy)]
pub struct WebKeys<'a> {
    db: &'a Database,
}

impl<'a> WebKeys<'a> {
    /// The stored key sets of `db`.
    pub fn new(db: &'a Database) -> Self {
        Self { db }
    }

    /// The keys of the issuer whose `iss` URL is `iss`. Keys are kept by URL, not by the
    /// issuer's configured name, so that a name given a new URL does not keep the old keys.
    pub async fn get(&self, iss: &str) -> Result<Option<WebKeySet>> {
        let mut db = self.db.handle();

        WebKeyRow::filter_by_issuer(iss)
            .first()
            .exec(&mut db)
            .await?
            .map(|row| {
                Ok(WebKeySet {
                    issuer: row.issuer.parse().map_err(|_| {
                        Error::internal(format!("Invalid issuer {} stored in database", row.issuer))
                    })?,
                    uri: row.uri.parse().map_err(|_| {
                        Error::internal(format!("Invalid uri {} stored in database", row.uri))
                    })?,
                    keys: Arc::new(row.keys.0),
                    fetched_at: time::from_db(row.created_at)?,
                })
            })
            .transpose()
    }

    /// Store an issuer's keys, replacing any already held for that issuer.
    pub async fn insert(&self, keys: WebKeySet) -> Result<()> {
        let mut db = self.db.handle();
        let issuer = keys.issuer.as_str();

        WebKeyRow::upsert_by_issuer(issuer)
            .created_at(time::to_db(keys.fetched_at))
            .keys(Arc::unwrap_or_clone(keys.keys))
            .uri(keys.uri.to_string())
            .exec(&mut db)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::db::Database;
    use crate::db::entities::{COOKIE_KEY, JWT_PRIVATE_KEY};
    use crate::models::keys::PEMKey;

    async fn database() -> Database {
        let database = Database::in_memory().await.unwrap();
        database.migrate().await.unwrap();
        database
    }

    #[tokio::test]
    async fn missing_key_is_none() {
        let database = database().await;

        assert_eq!(database.keys().get(JWT_PRIVATE_KEY).await.unwrap(), None);
        assert!(!database.keys().exists(JWT_PRIVATE_KEY).await.unwrap());
    }

    #[tokio::test]
    async fn stores_and_replaces_keys() {
        let database = database().await;
        let keys = database.keys();

        keys.put_all(&[
            (JWT_PRIVATE_KEY, PEMKey::new("private-1".to_owned().into())),
            (COOKIE_KEY, PEMKey::new("cookie-1".to_owned().into())),
        ])
        .await
        .unwrap();
        assert_eq!(
            keys.get(JWT_PRIVATE_KEY)
                .await
                .unwrap()
                .as_ref()
                .map(|k| k.pem.as_str()),
            Some("private-1")
        );
        assert_eq!(
            keys.get(COOKIE_KEY)
                .await
                .unwrap()
                .as_ref()
                .map(|k| k.pem.as_str()),
            Some("cookie-1")
        );
        assert!(keys.exists(JWT_PRIVATE_KEY).await.unwrap());

        keys.put_all(&[
            (JWT_PRIVATE_KEY, PEMKey::new("private-2".to_owned().into())),
            (COOKIE_KEY, PEMKey::new("cookie-2".to_owned().into())),
        ])
        .await
        .unwrap();
        assert_eq!(
            keys.get(JWT_PRIVATE_KEY)
                .await
                .unwrap()
                .as_ref()
                .map(|k| k.pem.as_str()),
            Some("private-2")
        );
        assert_eq!(
            keys.get(COOKIE_KEY)
                .await
                .unwrap()
                .as_ref()
                .map(|k| k.pem.as_str()),
            Some("cookie-2")
        );
    }
}

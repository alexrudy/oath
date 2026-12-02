use std::sync::Arc;

use jaws::crypto::rsa;
use jaws::crypto::rsa::PrivateKey;
use jaws::crypto::rsa::pkcs8::DecodePrivateKey as _;
use jaws::key::Identified;
use jaws::key::SigningWebKey;

use crate::db::entities::JWT_PRIVATE_KEY;
use crate::db::entities::SigningKeyRow;
use crate::db::entities::WebKeyRow;
use crate::db::{Database, time};
use crate::error::Error;
use crate::error::Result;
use crate::models::WebKeySet;
use crate::models::keys::PEMKey;

/// Secret keys, stored as PEM text under the well-known names in
/// [`entities`](crate::db::entities) (`JWT_PRIVATE_KEY`, `COOKIE_KEY`).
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

    /// The signing key used for all JWT signing operations in Bastion.
    pub async fn get_signing_key(&self) -> Result<Arc<Identified<SigningWebKey>>> {
        // Load private key
        let private_pem = self.get(JWT_PRIVATE_KEY).await?.ok_or_else(|| {
            Error::config("Private key not found. Run 'bastion keys generate' first.")
        })?;

        let private_key = PrivateKey::from_pkcs8_pem(&private_pem.pem)
            .map_err(|e| Error::config(format!("Failed to parse private key: {}", e)))?;

        // Create signing and verifying keys
        let signing_key = Arc::new(
            Identified::unidentified(
                rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(private_key).into(),
            )
            .with_id(private_pem.id.to_string()),
        );

        Ok(signing_key)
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
            SigningKeyRow::upsert_by_name(*name)
                .pem(pem.pem.as_str())
                .kid(pem.id)
                .created_at(now)
                .exec(&mut tx)
                .await?;
        }

        tx.commit().await?;
        Ok(())
    }
}

/// JWK Sets as already fetched from the JWKS endpoint.
#[derive(Debug, Clone, Copy)]
pub struct WebKeys<'a> {
    db: &'a Database,
}

impl<'a> WebKeys<'a> {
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

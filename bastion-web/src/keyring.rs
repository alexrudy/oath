//! The JWT signing keys: the key in use, and the ones around it.
//!
//! Bastion keeps three keys at all times, oldest to newest: the *previous* key, the
//! *current* key and the *next* key. Only the current key signs. All three are
//! published in the JWKS, so a verifier which cached the keys before a rotation
//! already has the next key, and tokens signed just before a rotation still verify
//! after it.
//!
//! A rotation adds a new key and deletes the oldest, so the next key becomes current,
//! the current key becomes the previous one, and the new key becomes the next. It
//! happens once a rotation interval has passed since the newest key was made. The
//! roles are not stored: they follow from the order of the keys' creation times.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use jaws::crypto::rsa;
use jaws::crypto::rsa::PrivateKey;
use jaws::crypto::rsa::pkcs8::DecodePrivateKey as _;
use jaws::crypto::signature::Keypair as _;
use jaws::key::{Identified, PublicWebKey, SigningWebKey, VerifyingWebKey};

use crate::config::KeysConfig;
use crate::db::Database;
use crate::db::repos::SigningKeyEntry;
use crate::db::time;
use crate::error::{Error, Result};
use crate::keystore::generate_signing_pem;
use crate::models::keys::PEMKey;

/// How many signing keys Bastion keeps.
pub const KEY_COUNT: usize = 3;

/// How often a running server checks whether a rotation is due.
const CHECK_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// The keys in use at one moment.
#[derive(Debug)]
struct Keys {
    signing: Arc<Identified<SigningWebKey>>,
    /// The current key first, then the next key, then the previous one.
    verifying: Vec<Arc<Identified<VerifyingWebKey>>>,
}

impl Keys {
    /// `entries` are ordered oldest first, as the database returns them.
    fn parse(entries: &[SigningKeyEntry]) -> Result<Self> {
        if entries.is_empty() {
            return Err(Error::config(
                "Private key not found. Run 'bastion keys generate' first.",
            ));
        }

        let mut parsed = Vec::with_capacity(entries.len());
        for entry in entries {
            let private_key = PrivateKey::from_pkcs8_pem(&entry.key.pem)
                .map_err(|e| Error::config(format!("Failed to parse private key: {e}")))?;
            let key: SigningWebKey =
                rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(private_key).into();
            parsed.push(Arc::new(Identified {
                key,
                id: Some(entry.key.id.to_string()),
            }));
        }

        let current = current_index(parsed.len());
        let signing = parsed[current].clone();

        // The current key first, so that it is the first one tried and published.
        let mut order: Vec<usize> = (0..parsed.len()).collect();
        order.sort_by_key(|&i| (i + parsed.len() - current) % parsed.len());
        let verifying = order
            .into_iter()
            .map(|i| {
                Arc::new(Identified {
                    key: parsed[i].key.verifying_key(),
                    id: parsed[i].id.clone(),
                })
            })
            .collect();

        Ok(Self { signing, verifying })
    }
}

/// The position of the current key among `len` keys, oldest first.
///
/// With all three keys, it is the middle one. A database which still has fewer keys
/// (before they are filled in) signs with the older of the first two, which is the
/// only key an upgraded database has.
fn current_index(len: usize) -> usize {
    len.saturating_sub(2)
}

/// The signing keys of a running server. A rotation, or a new key set made by
/// `bastion keys generate --force`, replaces them at the next hourly check, without a restart.
#[derive(Debug)]
pub struct KeyRing {
    keys: RwLock<Arc<Keys>>,
}

impl KeyRing {
    /// Read the keys from the database. There must be at least one.
    pub async fn load(database: &Database) -> Result<Arc<Self>> {
        let keys = Keys::parse(&database.keys().signing_keys().await?)?;
        Ok(Arc::new(Self {
            keys: RwLock::new(Arc::new(keys)),
        }))
    }

    /// Read the keys from the database again, replacing the keys in use. If the database
    /// has no signing keys, this is an error and the keys in use are kept.
    pub async fn refresh(&self, database: &Database) -> Result<()> {
        let keys = Keys::parse(&database.keys().signing_keys().await?)?;
        *self.keys.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(keys);
        Ok(())
    }

    fn snapshot(&self) -> Arc<Keys> {
        self.keys.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The key which signs now.
    pub fn signing(&self) -> Arc<Identified<SigningWebKey>> {
        self.snapshot().signing.clone()
    }

    /// Every key which verifies a token, the current key first.
    pub fn verifying(&self) -> Vec<Arc<Identified<VerifyingWebKey>>> {
        self.snapshot().verifying.clone()
    }

    /// The verifying key for `kid`.
    pub fn find(&self, kid: &str) -> Option<Arc<Identified<VerifyingWebKey>>> {
        self.snapshot()
            .verifying
            .iter()
            .find(|key| key.id.as_deref() == Some(kid))
            .cloned()
    }

    /// The public keys to publish.
    pub fn jwks(&self) -> Vec<Identified<PublicWebKey>> {
        self.snapshot()
            .verifying
            .iter()
            .map(|key| Identified {
                id: key.id.clone(),
                key: key
                    .key
                    .clone()
                    .try_into()
                    .expect("verifying key uses algorithm supported by public web key"),
            })
            .collect()
    }
}

/// Make up the set of keys to [`KEY_COUNT`], when the database has fewer but not none.
///
/// A database made before rotation has one key. It stays the current key: the new
/// next key is created now, and the previous key is dated just before the first
/// key. That key has signed nothing, but it is there for the rotation after next.
pub async fn fill_keys(database: &Database, bits: usize) -> Result<()> {
    let entries = database.keys().signing_keys().await?;
    let (Some(oldest), Some(newest)) = (entries.first(), entries.last()) else {
        return Ok(());
    };
    if entries.len() >= KEY_COUNT {
        return Ok(());
    }

    let mut added = Vec::new();
    if entries.len() == 1 {
        let created_at = time::now().max(newest.created_at + 1);
        added.push(new_key(bits, created_at).await?);
    }
    added.push(new_key(bits, oldest.created_at - 1).await?);

    tracing::info!(added = added.len(), "Filling in the signing key set");
    Ok(database.keys().put_signing_keys(&added).await?)
}

async fn new_key(bits: usize, created_at: i64) -> Result<SigningKeyEntry> {
    let pem = generate_signing_pem(bits).await?;
    Ok(SigningKeyEntry::new(PEMKey::new(pem.into()), created_at))
}

/// Replace all signing keys with a new set, all of whose members are fresh.
pub async fn generate_keys(database: &Database, bits: usize) -> Result<()> {
    // The keys are created one millisecond apart, to give them an order.
    let now = time::now();
    let mut keys = Vec::with_capacity(KEY_COUNT);
    for position in 0..KEY_COUNT {
        let age = (KEY_COUNT - 1 - position) as i64;
        keys.push(new_key(bits, now - age).await?);
    }
    Ok(database.keys().replace_signing_keys(&keys).await?)
}

/// Rotate the signing keys if the newest key is older than the rotation interval.
///
/// The keys in `ring` are re-read from the database on every call, so keys replaced
/// there by another process (`bastion keys generate --force`) are picked up even when
/// no rotation is due, and when rotation is off. If the database has no signing keys,
/// there is nothing to rotate and nothing to read: the error from [`KeyRing::refresh`]
/// is returned, and `ring` keeps the keys it has.
///
/// Returns whether a key was added.
pub async fn rotate_if_due(
    database: &Database,
    ring: &KeyRing,
    config: &KeysConfig,
) -> Result<bool> {
    let rotated = add_key_if_due(database, config).await?;
    ring.refresh(database).await?;
    Ok(rotated)
}

/// Add a new key if the newest one is due for rotation. Returns whether a key was added.
async fn add_key_if_due(database: &Database, config: &KeysConfig) -> Result<bool> {
    let interval = config.rotation_interval;
    if interval.is_zero() {
        return Ok(false);
    }

    // The age is checked again when the key is stored. Checking first avoids
    // generating a key on each tick, which is slow.
    let entries = database.keys().signing_keys().await?;
    let due = entries
        .last()
        .is_some_and(|newest| newest.created_at + interval_millis(interval) <= time::now());
    if !due {
        return Ok(false);
    }

    let pem = generate_signing_pem(config.bits).await?;
    let rotated = database
        .keys()
        .rotate_signing_key(PEMKey::new(pem.into()), interval, KEY_COUNT)
        .await?;
    if rotated {
        tracing::info!("Rotated the signing keys");
    }
    Ok(rotated)
}

fn interval_millis(interval: Duration) -> i64 {
    i64::try_from(interval.as_millis()).unwrap_or(i64::MAX)
}

/// Rotates the signing keys until dropped.
#[derive(Debug)]
pub struct RotationTask(tokio::task::JoinHandle<()>);

impl Drop for RotationTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Check for a due rotation and re-read the keys, now and then every hour.
pub fn spawn_rotation(ring: Arc<KeyRing>, database: Database, config: KeysConfig) -> RotationTask {
    RotationTask(tokio::spawn(async move {
        loop {
            // A failed check is tried again on the next tick: the keys in use still work.
            if let Err(error) = rotate_if_due(&database, &ring, &config).await {
                tracing::error!(%error, "Failed to rotate the signing keys");
            }
            tokio::time::sleep(CHECK_INTERVAL).await;
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::JWT_PRIVATE_KEY;
    use crate::keystore::ensure_keys;

    async fn database() -> Database {
        let database = Database::in_memory().await.unwrap();
        database.migrate().await.unwrap();
        database
    }

    fn config(rotation_interval: Duration) -> KeysConfig {
        KeysConfig {
            storage: None,
            bits: 1024,
            rotation_interval,
        }
    }

    async fn key_ids(database: &Database) -> Vec<uuid::Uuid> {
        let entries = database.keys().signing_keys().await.unwrap();
        entries.into_iter().map(|e| e.key.id).collect()
    }

    #[tokio::test]
    async fn a_new_database_gets_three_keys_and_signs_with_the_middle_one() {
        let db = database().await;
        ensure_keys(&config(Duration::from_secs(3600)), &db)
            .await
            .unwrap();

        let ids = key_ids(&db).await;
        assert_eq!(ids.len(), KEY_COUNT);

        let ring = KeyRing::load(&db).await.unwrap();
        assert_eq!(ring.signing().id, Some(ids[1].to_string()));

        // All three are published, the current key first.
        let published: Vec<_> = ring.jwks().into_iter().map(|k| k.id.unwrap()).collect();
        assert_eq!(published, [ids[1], ids[2], ids[0]].map(|id| id.to_string()));
    }

    #[tokio::test]
    async fn the_key_of_an_older_database_stays_current() {
        let db = database().await;
        // What a database made before rotation holds: the one `jwt_private` key.
        let first = PEMKey::new(generate_signing_pem(1024).await.unwrap().into());
        db.keys()
            .put_all(&[(JWT_PRIVATE_KEY, first.clone())])
            .await
            .unwrap();

        ensure_keys(&config(Duration::from_secs(3600)), &db)
            .await
            .unwrap();

        let ids = key_ids(&db).await;
        assert_eq!(ids.len(), KEY_COUNT);
        assert_eq!(ids[1], first.id);
        assert_eq!(
            KeyRing::load(&db).await.unwrap().signing().id,
            Some(first.id.to_string())
        );

        // Filling in again changes nothing.
        ensure_keys(&config(Duration::from_secs(3600)), &db)
            .await
            .unwrap();
        assert_eq!(key_ids(&db).await, ids);
    }

    #[tokio::test]
    async fn rotation_waits_for_the_interval() {
        let db = database().await;
        let config = config(Duration::from_secs(3600));
        ensure_keys(&config, &db).await.unwrap();
        let ring = KeyRing::load(&db).await.unwrap();
        let before = key_ids(&db).await;

        assert!(!rotate_if_due(&db, &ring, &config).await.unwrap());
        assert_eq!(key_ids(&db).await, before);
    }

    #[tokio::test]
    async fn rotation_moves_each_key_one_place_and_drops_the_oldest() {
        let db = database().await;
        let config = config(Duration::from_millis(5));
        ensure_keys(&config, &db).await.unwrap();
        let ring = KeyRing::load(&db).await.unwrap();
        let before = key_ids(&db).await;

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(rotate_if_due(&db, &ring, &config).await.unwrap());

        let after = key_ids(&db).await;
        assert_eq!(after.len(), KEY_COUNT);
        assert_eq!(after[..2], before[1..]);
        assert!(!before.contains(&after[2]));

        // The old next key now signs, and the oldest key is gone.
        assert_eq!(ring.signing().id, Some(before[2].to_string()));
        assert!(ring.find(&before[0].to_string()).is_none());
        assert!(ring.find(&before[1].to_string()).is_some());
        assert!(ring.find(&after[2].to_string()).is_some());
    }

    #[tokio::test]
    async fn a_zero_interval_turns_rotation_off() {
        let db = database().await;
        let config = config(Duration::ZERO);
        ensure_keys(&config, &db).await.unwrap();
        let ring = KeyRing::load(&db).await.unwrap();
        let before = key_ids(&db).await;

        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(!rotate_if_due(&db, &ring, &config).await.unwrap());
        assert_eq!(key_ids(&db).await, before);
    }

    #[tokio::test]
    async fn generating_replaces_every_signing_key() {
        let db = database().await;
        ensure_keys(&config(Duration::from_secs(3600)), &db)
            .await
            .unwrap();
        let before = key_ids(&db).await;

        generate_keys(&db, 1024).await.unwrap();

        let after = key_ids(&db).await;
        assert_eq!(after.len(), KEY_COUNT);
        assert!(after.iter().all(|id| !before.contains(id)));
    }

    /// Replace the keys in the database, as `bastion keys generate --force` does.
    async fn replace_keys_behind_the_ring(db: &Database, ring: &KeyRing) -> Vec<uuid::Uuid> {
        let before = key_ids(db).await;
        generate_keys(db, 1024).await.unwrap();
        let after = key_ids(db).await;
        assert!(after.iter().all(|id| !before.contains(id)));
        for id in &before {
            assert!(ring.find(&id.to_string()).is_some());
        }
        after
    }

    fn assert_ring_has_only(ring: &KeyRing, ids: &[uuid::Uuid]) {
        let verifying: Vec<_> = ring
            .verifying()
            .into_iter()
            .filter_map(|k| k.id.clone())
            .collect();
        assert_eq!(verifying.len(), ids.len());
        for id in ids {
            assert!(verifying.contains(&id.to_string()));
        }
        assert_eq!(ring.signing().id, Some(ids[1].to_string()));
    }

    #[tokio::test]
    async fn replaced_keys_reach_the_ring_when_nothing_is_due() {
        let db = database().await;
        let config = config(Duration::from_secs(3600));
        ensure_keys(&config, &db).await.unwrap();
        let ring = KeyRing::load(&db).await.unwrap();

        let after = replace_keys_behind_the_ring(&db, &ring).await;
        assert!(!rotate_if_due(&db, &ring, &config).await.unwrap());

        assert_ring_has_only(&ring, &after);
    }

    #[tokio::test]
    async fn replaced_keys_reach_the_ring_when_rotation_is_off() {
        let db = database().await;
        let config = config(Duration::ZERO);
        ensure_keys(&config, &db).await.unwrap();
        let ring = KeyRing::load(&db).await.unwrap();

        let after = replace_keys_behind_the_ring(&db, &ring).await;
        assert!(!rotate_if_due(&db, &ring, &config).await.unwrap());

        assert_ring_has_only(&ring, &after);
    }

    #[tokio::test]
    async fn an_empty_database_leaves_the_keys_in_use() {
        let db = database().await;
        let config = config(Duration::from_secs(3600));
        ensure_keys(&config, &db).await.unwrap();
        let ring = KeyRing::load(&db).await.unwrap();
        let signing = ring.signing().id.clone();
        let verifying = ring.verifying().len();

        db.keys().replace_signing_keys(&[]).await.unwrap();
        assert!(rotate_if_due(&db, &ring, &config).await.is_err());

        assert_eq!(ring.signing().id, signing);
        assert_eq!(ring.verifying().len(), verifying);
    }
}

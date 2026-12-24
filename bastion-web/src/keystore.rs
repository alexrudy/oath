//! Make sure the signing and cookie keys exist on startup.
//!
//! Keys already in the database win. A missing key is downloaded from the
//! configured storage backend, or generated in process when no backend is
//! configured or the backend has no such file. Either way it is then saved in
//! the database, so later startups never look elsewhere.
//!
//! A downloaded or generated signing key is the first of the rotating set, which
//! [`keyring`](crate::keyring) then fills in to three keys.

use axum_extra::extract::cookie::Key;
use camino::Utf8Path;
use jaws::crypto::rsa::PrivateKey;
use jaws::crypto::rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use storage::StorageBucket;
use storage_driver::StorageErrorKind;

use crate::auth::middleware::{cookie_key_from_pem, cookie_key_to_pem};
use crate::config::KeysConfig;
use crate::db::Database;
use crate::db::{COOKIE_KEY, JWT_PRIVATE_KEY};
use crate::error::{Error, Result};
use crate::models::keys::PEMKey;

/// Fill in whichever of the signing and cookie keys the database lacks.
pub async fn ensure_keys(config: &KeysConfig, database: &Database) -> Result<()> {
    let keys = database.keys();
    // The first key keeps its well-known name only until a rotation drops it.
    let need_signing = keys.signing_keys().await?.is_empty();
    let need_cookie = !keys.exists(COOKIE_KEY).await?;

    if !need_signing && !need_cookie {
        return crate::keyring::fill_keys(database, config.bits).await;
    }

    let bucket = match &config.storage {
        Some(storage) => {
            let client = storage
                .backend
                .clone()
                .build()
                .await
                .map_err(|e| Error::config(format!("Failed to open key storage: {e}")))?;
            Some((client.bucket(storage.bucket.clone()), storage))
        }
        None => None,
    };

    let mut new_keys: Vec<(&str, PEMKey)> = Vec::new();

    if need_signing {
        let downloaded = match &bucket {
            Some((bucket, storage)) => download(bucket, &storage.signing_key)
                .await?
                .map(|key| {
                    let pk: PEMKey = serde_json::from_str(&key)?;
                    validate_signing_pem(&pk.pem)?;
                    Ok::<PEMKey, Error>(pk)
                })
                .transpose()?,
            None => None,
        };
        let pem = match downloaded {
            Some(pem) => {
                tracing::info!("Downloaded signing key from storage");
                pem
            }
            None => {
                tracing::info!(bits = config.bits, "Generating signing key");
                let signing = PEMKey::new(generate_signing_pem(config.bits).await?.into());
                if let Some((bucket, storage)) = &bucket {
                    tracing::info!("Uploading signing key to storage");
                    upload(
                        bucket,
                        &storage.signing_key,
                        &serde_json::to_string_pretty(&signing).unwrap(),
                    )
                    .await?;
                };
                signing
            }
        };
        new_keys.push((JWT_PRIVATE_KEY, pem));
    }

    if need_cookie {
        let downloaded = match &bucket {
            Some((bucket, storage)) => download(bucket, &storage.cookie_key)
                .await?
                .map(|value| {
                    let key: PEMKey = serde_json::from_str(&value)?;
                    cookie_key_from_pem(&key.pem)?;
                    Ok::<PEMKey, Error>(key)
                })
                .transpose()?,
            None => None,
        };
        let pem = match downloaded {
            Some(pem) => {
                tracing::info!("Downloaded cookie key from storage");
                pem
            }
            None => {
                tracing::info!("Generating cookie key");
                let cookie = PEMKey::new(cookie_key_to_pem(&Key::generate())?.to_string().into());
                if let Some((bucket, storage)) = &bucket {
                    tracing::info!("Uploading cookie key to storage");
                    upload(
                        bucket,
                        &storage.cookie_key,
                        &serde_json::to_string_pretty(&cookie).unwrap(),
                    )
                    .await?;
                };
                cookie
            }
        };
        new_keys.push((COOKIE_KEY, pem));
    }

    keys.put_all(&new_keys).await?;
    crate::keyring::fill_keys(database, config.bits).await
}

/// Download a key file; `None` if it does not exist.
async fn download(bucket: &StorageBucket, path: &Utf8Path) -> Result<Option<String>> {
    let mut buf = Vec::<u8>::new();
    match bucket.download(path, &mut buf).await {
        Ok(()) => String::from_utf8(buf).map(Some).map_err(|_| {
            Error::config(format!(
                "Key file {}/{path} is not valid UTF-8 PEM",
                bucket.bucket
            ))
        }),
        Err(e) if matches!(e.kind(), StorageErrorKind::NotFound) => {
            tracing::info!(bucket = %bucket.bucket, %path, "Key not found in storage");
            Ok(None)
        }
        Err(e) => Err(Error::config(format!(
            "Failed to download key {}/{path}: {e}",
            bucket.bucket
        ))),
    }
}

async fn upload(bucket: &StorageBucket, path: &Utf8Path, content: &str) -> Result<()> {
    bucket
        .upload(path, &mut content.as_bytes())
        .await
        .map_err(|e| Error::internal(format!("Failed to upload key: {e}")))
}

fn validate_signing_pem(pem: &str) -> Result<()> {
    PrivateKey::from_pkcs8_pem(pem)
        .map(|_| ())
        .map_err(|e| Error::config(format!("Downloaded signing key is invalid: {e}")))
}

/// Generate an RSA private key of `bits` bits, PEM-encoded, without stalling the async runtime.
pub async fn generate_signing_pem(bits: usize) -> Result<String> {
    // RSA key generation is slow enough to stall the runtime.
    tokio::task::spawn_blocking(move || {
        let mut rng = UnwrapErr(SysRng);
        let key = PrivateKey::new(&mut rng, bits)
            .map_err(|e| Error::internal(format!("Failed to generate private key: {e}")))?;
        let pem = key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| Error::internal(format!("Failed to encode private key: {e}")))?;
        Ok(pem.to_string())
    })
    .await
    .map_err(|e| Error::internal(format!("Key generation task failed: {e}")))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::KeyStorageConfig;

    async fn database() -> Database {
        let database = Database::in_memory().await.unwrap();
        database.migrate().await.unwrap();
        database
    }

    fn small() -> KeysConfig {
        KeysConfig {
            storage: None,
            bits: 1024,
            ..KeysConfig::default()
        }
    }

    fn key(pem: &str) -> PEMKey {
        PEMKey::new(pem.to_owned().into())
    }

    #[tokio::test]
    async fn generates_missing_keys_by_default() {
        let db = database().await;
        ensure_keys(&small(), &db).await.unwrap();

        assert!(db.keys().exists(JWT_PRIVATE_KEY).await.unwrap());
        assert!(db.keys().exists(COOKIE_KEY).await.unwrap());
        crate::keyring::KeyRing::load(&db).await.unwrap();
        crate::auth::middleware::read_cookie_key(&db).await.unwrap();
    }

    #[tokio::test]
    async fn existing_keys_are_kept() {
        let db = database().await;
        let a = key("a");
        let b = key("b");

        db.keys()
            .put_all(&[(JWT_PRIVATE_KEY, a.clone()), (COOKIE_KEY, b.clone())])
            .await
            .unwrap();
        ensure_keys(&small(), &db).await.unwrap();

        assert_eq!(db.keys().get(JWT_PRIVATE_KEY).await.unwrap().unwrap(), a);
        assert_eq!(db.keys().get(COOKIE_KEY).await.unwrap().unwrap(), b);
    }

    #[tokio::test]
    async fn downloads_from_storage_and_generates_what_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = camino::Utf8PathBuf::from_path_buf(dir.path().to_owned()).unwrap();
        // LocalDriver keeps a bucket's files under `{root}/{bucket}/b/`.
        std::fs::create_dir_all(path.join("secrets/b")).unwrap();
        let cookie = PEMKey::new(cookie_key_to_pem(&Key::generate()).unwrap());
        std::fs::write(
            path.join("secrets/b/cookie-key.json"),
            serde_json::to_string_pretty(&cookie).unwrap(),
        )
        .unwrap();

        let config = KeysConfig {
            storage: Some(KeyStorageConfig {
                backend: storage::StorageConfig::Local { path },
                bucket: "secrets".into(),
                signing_key: "signing-key.json".into(),
                cookie_key: "cookie-key.json".into(),
            }),
            bits: 1024,
            ..KeysConfig::default()
        };

        let db = database().await;
        ensure_keys(&config, &db).await.unwrap();

        assert_eq!(db.keys().get(COOKIE_KEY).await.unwrap().unwrap(), cookie);
        // The signing key was absent from storage, so it was generated.
        crate::keyring::KeyRing::load(&db).await.unwrap();
    }

    #[tokio::test]
    async fn uploads_to_storage_when_generating() {
        let dir = tempfile::tempdir().unwrap();
        let path = camino::Utf8PathBuf::from_path_buf(dir.path().to_owned()).unwrap();
        std::fs::create_dir_all(path.join("secrets/b")).unwrap();

        let config = KeysConfig {
            storage: Some(KeyStorageConfig {
                backend: storage::StorageConfig::Local { path: path.clone() },
                bucket: "secrets".into(),
                signing_key: "signing-key.json".into(),
                cookie_key: "cookie-key.json".into(),
            }),
            bits: 1024,
            ..KeysConfig::default()
        };

        let db = database().await;
        ensure_keys(&config, &db).await.unwrap();

        assert!(path.join("secrets/b/signing-key.json").exists());
        assert!(path.join("secrets/b/cookie-key.json").exists());
    }

    #[tokio::test]
    async fn invalid_downloaded_key_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = camino::Utf8PathBuf::from_path_buf(dir.path().to_owned()).unwrap();
        std::fs::create_dir_all(path.join("secrets/b")).unwrap();
        std::fs::write(path.join("secrets/b/signing-key.json"), b"garbage").unwrap();

        let config = KeysConfig {
            storage: Some(KeyStorageConfig {
                backend: storage::StorageConfig::Local { path },
                bucket: "secrets".into(),
                signing_key: "signing-key.json".into(),
                cookie_key: "cookie-key.json".into(),
            }),
            bits: 1024,
            ..KeysConfig::default()
        };

        let db = database().await;
        assert!(ensure_keys(&config, &db).await.is_err());
        assert!(!db.keys().exists(JWT_PRIVATE_KEY).await.unwrap());
    }
}

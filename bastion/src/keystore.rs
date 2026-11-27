//! Make sure the signing and cookie keys exist on startup.
//!
//! Keys already in the database win. A missing key is downloaded from the
//! configured storage backend, or generated in process when no backend is
//! configured or the backend has no such file. Either way it is then saved in
//! the database, so later startups never look elsewhere.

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
use crate::db::entities::{COOKIE_KEY, JWT_PRIVATE_KEY};
use crate::error::{Error, Result};

/// Fill in whichever of the signing and cookie keys the database lacks.
pub(crate) async fn ensure_keys(config: &KeysConfig, database: &Database) -> Result<()> {
    let keys = database.keys();
    let need_signing = !keys.exists(JWT_PRIVATE_KEY).await?;
    let need_cookie = !keys.exists(COOKIE_KEY).await?;

    if !need_signing && !need_cookie {
        return Ok(());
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

    let mut new_keys: Vec<(&str, String)> = Vec::new();

    if need_signing {
        let downloaded = match &bucket {
            Some((bucket, storage)) => download(bucket, &storage.signing_key)
                .await?
                .map(|pem| validate_signing_pem(&pem).map(|()| pem))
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
                generate_signing_pem(config.bits).await?
            }
        };
        new_keys.push((JWT_PRIVATE_KEY, pem));
    }

    if need_cookie {
        let downloaded = match &bucket {
            Some((bucket, storage)) => download(bucket, &storage.cookie_key)
                .await?
                .map(|pem| cookie_key_from_pem(&pem).map(|_| pem))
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
                cookie_key_to_pem(&Key::generate())?.to_string()
            }
        };
        new_keys.push((COOKIE_KEY, pem));
    }

    let entries: Vec<(&str, &str)> = new_keys
        .iter()
        .map(|(name, pem)| (*name, pem.as_str()))
        .collect();
    keys.put_all(&entries).await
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

fn validate_signing_pem(pem: &str) -> Result<()> {
    PrivateKey::from_pkcs8_pem(pem)
        .map(|_| ())
        .map_err(|e| Error::config(format!("Downloaded signing key is invalid: {e}")))
}

async fn generate_signing_pem(bits: usize) -> Result<String> {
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
        }
    }

    #[tokio::test]
    async fn generates_missing_keys_by_default() {
        let db = database().await;
        ensure_keys(&small(), &db).await.unwrap();

        assert!(db.keys().exists(JWT_PRIVATE_KEY).await.unwrap());
        assert!(db.keys().exists(COOKIE_KEY).await.unwrap());
        db.keys().get_signing_key().await.unwrap();
        crate::auth::middleware::read_cookie_key(&db).await.unwrap();
    }

    #[tokio::test]
    async fn existing_keys_are_kept() {
        let db = database().await;
        db.keys()
            .put_all(&[(JWT_PRIVATE_KEY, "a"), (COOKIE_KEY, "b")])
            .await
            .unwrap();
        ensure_keys(&small(), &db).await.unwrap();

        assert_eq!(db.keys().get(JWT_PRIVATE_KEY).await.unwrap().unwrap(), "a");
        assert_eq!(db.keys().get(COOKIE_KEY).await.unwrap().unwrap(), "b");
    }

    #[tokio::test]
    async fn downloads_from_storage_and_generates_what_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = camino::Utf8PathBuf::from_path_buf(dir.path().to_owned()).unwrap();
        // LocalDriver keeps a bucket's files under `{root}/{bucket}/b/`.
        std::fs::create_dir_all(path.join("secrets/b")).unwrap();
        let cookie = cookie_key_to_pem(&Key::generate()).unwrap();
        std::fs::write(path.join("secrets/b/cookie-key.pem"), cookie.as_bytes()).unwrap();

        let config = KeysConfig {
            storage: Some(KeyStorageConfig {
                backend: storage::StorageConfig::Local { path },
                bucket: "secrets".into(),
                signing_key: "signing-key.pem".into(),
                cookie_key: "cookie-key.pem".into(),
            }),
            bits: 1024,
        };

        let db = database().await;
        ensure_keys(&config, &db).await.unwrap();

        assert_eq!(
            db.keys().get(COOKIE_KEY).await.unwrap().unwrap(),
            cookie.as_str()
        );
        // The signing key was absent from storage, so it was generated.
        db.keys().get_signing_key().await.unwrap();
    }

    #[tokio::test]
    async fn invalid_downloaded_key_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = camino::Utf8PathBuf::from_path_buf(dir.path().to_owned()).unwrap();
        std::fs::create_dir_all(path.join("secrets/b")).unwrap();
        std::fs::write(path.join("secrets/b/signing-key.pem"), b"garbage").unwrap();

        let config = KeysConfig {
            storage: Some(KeyStorageConfig {
                backend: storage::StorageConfig::Local { path },
                bucket: "secrets".into(),
                signing_key: "signing-key.pem".into(),
                cookie_key: "cookie-key.pem".into(),
            }),
            bits: 1024,
        };

        let db = database().await;
        assert!(ensure_keys(&config, &db).await.is_err());
        assert!(!db.keys().exists(JWT_PRIVATE_KEY).await.unwrap());
    }
}

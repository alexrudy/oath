//! Snapshots of the database in object storage, and restoring from them.
//!
//! [`db_backup`] makes, prunes and fetches the snapshots. This says when the database has
//! changed, what makes a snapshot fit to restore, and what a restore leaves behind.
//!
//! A snapshot holds everything the database does, including the private keys which sign
//! tokens and cookies. Anyone who can read one can sign tokens as this server.

use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::path::PathBuf;
use std::time::Duration;

use db_backup::{BoxError, Retention};
use rusqlite::{Connection, TransactionBehavior, types::Value};
use serde::{Deserialize, Serialize};
use storage::StorageConfig;
use uuid::Uuid;

use super::{DatabaseConfig, MIGRATIONS, time};
use crate::error::{Error, Result};
use crate::models::AuditAction;

const DAY: Duration = Duration::from_hours(24);

/// An hour, in the milliseconds the database keeps time in.
const HOUR_MS: i64 = 60 * 60 * 1000;

/// The `[database.backup]` section. Without it there are no backups.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupConfig {
    /// Where to put the snapshots. Keep it private: see the module documentation.
    pub storage: StorageConfig,

    /// The bucket they go in.
    pub bucket: String,

    /// The directory for them in the bucket. Give each server its own.
    #[serde(default = "default_prefix")]
    pub prefix: String,

    /// The longest to go without a snapshot, even with nothing changed.
    #[serde(default = "default_interval", with = "humantime_serde")]
    pub interval: Duration,

    /// Keep every snapshot younger than this.
    #[serde(default = "default_keep_for", with = "humantime_serde")]
    pub keep_for: Duration,

    /// Keep this many of the newest snapshots, however old.
    #[serde(default = "default_keep_at_least")]
    pub keep_at_least: usize,
}

fn default_prefix() -> String {
    ".db-backups/bastion".into()
}

fn default_interval() -> Duration {
    DAY
}

fn default_keep_for() -> Duration {
    Retention::default().keep_for
}

fn default_keep_at_least() -> usize {
    Retention::default().keep_at_least
}

/// The snapshots of one database.
#[derive(Debug, Clone)]
pub struct Backups {
    snapshots: db_backup::Backups,
    database: PathBuf,
}

impl Backups {
    /// The backups `config` asks for, or `None` if it asks for none.
    pub async fn open(config: &DatabaseConfig) -> Result<Option<Self>> {
        let Some(backup) = &config.backup else {
            return Ok(None);
        };
        let storage =
            backup.storage.clone().build().await.map_err(|error| {
                Error::config(format!("Failed to open backup storage: {error}"))
            })?;
        Ok(Some(Self {
            snapshots: db_backup::Backups::new(
                storage,
                backup.bucket.clone(),
                backup.prefix.clone(),
                backup.interval,
                Retention {
                    keep_for: backup.keep_for,
                    keep_at_least: backup.keep_at_least,
                },
            ),
            database: config.path.clone(),
        }))
    }

    /// Upload a snapshot now, and return its name.
    pub async fn create(&self) -> Result<String> {
        self.snapshots.create(&self.database).await.map_err(failed)
    }

    /// The names of the snapshots, oldest first.
    pub async fn list(&self) -> Result<Vec<String>> {
        self.snapshots.list().await.map_err(failed)
    }

    /// Put the snapshot `name` at the database's path, where there must be no database, and
    /// describe who it lets in so that this can be checked before the server uses it.
    ///
    /// Issued tokens, one-time links and unfinished sign-ins are removed from the restored
    /// database, as some were spent or revoked after the snapshot was made. Everything else
    /// revoked or removed since then is back.
    pub async fn restore(&self, name: &str) -> Result<Vec<String>> {
        let snapshot = name.to_owned();
        self.snapshots
            .restore(name, &self.database, move |connection| {
                prepare(connection, &snapshot)
            })
            .await
            .map_err(failed)
    }

    /// Back up the database soon after its accounts, clients or keys change, and at least
    /// every interval, pruning old snapshots after each. Never returns.
    pub async fn run(self) {
        self.snapshots.run(self.database, marker).await;
    }
}

fn failed(error: db_backup::Error) -> Error {
    Error::internal(error.to_string())
}

/// What the database holds which cannot be made again. Its value changes when that does.
///
/// `None` while there is no account, as in a database which has just replaced a lost one, so
/// that its snapshots don't push the good ones out.
///
/// Not every such change is audited (people change their own passkeys and passwords), so this
/// reads the rows as well as the audit log.
///
/// Entries which services sent count only once the hour they arrived in is over. However many
/// there are, they cause at most one snapshot an hour, and none waits much longer than that.
fn marker(connection: &Connection) -> rusqlite::Result<Option<i64>> {
    marker_at(connection, time::now())
}

/// The [`marker`] at `now`.
fn marker_at(connection: &Connection, now: i64) -> rusqlite::Result<Option<i64>> {
    if !connection.query_row("SELECT EXISTS (SELECT 1 FROM accounts)", [], |row| {
        row.get::<_, bool>(0)
    })? {
        return Ok(None);
    }

    let mut hasher = DefaultHasher::new();
    let this_hour = now - now.rem_euclid(HOUR_MS);
    connection
        .query_row(
            "SELECT max(received_at) FROM audit_log WHERE received_at < ?1",
            [this_hour],
            |row| row.get::<_, Option<i64>>(0),
        )?
        .hash(&mut hasher);
    for query in [
        "SELECT max(id) FROM audit_log WHERE client_id IS NULL",
        "SELECT id, email, status, admin, display_name, password FROM accounts ORDER BY id",
        // Not the credential itself, whose counter changes at every sign-in.
        "SELECT credential_id, account_id, name FROM passkeys ORDER BY credential_id",
        "SELECT id FROM tailscale_machines ORDER BY id",
        "SELECT * FROM oauth_clients ORDER BY client_id",
        "SELECT name, kid FROM signing_keys ORDER BY name",
    ] {
        query.hash(&mut hasher);
        let mut statement = connection.prepare(query)?;
        let columns = statement.column_count();
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            for column in 0..columns {
                format!("{:?}", row.get::<_, Value>(column)?).hash(&mut hasher);
            }
        }
    }
    Ok(Some(hasher.finish().cast_signed()))
}

/// Check a downloaded database, take out what must not come back, record that it was
/// restored, and describe who it lets in.
fn prepare(connection: &mut Connection, name: &str) -> std::result::Result<Vec<String>, BoxError> {
    let applied = connection
        .prepare("SELECT id FROM __toasty_migrations")?
        .query_map([], |row| row.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if applied.is_empty() {
        return Err("it has no schema".into());
    }
    // The driver stores the ids, which are unsigned, as SQLite's signed integers.
    let known = |id: i64| {
        MIGRATIONS
            .migrations()
            .iter()
            .any(|migration| migration.id().cast_signed() == id)
    };
    if !applied.into_iter().all(known) {
        return Err("it was made by a newer version of Bastion".into());
    }

    let mut review = Vec::new();
    for query in [
        "SELECT 'account ' || email || ' ' || status || iif(admin, ' administrator', '') \
         FROM accounts ORDER BY email",
        "SELECT 'client ' || client_id || iif(disabled_at IS NULL, '', ' disabled') \
         FROM oauth_clients ORDER BY client_id",
        "SELECT 'registrar ' || name || ' namespaces=' || namespaces \
         FROM registrars WHERE revoked_at IS NULL ORDER BY name",
        "SELECT 'registrar credential ' || c.name || ' of ' || r.name \
         FROM registrar_credentials c JOIN registrars r ON r.id = c.registrar_id \
         WHERE c.revoked_at IS NULL AND r.revoked_at IS NULL ORDER BY r.name, c.name",
        "SELECT 'API token ' || t.name || ' of ' || ifnull(a.email, 'a deleted account') \
         FROM api_tokens t LEFT JOIN accounts a ON a.id = t.account_id \
         WHERE t.revoked_at IS NULL ORDER BY t.name",
        "SELECT 'client token ' || name || ' for ' || client_id \
         FROM client_tokens WHERE revoked_at IS NULL ORDER BY client_id, name",
    ] {
        let mut statement = connection.prepare(query)?;
        for line in statement.query_map([], |row| row.get::<_, String>(0))? {
            review.push(line?);
        }
    }

    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for table in [
        "tokens",
        "auth_sessions",
        "registration_sessions",
        "registration_links",
        "device_grants",
    ] {
        transaction.execute(&format!("DELETE FROM {table}"), [])?;
    }
    transaction.execute(
        "INSERT INTO audit_log (id, at, actor, action, target) VALUES (?1, ?2, ?3, ?4, ?5)",
        rusqlite::params![
            Uuid::now_v7().as_bytes(),
            time::now(),
            "bastion db restore",
            AuditAction::DatabaseRestore.as_str(),
            name,
        ],
    )?;
    transaction.commit()?;
    Ok(review)
}

#[cfg(test)]
#[path = "backup_tests.rs"]
mod tests;

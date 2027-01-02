//! SQLite persistence layer.
//!
//! [`Database`] owns the connection pool. Toasty is confined to this module:
//! `entities` defines the schema, and repositories (added alongside the
//! managers that use them) convert between rows and the domain models in
//! [`crate::models`].

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use toasty_core::driver::operation::TransactionMode;

use crate::clock::Clock;
use crate::error::{Error, Result};

pub mod backup;
mod entities;
pub use entities::{COOKIE_KEY, JWT_PRIVATE_KEY};
pub mod repos;
/// Reading the scopes the database holds.
pub mod scope;
pub mod time;

#[cfg(any(test, feature = "testing"))]
pub mod testing;
#[cfg(test)]
mod tests;

/// Database configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatabaseConfig {
    /// Path of the SQLite database file. Created if it does not exist.
    pub path: PathBuf,

    /// Snapshots of the database in object storage. Without it there are none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<backup::BackupConfig>,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from("bastion.db"),
            backup: None,
        }
    }
}

/// Schema migrations, compiled into the binary from `toasty/`.
///
/// Regenerate after changing [`entities`] with `bastion db migration generate`
/// (build with `--features migration-tools`).
static MIGRATIONS: toasty::migration::MigrationSet = toasty::embed_migrations!("toasty");

/// Outcome of [`Database::migrate`].
pub use toasty::migration::MigrationReport;

/// Handle to Bastion's database. Cheap to clone; clones share one pool.
#[derive(Clone)]
pub struct Database {
    db: toasty::Db,
    clock: Clock,
}

impl fmt::Debug for Database {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Database").finish_non_exhaustive()
    }
}

impl Database {
    /// Open the database file named by `config`, creating it (and its parent
    /// directory) if needed. Does not apply migrations; see [`Database::migrate`].
    pub async fn connect(config: &DatabaseConfig) -> Result<Self> {
        if let Some(parent) = config.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            tokio::fs::create_dir_all(parent).await.map_err(|error| {
                Error::config(format!(
                    "Failed to create database directory {}: {error}",
                    parent.display()
                ))
            })?;
        }

        let driver = toasty_driver_sqlite::Sqlite::open(&config.path);
        let database = Self::build(driver).await?;
        database.enable_wal().await?;

        tracing::info!(path = %config.path.display(), "Opened database");
        Ok(database)
    }

    /// A private, empty in-memory database for tests.
    ///
    /// In-memory SQLite is limited to a single connection, so concurrent work
    /// serializes and a transaction holds the whole pool. Tests that need real
    /// concurrency should use a file in a temporary directory and a
    /// `#[tokio::test(flavor = "multi_thread")]` runtime: the Toasty SQLite
    /// driver makes blocking calls on the async task, so a connection waiting
    /// on a lock stalls a single-threaded runtime and the lock holder never
    /// finishes.
    #[cfg(any(test, feature = "testing"))]
    pub async fn in_memory() -> Result<Self> {
        Self::build(toasty_driver_sqlite::Sqlite::in_memory()).await
    }

    async fn build(driver: toasty_driver_sqlite::Sqlite) -> Result<Self> {
        let db = toasty::Db::builder()
            .models(toasty::models!(crate::*))
            .build(driver)
            .await?;
        Ok(Self {
            db,
            clock: Clock::new(),
        })
    }

    /// The clock which decides what has expired. Clones of the database share it.
    pub fn clock(&self) -> &Clock {
        &self.clock
    }

    /// Apply any pending schema migrations. Safe to call on every startup.
    pub async fn migrate(&self) -> Result<MigrationReport> {
        let report = MIGRATIONS.apply(&self.db).await?;
        tracing::info!(
            applied = report.applied(),
            skipped = report.skipped(),
            "Database migrations complete"
        );
        Ok(report)
    }

    /// Run Toasty's migration commands (`generate`, `snapshot`, `drop` and `reset`) with `args`.
    /// Toasty reads `Toasty.toml` from the current directory.
    #[cfg(feature = "migration-tools")]
    pub async fn migration_tool(&self, args: Vec<String>) -> Result<()> {
        let config =
            toasty_cli::Config::load().map_err(|error| Error::config(format!("{error:#}")))?;
        toasty_cli::ToastyCli::with_config(self.handle(), config)
            .parse_from(
                ["toasty".to_string(), "migration".to_string()]
                    .into_iter()
                    .chain(args),
            )
            .await
            .map_err(|error| Error::internal(format!("{error:#}")))
    }

    /// Switch the database file to write-ahead logging.
    ///
    /// WAL lets readers proceed during a write. The mode is stored in the
    /// database file, so setting it once covers every later connection (the
    /// Toasty SQLite driver offers no per-connection pragma hook).
    async fn enable_wal(&self) -> Result<()> {
        let mut db = self.handle();
        toasty::sql::query("PRAGMA journal_mode = WAL")
            .exec(&mut db)
            .await?;
        Ok(())
    }

    /// Begin a transaction that takes SQLite's write lock immediately.
    ///
    /// Use this for any read-then-write sequence. A default (deferred)
    /// transaction acquires the write lock at its first write, so two racing
    /// transactions can both read the same state and then fail with
    /// `SQLITE_BUSY` or, worse, both succeed on stale reads. Taking the lock up
    /// front serializes them; the second waits (up to the busy timeout) and
    /// sees the first's result.
    ///
    /// The transaction borrows `db`, which should be a handle from
    /// [`Database::handle`]. Dropping it without committing rolls back.
    pub(crate) async fn write_transaction(db: &mut toasty::Db) -> Result<toasty::Transaction<'_>> {
        Ok(db
            .transaction_builder()
            .mode(TransactionMode::Immediate)
            .begin()
            .await?)
    }

    /// A clone of the underlying Toasty handle. Every Toasty operation takes
    /// `&mut Db`, so repositories clone one per call; clones share the pool.
    pub(crate) fn handle(&self) -> toasty::Db {
        self.db.clone()
    }
}

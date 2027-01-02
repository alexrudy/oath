use std::path::Path;

use rusqlite::Connection;
use storage::StorageConfig;

use super::*;
use crate::db::Database;
use crate::passwords::Password;
use crate::passwords::{GenerateSecret as _, HashSecret as _};

fn config(directory: &Path, database: &str) -> DatabaseConfig {
    std::fs::create_dir_all(directory.join("bucket")).expect("make the bucket");
    DatabaseConfig {
        path: directory.join(database),
        backup: Some(BackupConfig {
            storage: StorageConfig::Local {
                path: directory.to_str().expect("UTF-8").into(),
            },
            bucket: "bucket".into(),
            prefix: default_prefix(),
            interval: default_interval(),
            keep_for: default_keep_for(),
            keep_at_least: default_keep_at_least(),
        }),
    }
}

async fn migrated(config: &DatabaseConfig) -> Database {
    let database = Database::connect(config).await.expect("open");
    database.migrate().await.expect("migrate");
    database
}

fn insert_account(connection: &Connection, email: &str) {
    connection
        .execute(
            "INSERT INTO accounts (id, email, status, admin, created_at) \
             VALUES (?1, ?2, 'active', 1, 0)",
            rusqlite::params![Uuid::now_v7().as_bytes(), email],
        )
        .expect("insert");
}

fn count(connection: &Connection, table: &str) -> i64 {
    connection
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .expect("count")
}

#[tokio::test]
async fn a_restored_database_keeps_accounts_and_drops_what_was_issued() {
    let directory = tempfile::tempdir().expect("directory");
    let config_a = config(directory.path(), "a.db");
    let database = migrated(&config_a).await;
    let hash = Password::generate().hash().await.expect("hash");
    let connection = Connection::open(&config_a.path).expect("open");
    insert_account(&connection, "a@example.com");
    connection
        .execute(
            "UPDATE accounts SET password = ?1",
            [hash.as_phc().to_string()],
        )
        .expect("set password");
    connection
        .execute(
            "INSERT INTO registration_links (token, registration, used, created_at, expires_at) \
             VALUES (x'00', '{}', 0, 0, 0)",
            [],
        )
        .expect("insert link");

    let name = Backups::open(&config_a)
        .await
        .expect("open backups")
        .expect("configured")
        .create()
        .await
        .expect("back up");

    let config_b = config(directory.path(), "b.db");
    let backups = Backups::open(&config_b)
        .await
        .expect("open backups")
        .expect("configured");
    assert_eq!(
        backups.list().await.expect("list"),
        std::slice::from_ref(&name)
    );
    let review = backups.restore(&name).await.expect("restore");
    assert_eq!(review, ["account a@example.com active administrator"]);

    let restored = Connection::open(&config_b.path).expect("open restored");
    assert_eq!(count(&restored, "accounts"), 1);
    assert_eq!(count(&restored, "registration_links"), 0);

    // The server can use it, and reads the entry which records the restore.
    let restored = migrated(&config_b).await;
    let events = restored.audit().recent(10).await.expect("audit log");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, "database.restore");
    assert_eq!(events[0].target, name);

    assert!(backups.restore(&name).await.is_err(), "never overwrites");
    drop(database);
}

#[tokio::test]
async fn a_snapshot_from_a_newer_version_is_refused() {
    let directory = tempfile::tempdir().expect("directory");
    let config_a = config(directory.path(), "a.db");
    let _database = migrated(&config_a).await;
    Connection::open(&config_a.path)
        .expect("open")
        .execute(
            "INSERT INTO __toasty_migrations (id, name, applied_at) VALUES (1, 'new', '')",
            [],
        )
        .expect("insert");
    let backups = Backups::open(&config_a).await.expect("open").expect("set");
    let name = backups.create().await.expect("back up");

    let config_b = config(directory.path(), "b.db");
    let backups = Backups::open(&config_b).await.expect("open").expect("set");
    let error = backups.restore(&name).await.expect_err("refused");

    assert!(error.to_string().contains("newer version"), "{error}");
    assert!(!config_b.path.exists());
}

#[tokio::test]
async fn the_marker_changes_with_what_cannot_be_made_again() {
    let directory = tempfile::tempdir().expect("directory");
    let config = config(directory.path(), "a.db");
    let _database = migrated(&config).await;
    let connection = Connection::open(&config.path).expect("open");
    assert_eq!(marker(&connection).expect("marker"), None, "no accounts");

    insert_account(&connection, "a@example.com");
    let first = marker(&connection).expect("marker");
    assert!(first.is_some());
    assert_eq!(marker(&connection).expect("marker"), first);

    connection
        .execute("UPDATE accounts SET display_name = 'A'", [])
        .expect("rename");
    assert_ne!(marker(&connection).expect("marker"), first);
}

#[tokio::test]
async fn entries_from_services_change_the_marker_once_an_hour() {
    let directory = tempfile::tempdir().expect("directory");
    let config = config(directory.path(), "a.db");
    let _database = migrated(&config).await;
    let connection = Connection::open(&config.path).expect("open");
    insert_account(&connection, "a@example.com");
    let marker = |now| marker_at(&connection, now).expect("marker");
    let insert = |client: Option<&str>, received: Option<i64>| {
        connection
            .execute(
                "INSERT INTO audit_log (id, at, actor, action, target, client_id, entry_id, received_at) \
                 VALUES (?1, 0, 'a', 'b', 'c', ?2, ?1, ?3)",
                rusqlite::params![Uuid::now_v7().as_bytes(), client, received],
            )
            .expect("insert");
    };
    let hour = 500_000 * HOUR_MS;
    let next = hour + HOUR_MS;

    let quiet = marker(hour);
    insert(Some("app"), Some(hour));
    insert(Some("app"), Some(next - 1));
    assert_eq!(marker(next - 1), quiet, "the hour is not over");

    let counted = marker(next);
    assert_ne!(counted, quiet, "the hour is over");
    insert(Some("app"), Some(next));
    assert_eq!(marker(next + 1), counted);
    assert_ne!(marker(next + HOUR_MS), counted);

    insert(None, None);
    assert_ne!(marker(next + 1), counted, "Bastion's own count at once");
}

//! Tests for the database foundation: migrations, the entity schema, and the
//! Toasty behaviors the repositories will rely on.

use crate::models::{AccountId, AuthenticationState};
use crate::passwords::{GenerateSecret as _, HashSecret as _};
use toasty_core::driver::operation::TransactionMode;
use uuid::Uuid;
use webauthn_rs::prelude::{Passkey, PasskeyRegistration};

use super::entities::*;
use super::testing::{passkey, webauthn};
use super::{Database, time};
use crate::models::registration::RegistrationMode;
use crate::passwords::{Password, PasswordHash};

async fn migrated() -> Database {
    let database = Database::in_memory().await.expect("open database");
    database.migrate().await.expect("migrate");
    database
}

#[allow(dead_code)]
fn account(email: &str) -> AccountRow {
    AccountRow {
        id: Uuid::now_v7(),
        email: email.to_string(),
        status: "active".to_string(),
        admin: false,
        display_name: None,
        password: None,
        created_at: time::now(),
        passkeys: Default::default(),
        authorizations: Default::default(),
        tailscale_identities: Default::default(),
    }
}

async fn insert_account(db: &mut dyn toasty::Executor, email: &str) -> toasty::Result<AccountRow> {
    toasty::create!(AccountRow {
        id: Uuid::now_v7(),
        email: email,
        status: "active",
        admin: false,
        created_at: time::now(),
    })
    .exec(db)
    .await
}

fn credential_id(passkey: &Passkey) -> String {
    PasskeyRow::credential_key(passkey.cred_id())
}

#[tokio::test]
async fn migrations_apply_once() {
    let database = Database::in_memory().await.unwrap();

    let first = database.migrate().await.unwrap();
    assert!(first.applied() > 0);
    assert_eq!(first.skipped(), 0);

    let second = database.migrate().await.unwrap();
    assert_eq!(second.applied(), 0);
    assert_eq!(second.skipped(), first.applied());
}

/// Guards against changing an entity without regenerating the migration:
/// selecting every column of every table fails if the SQL and models disagree.
#[tokio::test]
async fn migrated_schema_matches_every_entity() {
    let database = migrated().await;
    let mut db = database.handle();

    AccountRow::all().exec(&mut db).await.unwrap();
    PasskeyRow::all().exec(&mut db).await.unwrap();
    OAuthClientRow::all().exec(&mut db).await.unwrap();
    AuthorizationRow::all().exec(&mut db).await.unwrap();
    AuthorizationGrantRow::all().exec(&mut db).await.unwrap();
    RegistrationLinkRow::all().exec(&mut db).await.unwrap();
    AuthSessionRow::all().exec(&mut db).await.unwrap();
    RegistrationSessionRow::all().exec(&mut db).await.unwrap();
    TokenRow::all().exec(&mut db).await.unwrap();
    SigningKeyRow::all().exec(&mut db).await.unwrap();
    MailOutboxRow::all().exec(&mut db).await.unwrap();
}

#[tokio::test]
async fn account_email_is_unique() {
    let database = migrated().await;
    let mut db = database.handle();

    insert_account(&mut db, "alice@example.com").await.unwrap();
    let duplicate = insert_account(&mut db, "alice@example.com").await;
    assert!(duplicate.is_err(), "duplicate email must be rejected");

    let found = AccountRow::get_by_email(&mut db, "alice@example.com")
        .await
        .unwrap();
    assert_eq!(found.email, "alice@example.com");
}

#[tokio::test]
async fn missing_record_is_reported_as_not_found() {
    let database = migrated().await;
    let mut db = database.handle();

    let error = AccountRow::get_by_email(&mut db, "nobody@example.com")
        .await
        .unwrap_err();
    assert!(error.is_record_not_found(), "{error}");

    let none = AccountRow::filter_by_email("nobody@example.com")
        .first()
        .exec(&mut db)
        .await
        .unwrap();
    assert!(none.is_none());
}

#[tokio::test]
async fn password_hash_is_stored_as_a_bare_phc_string() {
    let database = migrated().await;
    let mut db = database.handle();

    let hash = Password::from("correct horse".to_string())
        .hash()
        .await
        .unwrap();
    let id = Uuid::now_v7();

    toasty::create!(AccountRow {
        id: id,
        email: "alice@example.com",
        status: "active",
        admin: false,
        created_at: time::now(),
        password: hash.as_phc(),
    })
    .exec(&mut db)
    .await
    .unwrap();

    let loaded = AccountRow::get_by_id(&mut db, &id).await.unwrap();
    let stored = loaded.password.expect("password stored");
    assert_eq!(stored, hash.as_phc());

    let restored = PasswordHash::from_phc(stored).unwrap();
    assert!(restored.verify_str("correct horse").await.is_ok());
    assert!(restored.verify_str("wrong").await.is_err());

    // The column itself holds the PHC string, with no JSON quoting around it.
    let rows = toasty::sql::query("SELECT password FROM accounts")
        .column_types([toasty::stmt::Type::String])
        .exec(&mut db)
        .await
        .unwrap();
    let raw = format!("{rows:?}");
    assert!(raw.contains("$argon2"), "{raw}");
    assert!(
        !raw.contains("\\\"$argon2"),
        "hash must not be JSON-quoted: {raw}"
    );
}

#[tokio::test]
async fn accounts_and_clients_without_secrets_store_null() {
    let database = migrated().await;
    let mut db = database.handle();

    let created = insert_account(&mut db, "alice@example.com").await.unwrap();
    assert_eq!(created.password, None);

    toasty::create!(OAuthClientRow {
        client_id: "public-app",
        domain: "app.example.com",
        name: "Public",
        created_at: time::now(),
        service_scopes: "",
        resources: "",
        capabilities: "",
        redirect_uris: "",
        registered_via: "admin",
        namespace: "",
    })
    .exec(&mut db)
    .await
    .unwrap();

    let hash = Password::generate().hash().await.unwrap();
    toasty::create!(OAuthClientRow {
        client_id: "confidential-app",
        domain: "app.example.com",
        name: "Confidential",
        client_secret: hash.as_phc(),
        created_at: time::now(),
        service_scopes: "",
        resources: "",
        capabilities: "",
        redirect_uris: "",
        registered_via: "admin",
        namespace: "",
    })
    .exec(&mut db)
    .await
    .unwrap();

    let public = OAuthClientRow::get_by_client_id(&mut db, "public-app")
        .await
        .unwrap();
    assert_eq!(public.client_secret, None);

    let confidential = OAuthClientRow::get_by_client_id(&mut db, "confidential-app")
        .await
        .unwrap();
    assert_eq!(confidential.client_secret.as_deref(), Some(hash.as_phc()));
}

#[tokio::test]
async fn passkeys_load_with_their_account() {
    let database = migrated().await;
    let mut db = database.handle();

    let account = insert_account(&mut db, "alice@example.com").await.unwrap();
    let first = passkey(b"credential-one");
    let second = passkey(b"credential-two");

    for (name, key) in [("laptop", &first), ("phone", &second)] {
        toasty::create!(PasskeyRow {
            credential_id: credential_id(key),
            account_id: account.id,
            name: name,
            passkey: key.clone(),
            created_at: time::now(),
        })
        .exec(&mut db)
        .await
        .unwrap();
    }

    let loaded = AccountRow::filter_by_email("alice@example.com")
        .include(AccountRow::fields().passkeys())
        .get(&mut db)
        .await
        .unwrap();

    let rows = loaded.passkeys.get();
    assert_eq!(rows.len(), 2);

    let stored = rows
        .iter()
        .find(|row| row.name == "laptop")
        .expect("laptop passkey");
    assert_eq!(
        serde_json::to_value(&*stored.passkey).unwrap(),
        serde_json::to_value(&first).unwrap(),
        "passkey must round-trip losslessly through its JSON column"
    );
}

#[tokio::test]
async fn credential_ids_are_unique_across_accounts() {
    let database = migrated().await;
    let mut db = database.handle();

    let alice = insert_account(&mut db, "alice@example.com").await.unwrap();
    let bob = insert_account(&mut db, "bob@example.com").await.unwrap();
    let key = passkey(b"shared");

    toasty::create!(PasskeyRow {
        credential_id: credential_id(&key),
        account_id: alice.id,
        name: "mine",
        passkey: key.clone(),
        created_at: time::now(),
    })
    .exec(&mut db)
    .await
    .unwrap();

    let stolen = toasty::create!(PasskeyRow {
        credential_id: credential_id(&key),
        account_id: bob.id,
        name: "not mine",
        passkey: key,
        created_at: time::now(),
    })
    .exec(&mut db)
    .await;
    assert!(stolen.is_err());
}

/// Toasty cascades deletes through `has_many`, so removing an account also
/// removes its passkeys and authorizations without repository cleanup code.
/// Other accounts' rows are untouched.
#[tokio::test]
async fn deleting_an_account_removes_its_children_only() {
    let database = migrated().await;
    let mut db = database.handle();

    let alice = insert_account(&mut db, "alice@example.com").await.unwrap();
    let bob = insert_account(&mut db, "bob@example.com").await.unwrap();

    for (owner, id) in [(&alice, b"alice-key"), (&bob, b"bobs-key-")] {
        let key = passkey(id);
        toasty::create!(PasskeyRow {
            credential_id: credential_id(&key),
            account_id: owner.id,
            name: "laptop",
            passkey: key,
            created_at: time::now(),
        })
        .exec(&mut db)
        .await
        .unwrap();

        toasty::create!(AuthorizationRow {
            id: Uuid::now_v7(),
            account_id: owner.id,
            client_id: "app",
            scopes: vec!["openid".to_string()],
            granted_at: 0,
            last_used: 0,
        })
        .exec(&mut db)
        .await
        .unwrap();
    }

    alice.delete().exec(&mut db).await.unwrap();

    let passkeys = PasskeyRow::all().exec(&mut db).await.unwrap();
    assert_eq!(passkeys.len(), 1);
    assert_eq!(passkeys[0].account_id, bob.id);

    let authorizations = AuthorizationRow::all().exec(&mut db).await.unwrap();
    assert_eq!(authorizations.len(), 1);
    assert_eq!(authorizations[0].account_id, bob.id);
}

#[tokio::test]
async fn authorization_is_unique_per_account_and_client() {
    let database = migrated().await;
    let mut db = database.handle();
    let account = insert_account(&mut db, "alice@example.com").await.unwrap();
    let now = time::now();

    let create = |id: Uuid| {
        toasty::create!(AuthorizationRow {
            id: id,
            account_id: account.id,
            client_id: "app",
            scopes: vec!["openid".to_string()],
            granted_at: now,
            last_used: now,
        })
    };

    create(Uuid::now_v7()).exec(&mut db).await.unwrap();
    assert!(create(Uuid::now_v7()).exec(&mut db).await.is_err());
}

#[tokio::test]
async fn authorization_upsert_keeps_identity() {
    let database = migrated().await;
    let mut db = database.handle();
    let account = insert_account(&mut db, "alice@example.com").await.unwrap();

    let id = Uuid::now_v7();
    let upsert = |last_used: i64| {
        AuthorizationRow::upsert_by_account_id_and_client_id(account.id, "app")
            .on_create(|row| {
                row.id(id)
                    .scopes(vec!["openid".to_string()])
                    .granted_at(1_000)
                    .last_used(last_used)
            })
            .on_update(|row| row.last_used(last_used))
    };

    let created = upsert(1_000).exec(&mut db).await.unwrap();
    assert_eq!(created.id, id);

    let touched = upsert(2_000).exec(&mut db).await.unwrap();
    assert_eq!(touched.id, id, "an upsert must not replace the row's id");
    assert_eq!(touched.granted_at, 1_000, "granted_at is create-only");
    assert_eq!(touched.last_used, 2_000);

    let all = AuthorizationRow::all().exec(&mut db).await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].scopes, vec!["openid".to_string()]);
}

#[tokio::test]
async fn authorizations_are_scoped_to_their_account() {
    let database = migrated().await;
    let mut db = database.handle();
    let alice = insert_account(&mut db, "alice@example.com").await.unwrap();
    let bob = insert_account(&mut db, "bob@example.com").await.unwrap();

    for (owner, client) in [(&alice, "one"), (&alice, "two"), (&bob, "one")] {
        toasty::create!(AuthorizationRow {
            id: Uuid::now_v7(),
            account_id: owner.id,
            client_id: client,
            scopes: vec!["openid".to_string()],
            granted_at: 0,
            last_used: 0,
        })
        .exec(&mut db)
        .await
        .unwrap();
    }

    let alices = AuthorizationRow::filter_by_account_id(alice.id)
        .exec(&mut db)
        .await
        .unwrap();
    assert_eq!(alices.len(), 2);

    let by_client = AuthorizationRow::filter_by_client_id("one")
        .exec(&mut db)
        .await
        .unwrap();
    assert_eq!(by_client.len(), 2);
}

#[tokio::test]
async fn expired_rows_are_deleted_by_one_filtered_statement() {
    let database = migrated().await;
    let mut db = database.handle();
    let now = time::now();

    for (code, expires_at) in [
        ("old", now - 1_000),
        ("older", now - 5_000),
        ("live", now + 60_000),
    ] {
        toasty::create!(AuthorizationGrantRow {
            code: code,
            account_id: Uuid::now_v7(),
            client_id: "app",
            redirect_uri: "https://app.example.com/callback",
            created_at: now - 10_000,
            expires_at: expires_at,
        })
        .exec(&mut db)
        .await
        .unwrap();
    }

    AuthorizationGrantRow::filter(AuthorizationGrantRow::fields().expires_at().lt(now))
        .delete()
        .exec(&mut db)
        .await
        .unwrap();

    let remaining = AuthorizationGrantRow::all().exec(&mut db).await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].code, "live");
    assert_eq!(remaining[0].scope, None);
    assert_eq!(remaining[0].code_challenge, None);
}

#[tokio::test]
async fn registration_link_mode_round_trips() {
    let database = migrated().await;
    let mut db = database.handle();

    let hash = Password::from("temporary".to_string())
        .hash()
        .await
        .unwrap();
    let mode = RegistrationMode::NewAccount {
        account: AccountId::generate(),
        email: "alice@example.com".to_string(),
        code_hash: Some(hash),
        admin: false,
    };
    let token = Uuid::new_v4();

    toasty::create!(RegistrationLinkRow {
        token: token,
        registration: mode.clone(),
        used: false,
        created_at: 0,
        expires_at: 1,
    })
    .exec(&mut db)
    .await
    .unwrap();

    let loaded = RegistrationLinkRow::get_by_token(&mut db, &token)
        .await
        .unwrap();
    assert!(!loaded.used);
    assert_eq!(
        serde_json::to_value(&*loaded.registration).unwrap(),
        serde_json::to_value(&mode).unwrap()
    );
}

#[tokio::test]
async fn ceremony_state_round_trips() {
    let database = migrated().await;
    let mut db = database.handle();
    let webauthn = webauthn();

    let (_, registration) = webauthn
        .start_passkey_registration(Uuid::now_v7(), "alice@example.com", "alice", None)
        .unwrap();
    let (_, authentication) = webauthn
        .start_passkey_authentication(&[passkey(b"credential")])
        .unwrap();

    let token = Uuid::new_v4();
    toasty::create!(RegistrationSessionRow {
        token: token,
        session_id: Uuid::now_v7(),
        account_id: Uuid::now_v7(),
        passkey_name: "laptop",
        state: registration.clone(),
        created_at: 0,
        expires_at: 1,
    })
    .exec(&mut db)
    .await
    .unwrap();

    let session_id = Uuid::now_v7();
    toasty::create!(AuthSessionRow {
        id: session_id,
        account_id: Uuid::now_v7(),
        return_to: "/account",
        state: AuthenticationState::Account(authentication.clone()),
        created_at: 0,
        expires_at: 1,
    })
    .exec(&mut db)
    .await
    .unwrap();

    let loaded: RegistrationSessionRow = RegistrationSessionRow::get_by_token(&mut db, &token)
        .await
        .unwrap();
    assert_eq!(loaded.return_to, None);
    let state: &PasskeyRegistration = &loaded.state;
    assert_eq!(
        serde_json::to_value(state).unwrap(),
        serde_json::to_value(&registration).unwrap()
    );

    let loaded = AuthSessionRow::get_by_id(&mut db, &session_id)
        .await
        .unwrap();
    assert_eq!(loaded.return_to.as_deref(), Some("/account"));
    let AuthenticationState::Account(state) = &*loaded.state else {
        panic!("expected an account ceremony");
    };
    assert_eq!(
        serde_json::to_value(state).unwrap(),
        serde_json::to_value(&authentication).unwrap()
    );
}

#[tokio::test]
async fn signing_keys_upsert_by_name() {
    let database = migrated().await;
    let mut db = database.handle();

    SigningKeyRow::upsert_by_name(JWT_PRIVATE_KEY)
        .pem("first")
        .kid(Uuid::new_v4())
        .created_at(1)
        .exec(&mut db)
        .await
        .unwrap();
    SigningKeyRow::upsert_by_name(JWT_PRIVATE_KEY)
        .pem("second")
        .kid(Uuid::new_v4())
        .created_at(2)
        .exec(&mut db)
        .await
        .unwrap();

    let key = SigningKeyRow::get_by_name(&mut db, JWT_PRIVATE_KEY)
        .await
        .unwrap();
    assert_eq!(key.pem, "second");
    assert_eq!(SigningKeyRow::all().exec(&mut db).await.unwrap().len(), 1);
}

#[tokio::test]
async fn transactions_commit_and_roll_back() {
    let database = migrated().await;
    let mut db = database.handle();

    {
        let mut tx = db
            .transaction_builder()
            .mode(TransactionMode::Immediate)
            .begin()
            .await
            .unwrap();
        insert_account(&mut tx, "committed@example.com")
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    {
        let mut tx = db.transaction().await.unwrap();
        insert_account(&mut tx, "abandoned@example.com")
            .await
            .unwrap();
        // Dropped without commit: rolled back.
    }

    let emails: Vec<String> = AccountRow::all()
        .select(AccountRow::fields().email())
        .exec(&mut db)
        .await
        .unwrap();
    assert_eq!(emails, vec!["committed@example.com".to_string()]);
}

/// A single-use code must be consumable exactly once even when two requests
/// race. This is the property the grant repository will rely on.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn racing_deletes_in_immediate_transactions_consume_once() {
    let directory = tempfile::tempdir().unwrap();
    let config = crate::db::DatabaseConfig {
        path: directory.path().join("nested").join("bastion.db"),
    };
    let database = Database::connect(&config).await.unwrap();
    database.migrate().await.unwrap();

    let mut db = database.handle();
    toasty::create!(AuthorizationGrantRow {
        code: "single-use",
        account_id: Uuid::now_v7(),
        client_id: "app",
        redirect_uri: "https://app.example.com/callback",
        created_at: 0,
        expires_at: i64::MAX,
    })
    .exec(&mut db)
    .await
    .unwrap();

    async fn consume(database: Database) -> bool {
        let mut db = database.handle();
        let mut tx = db
            .transaction_builder()
            .mode(TransactionMode::Immediate)
            .begin()
            .await
            .unwrap();

        let Some(grant) = AuthorizationGrantRow::filter_by_code("single-use")
            .first()
            .exec(&mut tx)
            .await
            .unwrap()
        else {
            return false;
        };
        grant.delete().exec(&mut tx).await.unwrap();
        tx.commit().await.unwrap();
        true
    }

    let (a, b, c) = tokio::join!(
        consume(database.clone()),
        consume(database.clone()),
        consume(database.clone())
    );
    assert_eq!(
        [a, b, c].into_iter().filter(|consumed| *consumed).count(),
        1,
        "exactly one racing request may consume the code"
    );
}

#[tokio::test]
async fn file_database_uses_write_ahead_logging_and_creates_parent_directories() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory
        .path()
        .join("deeply")
        .join("nested")
        .join("bastion.db");
    let config = crate::db::DatabaseConfig { path: path.clone() };

    let database = Database::connect(&config).await.unwrap();
    assert!(path.exists());

    let mut db = database.handle();
    let rows = toasty::sql::query("PRAGMA journal_mode")
        .exec(&mut db)
        .await
        .unwrap();
    assert!(
        format!("{rows:?}").to_lowercase().contains("wal"),
        "journal mode should be wal, got {rows:?}"
    );
}

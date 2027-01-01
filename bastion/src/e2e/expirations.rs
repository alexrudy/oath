//! End-to-end tests for the administrator's expirations page.

use std::time::Duration;

use axum::http::StatusCode;

use super::support::TestApp;
use crate::auth::api_tokens::{self, NewApiToken};
use crate::auth::registrar;
use crate::config::{ApiTokensConfig, ClientTokensConfig};
use crate::models::{AccountId, ApiTokenInfo, ClientTokenInfo, Operations, Registrar, RegistrarId};
use crate::oauth::client_tokens::{self, NewClientToken};
use crate::testing::TestApp as Inner;

const PASSWORD: &str = "pw-12345678";
const DAY: Duration = Duration::from_hours(24);

async fn spawn(tokens_enabled: bool) -> (TestApp, AccountId) {
    let app = TestApp::from_builder(Inner::builder().configure(|config| {
        config.api_tokens.enabled = tokens_enabled;
        config.client_tokens.enabled = tokens_enabled;
    }))
    .await;
    let admin = app.seed_account("admin@example.com", PASSWORD, true).await;
    app.login("admin@example.com", PASSWORD).await;
    (app, admin.id)
}

async fn token(app: &TestApp, account: AccountId, name: &str, days: u32) -> ApiTokenInfo {
    let config = ApiTokensConfig {
        enabled: true,
        ..app.state.config.api_tokens.clone()
    };
    let new = NewApiToken {
        account,
        name: name.into(),
        scope: "bastion:admin:clients:read".parse().unwrap(),
        ttl: Some(DAY * days),
    };
    api_tokens::issue(&config, &app.state.db, new)
        .await
        .unwrap()
        .0
}

async fn client(app: &TestApp, id: &str, name: &str) {
    app.register_client(id, &format!("{id}.example.com"), name, false)
        .await;
}

async fn client_token(
    app: &TestApp,
    account: AccountId,
    client: &str,
    name: &str,
    days: u32,
) -> ClientTokenInfo {
    let config = ClientTokensConfig {
        enabled: true,
        ..app.state.config.client_tokens.clone()
    };
    let new = NewClientToken {
        client: client.into(),
        created_by: account,
        name: name.into(),
        scope: "read".parse().unwrap(),
        grants: Vec::new(),
        ttl: Some(DAY * days),
    };
    client_tokens::issue(&config, &app.state.db, new)
        .await
        .unwrap()
        .0
}

async fn make_registrar(app: &TestApp, name: &str, days: Option<u32>) -> Registrar {
    let now = app.state.db.clock().now();
    let registrar = Registrar {
        id: RegistrarId::generate(),
        name: name.into(),
        namespaces: name.parse().unwrap(),
        ceiling: Default::default(),
        namespace_ceilings: Default::default(),
        operations: Operations::new([]),
        created_at: now,
        expires_at: days.map(|days| now + DAY * days),
        revoked_at: None,
    };
    assert!(app.state.db.registrars().create(&registrar).await.unwrap());
    registrar
}

async fn credential(app: &TestApp, registrar: &Registrar, name: &str, days: Option<u32>) {
    registrar::issue(&app.state.db, registrar, name, days.map(|days| DAY * days))
        .await
        .unwrap();
}

async fn page(app: &TestApp) -> String {
    let page = app.server.get("/expirations").await;
    assert_eq!(page.status_code(), StatusCode::OK);
    page.text()
}

#[tokio::test]
async fn what_will_expire_is_listed_soonest_first() {
    let (app, admin) = spawn(true).await;
    token(&app, admin, "later-token", 60).await;
    token(&app, admin, "first-token", 3).await;
    let host = make_registrar(&app, "ending-host", Some(40)).await;
    credential(&app, &host, "second-credential", Some(10)).await;
    credential(&app, &host, "endless-credential", None).await;
    make_registrar(&app, "endless-host", None).await;
    client(&app, "registry", "Package Registry").await;
    client_token(&app, admin, "registry", "nightly-mirror", 20).await;

    let html = page(&app).await;
    let position = |text: &str| html.find(text).unwrap_or_else(|| panic!("{text}: {html}"));
    let order = [
        position(">first-token<"),
        position(">second-credential<"),
        position(">nightly-mirror<"),
        // The link, because the credential's row names the registrar too.
        position(">ending-host</a>"),
        position(">later-token<"),
    ];
    assert!(order.is_sorted(), "{order:?}: {html}");
    // The template escapes the slashes of a link, so look for what follows them.
    assert!(html.contains(&format!("{admin}#api-tokens")), "{html}");
    assert!(html.contains(&format!("{}#credentials", host.id)), "{html}");
    assert!(html.contains("registry&#x2f;\">nightly-mirror"), "{html}");
    assert!(html.contains("Package Registry"), "{html}");
    assert!(!html.contains("endless"), "{html}");
}

#[tokio::test]
async fn what_no_longer_works_is_not_listed() {
    let (app, admin) = spawn(true).await;
    let db = &app.state.db;
    token(&app, admin, "expired-token", 1).await;
    let revoked = token(&app, admin, "revoked-token", 20).await;
    db.api_tokens().revoke(revoked.id).await.unwrap();

    client(&app, "registry", "Registry").await;
    client_token(&app, admin, "registry", "expired-client-token", 1).await;
    let revoked = client_token(&app, admin, "registry", "revoked-client-token", 20).await;
    db.client_tokens().revoke(revoked.id, None).await.unwrap();

    // A disabled client's tokens do not work until it is enabled again.
    client(&app, "disabled", "Disabled").await;
    client_token(&app, admin, "disabled", "disabled-client-token", 20).await;
    let mut disabled = db.clients().get("disabled").await.unwrap().unwrap();
    disabled.disabled_at = Some(db.clock().now());
    db.clients().save(&disabled).await.unwrap();

    // The credentials outlive the registrar, and stop working with it.
    let ended = make_registrar(&app, "ended-host", Some(1)).await;
    credential(&app, &ended, "orphan-credential", Some(20)).await;
    let host = make_registrar(&app, "host", None).await;
    credential(&app, &host, "expired-credential", Some(1)).await;
    credential(&app, &host, "revoked-credential", Some(20)).await;
    for held in db.registrars().credentials(host.id).await.unwrap() {
        if held.name == "revoked-credential" {
            db.registrars().revoke_credential(held.id).await.unwrap();
        }
    }

    // Sign in again, in case the session ended too.
    db.clock().advance(DAY + Duration::from_secs(1));
    app.login("admin@example.com", PASSWORD).await;

    let html = page(&app).await;
    assert!(html.contains("Nothing is due to expire"), "{html}");
}

#[tokio::test]
async fn tokens_are_not_listed_while_they_are_turned_off() {
    let (app, admin) = spawn(false).await;
    token(&app, admin, "idle-token", 3).await;
    client(&app, "registry", "Registry").await;
    client_token(&app, admin, "registry", "idle-client-token", 3).await;

    let html = page(&app).await;
    assert!(!html.contains("idle-"), "{html}");
}

#[tokio::test]
async fn the_expirations_page_is_for_administrators() {
    let app = TestApp::spawn().await;
    app.seed_account("user@example.com", PASSWORD, false).await;
    app.login("user@example.com", PASSWORD).await;

    let page = app.server.get("/expirations").await;
    assert_eq!(page.status_code(), StatusCode::FORBIDDEN);
}

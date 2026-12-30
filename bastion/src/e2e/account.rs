//! End-to-end tests for the account management page and its HTMX endpoints.

use axum::http::StatusCode;

use uuid::Uuid;

use crate::db::testing::{credential_key, passkey};
use crate::models::Account;
use oath_types::ScopeSet;

use super::support::TestApp;

const PASSWORD: &str = "correct-horse";

/// The URL path segment for a passkey, as the account page renders it.
fn passkey_id(credential: &[u8]) -> String {
    credential_key(passkey(credential).cred_id())
}

async fn add_passkey(app: &TestApp, account: &Account, credential: &[u8], name: &str) {
    app.state
        .account_manager
        .add_passkey(
            &app.state.db,
            account.id,
            passkey(credential),
            name.to_string(),
        )
        .await
        .expect("add passkey");
}

/// Register a client and record that `account` has authorized it; returns the
/// authorization's id.
async fn authorize(app: &TestApp, account: &Account, client_id: &str) -> Uuid {
    app.register_client(client_id, "app.example.com", client_id, false)
        .await;
    app.state
        .oauth_manager
        .authorize_client(
            &app.state.db,
            account.id,
            client_id.into(),
            &ScopeSet::default(),
            &[],
        )
        .await
        .expect("authorize client")
        .id
}

#[tokio::test]
async fn the_account_page_shows_what_each_application_may_do() {
    let app = TestApp::spawn().await;
    let alice = app.seed_account("alice@example.com", PASSWORD, false).await;
    app.register_client("web-app", "app.example.com", "Web app", false)
        .await;
    app.state
        .oauth_manager
        .authorize_client(
            &app.state.db,
            alice.id,
            "web-app".into(),
            &"openid email library".parse().unwrap(),
            &[],
        )
        .await
        .expect("authorize client");
    app.login("alice@example.com", PASSWORD).await;

    let page = app.server.get("/account/@me").await.text();
    for scope in ["openid", "email", "library"] {
        assert!(page.contains(&format!("<code>{scope}</code>")), "{page}");
    }
}

#[tokio::test]
async fn a_malformed_passkey_id_is_rejected() {
    let app = TestApp::spawn().await;
    app.seed_account("alice@example.com", PASSWORD, false).await;
    app.login("alice@example.com", PASSWORD).await;

    let resp = app.server.delete("/account/@me/passkeys/not*base64").await;
    assert_eq!(resp.status_code(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_user_can_revoke_their_own_passkey() {
    let app = TestApp::spawn().await;
    let alice = app.seed_account("alice@example.com", PASSWORD, false).await;
    add_passkey(&app, &alice, b"laptop-key", "laptop").await;
    add_passkey(&app, &alice, b"phone-key-", "phone").await;
    app.login("alice@example.com", PASSWORD).await;

    let resp = app
        .server
        .delete(&format!(
            "/account/@me/passkeys/{}",
            passkey_id(b"laptop-key")
        ))
        .await;
    assert_eq!(resp.status_code(), StatusCode::OK, "{}", resp.text());

    let account = app
        .state
        .db
        .accounts()
        .get_by_id(alice.id)
        .await
        .unwrap()
        .unwrap();
    let names: Vec<&str> = account.passkeys.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["phone"]);
}

#[tokio::test]
async fn revoking_an_unknown_passkey_is_an_error_and_changes_nothing() {
    let app = TestApp::spawn().await;
    let alice = app.seed_account("alice@example.com", PASSWORD, false).await;
    add_passkey(&app, &alice, b"laptop-key", "laptop").await;
    app.login("alice@example.com", PASSWORD).await;

    let resp = app
        .server
        .delete(&format!(
            "/account/@me/passkeys/{}",
            passkey_id(b"not-hers---")
        ))
        .await;
    assert!(!resp.status_code().is_success());

    let account = app
        .state
        .db
        .accounts()
        .get_by_id(alice.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(account.passkeys.len(), 1);
}

/// The path names the account whose passkey is revoked. An admin acting on
/// someone else's account must change that account, not their own.
#[tokio::test]
async fn an_admin_revokes_the_passkey_of_the_account_in_the_path() {
    let app = TestApp::spawn().await;
    let admin = app.seed_account("admin@example.com", PASSWORD, true).await;
    let bob = app.seed_account("bob@example.com", PASSWORD, false).await;
    add_passkey(&app, &admin, b"admin-key-", "admins").await;
    add_passkey(&app, &bob, b"bobs-key---", "bobs").await;
    app.login("admin@example.com", PASSWORD).await;

    let resp = app
        .server
        .delete(&format!(
            "/account/{}/passkeys/{}",
            bob.id,
            passkey_id(b"bobs-key---")
        ))
        .await;
    assert_eq!(resp.status_code(), StatusCode::OK, "{}", resp.text());

    let db = &app.state.db;
    let bob = db.accounts().get_by_id(bob.id).await.unwrap().unwrap();
    let admin = db.accounts().get_by_id(admin.id).await.unwrap().unwrap();
    assert!(bob.passkeys.is_empty(), "bob's passkey should be revoked");
    assert_eq!(
        admin.passkeys.len(),
        1,
        "the admin's own passkey is untouched"
    );
}

#[tokio::test]
async fn a_user_cannot_revoke_another_accounts_passkey() {
    let app = TestApp::spawn().await;
    app.seed_account("alice@example.com", PASSWORD, false).await;
    let bob = app.seed_account("bob@example.com", PASSWORD, false).await;
    add_passkey(&app, &bob, b"bobs-key---", "bobs").await;
    app.login("alice@example.com", PASSWORD).await;

    let resp = app
        .server
        .delete(&format!(
            "/account/{}/passkeys/{}",
            bob.id,
            passkey_id(b"bobs-key---")
        ))
        .await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);

    let bob = app
        .state
        .db
        .accounts()
        .get_by_id(bob.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bob.passkeys.len(), 1);
}

#[tokio::test]
async fn a_user_can_revoke_their_own_authorization() {
    let app = TestApp::spawn().await;
    let alice = app.seed_account("alice@example.com", PASSWORD, false).await;
    let id = authorize(&app, &alice, "web-app").await;
    app.login("alice@example.com", PASSWORD).await;

    let resp = app
        .server
        .delete(&format!("/account/@me/authorizations/{id}"))
        .await;
    assert_eq!(resp.status_code(), StatusCode::OK, "{}", resp.text());

    assert!(
        !app.state
            .db
            .authorizations()
            .exists(alice.id, "web-app")
            .await
            .unwrap()
    );

    // Revoking it again finds nothing.
    let again = app
        .server
        .delete(&format!("/account/@me/authorizations/{id}"))
        .await;
    assert_eq!(again.status_code(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_authorization_is_revoked_only_through_its_own_account() {
    let app = TestApp::spawn().await;
    app.seed_account("alice@example.com", PASSWORD, false).await;
    let bob = app.seed_account("bob@example.com", PASSWORD, false).await;
    let bobs = authorize(&app, &bob, "web-app").await;
    app.login("alice@example.com", PASSWORD).await;

    // Alice may not touch Bob's account at all...
    let resp = app
        .server
        .delete(&format!("/account/{}/authorizations/{bobs}", bob.id))
        .await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);

    // ...and naming Bob's authorization under her own account finds nothing.
    let resp = app
        .server
        .delete(&format!("/account/@me/authorizations/{bobs}"))
        .await;
    assert_eq!(resp.status_code(), StatusCode::NOT_FOUND);

    assert!(
        app.state
            .db
            .authorizations()
            .exists(bob.id, "web-app")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn a_user_can_revoke_their_own_password() {
    let app = TestApp::spawn().await;
    let alice = app.seed_account("alice@example.com", PASSWORD, false).await;
    app.login("alice@example.com", PASSWORD).await;

    let resp = app.server.delete("/account/@me/password").await;
    assert_eq!(resp.status_code(), StatusCode::OK, "{}", resp.text());

    let account = app
        .state
        .db
        .accounts()
        .get_by_id(alice.id)
        .await
        .unwrap()
        .unwrap();
    assert!(account.password.is_none());
}

/// The page's buttons must point at routes that exist, with the account's real
/// id in them: the page is the only way a user reaches these endpoints.
#[tokio::test]
async fn the_account_page_links_to_working_revoke_endpoints() {
    let app = TestApp::spawn().await;
    let alice = app.seed_account("alice@example.com", PASSWORD, false).await;
    add_passkey(&app, &alice, b"laptop-key", "laptop").await;
    let authorization = authorize(&app, &alice, "web-app").await;
    app.login("alice@example.com", PASSWORD).await;

    let page = app.server.get("/account/@me").await;
    assert_eq!(page.status_code(), StatusCode::OK);
    let html = page.text();

    let passkey_url = format!(
        "/account/{}/passkeys/{}",
        alice.id,
        passkey_id(b"laptop-key")
    );
    let authorization_url = format!("/account/{}/authorizations/{authorization}", alice.id);
    let password_url = format!("/account/{}/password", alice.id);
    for url in [
        passkey_url.as_str(),
        authorization_url.as_str(),
        password_url.as_str(),
    ] {
        assert!(
            html.contains(&format!("hx-delete=\"{url}\"")),
            "the page should have a revoke button for {url}"
        );
    }

    // And each URL the page offers works.
    for url in [passkey_url, authorization_url, password_url] {
        let resp = app.server.delete(&url).await;
        assert_eq!(
            resp.status_code(),
            StatusCode::OK,
            "DELETE {url}: {}",
            resp.text()
        );
    }
}

/// An account is named by its id: an email in the path is not an account.
#[tokio::test]
async fn an_email_in_the_path_names_no_account() {
    let app = TestApp::spawn().await;
    app.seed_account("admin@example.com", PASSWORD, true).await;
    app.seed_account("bob@example.com", PASSWORD, false).await;
    app.login("admin@example.com", PASSWORD).await;

    let resp = app.server.get("/api/account/bob@example.com/info").await;
    assert_eq!(resp.status_code(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn account_info_is_reported_for_the_account_in_the_path() {
    let app = TestApp::spawn().await;
    app.seed_account("admin@example.com", PASSWORD, true).await;
    let bob = app.seed_account("bob@example.com", PASSWORD, false).await;
    app.login("admin@example.com", PASSWORD).await;

    let resp = app
        .server
        .get(&format!("/api/account/{}/info", bob.id))
        .await;
    assert_eq!(resp.status_code(), StatusCode::OK, "{}", resp.text());
    let info: serde_json::Value = resp.json();
    assert_eq!(info["id"], bob.id.to_string());
    assert_eq!(info["email"], "bob@example.com");
}

/// The "can't toggle the current user" guard compares accounts, not spellings
/// of an address, so there is no way to name oneself around it.
#[tokio::test]
async fn an_admin_cannot_demote_or_disable_themselves() {
    let app = TestApp::spawn().await;
    let admin = app.seed_account("admin@example.com", PASSWORD, true).await;
    app.login("admin@example.com", PASSWORD).await;

    for action in ["toggle-admin", "toggle-status"] {
        let by_id = app
            .server
            .post(&format!("/account/{}/{action}", admin.id))
            .await;
        assert_eq!(by_id.status_code(), StatusCode::BAD_REQUEST, "{action}");
        let by_alias = app.server.post(&format!("/account/@me/{action}")).await;
        assert_eq!(by_alias.status_code(), StatusCode::BAD_REQUEST, "{action}");
    }

    let after = app
        .state
        .db
        .accounts()
        .get_by_id(admin.id)
        .await
        .unwrap()
        .unwrap();
    assert!(after.admin);
    assert!(after.is_active());
}

#[tokio::test]
async fn an_admin_can_toggle_another_account_by_id() {
    let app = TestApp::spawn().await;
    app.seed_account("admin@example.com", PASSWORD, true).await;
    let bob = app.seed_account("bob@example.com", PASSWORD, false).await;
    app.login("admin@example.com", PASSWORD).await;

    let resp = app
        .server
        .post(&format!("/account/{}/toggle-admin", bob.id))
        .await;
    assert_eq!(resp.status_code(), StatusCode::OK, "{}", resp.text());
    assert!(
        app.state
            .db
            .accounts()
            .get_by_id(bob.id)
            .await
            .unwrap()
            .unwrap()
            .admin
    );
}

/// A session belongs to an account, not to an address. If the account is
/// deleted and the address registered again, the old session must not become a
/// session of the new account.
#[tokio::test]
async fn a_session_does_not_pass_to_a_new_account_with_the_same_email() {
    let app = TestApp::spawn().await;
    let old = app.seed_account("alice@example.com", PASSWORD, false).await;
    app.login("alice@example.com", PASSWORD).await;
    assert_eq!(
        app.server.get("/api/account/@me/info").await.status_code(),
        StatusCode::OK
    );

    app.state.db.accounts().delete(old.id).await.unwrap();
    let new = app.seed_account("alice@example.com", PASSWORD, false).await;
    assert_ne!(new.id, old.id);

    let resp = app.server.get("/api/account/@me/info").await;
    assert_eq!(resp.status_code(), StatusCode::UNAUTHORIZED);
}

/// Starting a passkey sign-in takes no email. One which is sent anyway, as the login page used
/// to, changes nothing, so the answer does not say who has an account.
#[tokio::test]
async fn starting_a_passkey_sign_in_does_not_say_who_has_an_account() {
    let app = TestApp::spawn().await;
    let with_passkey = app
        .seed_account("kim@example.com", "correct-horse", false)
        .await;
    add_passkey(&app, &with_passkey, b"kims-credential", "laptop").await;
    app.seed_account("lee@example.com", "correct-horse", false)
        .await;

    let mut answers = Vec::new();
    for email in ["kim@example.com", "lee@example.com", "nobody@example.com"] {
        let response = app
            .server
            .post("/api/auth/begin")
            .json(&serde_json::json!({ "email": email, "returnTo": null }))
            .await;
        assert_eq!(response.status_code(), StatusCode::OK, "{email}");
        let mut answer: serde_json::Value = response.json();
        // These two are random.
        answer["sessionId"].take();
        answer["options"]["publicKey"]["challenge"].take();
        answers.push(answer);
    }

    assert!(
        answers.iter().all(|answer| answer == &answers[0]),
        "{answers:?}"
    );
}

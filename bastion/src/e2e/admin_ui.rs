//! End-to-end tests for the administration the web pages offer.

use axum::http::StatusCode;
use serde_json::json;

use super::support::TestApp;

const PASSWORD: &str = "pw-12345678";

/// A signed-in administrator, with a confidential client `app` registered by the form.
async fn admin_with_client() -> TestApp {
    let app = TestApp::spawn().await;
    app.seed_account("admin@example.com", PASSWORD, true).await;
    app.login("admin@example.com", PASSWORD).await;
    let registered = app
        .server
        .post("/clients/register")
        .form(&[
            ("client_id", "app"),
            ("name", "An app"),
            ("domain", "app.example.com"),
            ("confidential", "true"),
            ("service_scopes", "read publish"),
            ("csrf", &app.csrf()),
        ])
        .await;
    assert_eq!(registered.status_code(), StatusCode::OK);
    app
}

#[tokio::test]
async fn an_administrator_can_see_and_change_the_device_flow() {
    let app = admin_with_client().await;

    let page = app.server.get("/clients/app/").await.text();
    assert!(page.contains("Allow device flow"), "{page}");
    assert!(page.contains("read publish"), "{page}");

    for allowed in [true, false] {
        let changed = app
            .server
            .post("/clients/app/device")
            .form(&json!({"allowed": allowed, "csrf": app.csrf()}))
            .await;
        assert_eq!(changed.status_code(), StatusCode::SEE_OTHER);

        let client = app.state.db.clients().get("app").await.unwrap().unwrap();
        assert_eq!(client.may_use_device_flow(), allowed);
        let list = app.server.get("/clients").await.text();
        assert_eq!(list.contains("device flow</span>"), allowed, "{list}");
    }
}

#[tokio::test]
async fn an_administrator_can_rotate_a_secret() {
    let app = admin_with_client().await;
    let before = app.state.db.clients().get("app").await.unwrap().unwrap();

    let rotated = app
        .server
        .post("/clients/app/secret")
        .form(&json!({"csrf": app.csrf()}))
        .await;
    assert_eq!(rotated.status_code(), StatusCode::OK);
    assert!(rotated.text().contains("Secret Rotated"));

    let after = app.state.db.clients().get("app").await.unwrap().unwrap();
    assert_ne!(
        before.client_secret.unwrap().as_phc().to_string(),
        after.client_secret.unwrap().as_phc().to_string()
    );
}

/// The list page's delete button must name a route which exists.
#[tokio::test]
async fn the_client_list_deletes_at_a_real_route() {
    let app = admin_with_client().await;
    let list = app.server.get("/clients").await.text();
    assert!(list.contains(r#"hx-delete="/clients/app/""#), "{list}");

    let deleted = app
        .server
        .delete("/clients/app/")
        .add_header("X-CSRF-Token", app.csrf())
        .await;
    assert_eq!(deleted.status_code(), StatusCode::OK);
    assert!(app.state.db.clients().get("app").await.unwrap().is_none());
}

#[tokio::test]
async fn an_administrator_can_delete_another_account_but_not_their_own() {
    let app = TestApp::spawn().await;
    let admin = app.seed_account("admin@example.com", PASSWORD, true).await;
    let user = app.seed_account("user@example.com", PASSWORD, false).await;
    app.login("admin@example.com", PASSWORD).await;

    let own = app
        .server
        .post(&format!("/account/{}/delete", admin.id))
        .form(&json!({"csrf": app.csrf()}))
        .await;
    assert_eq!(own.status_code(), StatusCode::BAD_REQUEST);
    assert!(app.state.db.accounts().exists(admin.id).await.unwrap());

    let other = app
        .server
        .post(&format!("/account/{}/delete", user.id))
        .form(&json!({"csrf": app.csrf()}))
        .await;
    assert_eq!(other.status_code(), StatusCode::SEE_OTHER);
    assert!(!app.state.db.accounts().exists(user.id).await.unwrap());
}

#[tokio::test]
async fn the_new_actions_are_for_administrators() {
    let mut app = admin_with_client().await;
    let other = app.seed_account("other@example.com", PASSWORD, false).await;
    app.seed_account("user@example.com", PASSWORD, false).await;
    app.server.clear_cookies();
    app.login("user@example.com", PASSWORD).await;

    for path in [
        "/clients/app/device".to_string(),
        "/clients/app/secret".to_string(),
        format!("/account/{}/delete", other.id),
    ] {
        let response = app
            .server
            .post(&path)
            .form(&json!({"allowed": true, "csrf": app.csrf()}))
            .await;
        assert_eq!(response.status_code(), StatusCode::FORBIDDEN, "{path}");
    }
    assert!(app.state.db.accounts().exists(other.id).await.unwrap());
}

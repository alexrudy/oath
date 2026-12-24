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
            ("service_scope", "read"),
            ("service_scope", "publish"),
            ("csrf", &app.csrf()),
        ])
        .await;
    assert_eq!(registered.status_code(), StatusCode::OK);
    app
}

#[tokio::test]
async fn an_administrator_can_see_and_change_the_device_flow() {
    let app = admin_with_client().await;

    for allowed in [true, false] {
        let csrf = app.csrf();
        let mut form = vec![
            ("name", "An app"),
            ("domain", "app.example.com"),
            ("csrf", &csrf),
        ];
        if allowed {
            form.push(("device", "on"));
        }
        let changed = app.server.post("/clients/app/").form(&form).await;
        assert_eq!(changed.status_code(), StatusCode::SEE_OTHER);

        let client = app.state.db.clients().get("app").await.unwrap().unwrap();
        assert_eq!(client.may_use_device_flow(), allowed);
        let page = app.server.get("/clients/app/").await.text();
        assert_eq!(page.contains(r#"name="device" checked"#), allowed, "{page}");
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

#[tokio::test]
async fn an_administrator_can_give_a_public_client_a_service_secret() {
    let app = admin_with_client().await;
    app.register_client("cli", "app.example.com", "A CLI", false)
        .await;
    let page = app.server.get("/clients/cli/").await.text();
    assert!(page.contains("Create secret"), "{page}");

    let made = app
        .server
        .post("/clients/cli/service-secret")
        .form(&json!({"csrf": app.csrf()}))
        .await;
    assert_eq!(made.status_code(), StatusCode::OK);
    assert!(made.text().contains("<strong>Service Secret</strong>"));
    let page = app.server.get("/clients/cli/").await.text();
    assert!(page.contains("Rotate secret"), "{page}");

    let removed = app
        .server
        .post("/clients/cli/service-secret/delete")
        .form(&json!({"csrf": app.csrf()}))
        .await;
    assert_eq!(removed.status_code(), StatusCode::SEE_OTHER);
    let client = app.state.db.clients().get("cli").await.unwrap().unwrap();
    assert!(client.service_secret.is_none());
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

/// A toggle swaps in one row, which must be a row of the list's table.
#[tokio::test]
async fn the_account_list_is_a_table_whose_rows_are_replaced() {
    let app = TestApp::spawn().await;
    app.seed_account("admin@example.com", PASSWORD, true).await;
    let user = app.seed_account("user@example.com", PASSWORD, false).await;
    app.login("admin@example.com", PASSWORD).await;

    let list = app.server.get("/accounts").await.text();
    assert!(list.contains("<table"), "{list}");
    assert!(list.contains("<span>password</span>"), "{list}");

    let row = app
        .server
        .post(&format!("/account/{}/toggle-status", user.id))
        .add_header("X-CSRF-Token", app.csrf())
        .await
        .text();
    assert!(row.trim_start().starts_with("<tr>"), "{row}");
    assert!(row.contains("inactive"), "{row}");
    assert!(row.contains("<span>password</span>"), "{row}");
}

#[tokio::test]
async fn the_new_actions_are_for_administrators() {
    let mut app = admin_with_client().await;
    let other = app.seed_account("other@example.com", PASSWORD, false).await;
    app.seed_account("user@example.com", PASSWORD, false).await;
    app.server.clear_cookies();
    app.login("user@example.com", PASSWORD).await;

    for path in [
        "/clients/app/secret".to_string(),
        "/clients/app/service-secret".to_string(),
        "/clients/app/service-secret/delete".to_string(),
        format!("/account/{}/delete", other.id),
    ] {
        let response = app
            .server
            .post(&path)
            .form(&json!({"csrf": app.csrf()}))
            .await;
        assert_eq!(response.status_code(), StatusCode::FORBIDDEN, "{path}");
    }
    assert!(app.state.db.accounts().exists(other.id).await.unwrap());
}

#[tokio::test]
async fn an_administrator_can_edit_a_client() {
    let app = admin_with_client().await;
    let before = app.state.db.clients().get("app").await.unwrap().unwrap();
    // Prime the cache the token and authorization endpoints read.
    app.state
        .oauth_manager
        .client(&app.state.db, "app")
        .await
        .unwrap();

    let page = app.server.get("/clients/app/").await.text();
    assert!(page.contains(r#"value="app.example.com""#), "{page}");
    assert!(
        page.contains(r#"name="service_scope" value="read""#),
        "{page}"
    );
    assert!(
        page.contains(r#"name="service_scope" value="publish""#),
        "{page}"
    );

    let saved = app
        .server
        .post("/clients/app/")
        .form(&[
            ("name", "Renamed"),
            ("domain", "new.example.com"),
            ("domain", "other.example.com"),
            ("service_scope", "read"),
            ("csrf", &app.csrf()),
        ])
        .await;
    assert_eq!(saved.status_code(), StatusCode::SEE_OTHER);

    let client = app
        .state
        .oauth_manager
        .client(&app.state.db, "app")
        .await
        .unwrap();
    assert_eq!(client.name, "Renamed");
    assert_eq!(client.domains, ["new.example.com", "other.example.com"]);
    assert_eq!(client.service_scopes.to_string(), "read");
    assert_eq!(
        client.client_secret.unwrap().as_phc().to_string(),
        before.client_secret.unwrap().as_phc().to_string()
    );
}

#[tokio::test]
async fn a_refused_edit_changes_nothing_and_is_shown_back() {
    let app = admin_with_client().await;

    for (name, domain, scopes, reason) in [
        (" ", "new.example.com", "", "needs a name"),
        ("New", "", "", "at least one redirect domain"),
        ("New", "not a domain", "", "invalid redirect domain"),
        (
            "New",
            "new.example.com",
            "bastion:admin:clients",
            "reserved scope",
        ),
    ] {
        let refused = app
            .server
            .post("/clients/app/")
            .form(&[
                ("name", name),
                ("domain", domain),
                ("service_scope", scopes),
                ("csrf", &app.csrf()),
            ])
            .await;
        assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST, "{reason}");
        let text = refused.text();
        assert!(text.contains(reason), "{reason}: {text}");

        let client = app.state.db.clients().get("app").await.unwrap().unwrap();
        assert_eq!(client.name, "An app");
        assert_eq!(client.domains, ["app.example.com"]);
        assert_eq!(client.service_scopes.to_string(), "read publish");
    }
}

#[tokio::test]
async fn editing_a_client_is_for_administrators() {
    let mut app = admin_with_client().await;
    app.seed_account("user@example.com", PASSWORD, false).await;
    app.server.clear_cookies();
    app.login("user@example.com", PASSWORD).await;

    let page = app.server.get("/clients/app/").await;
    assert_eq!(page.status_code(), StatusCode::FORBIDDEN);
    let saved = app
        .server
        .post("/clients/app/")
        .form(&[
            ("name", "Mine"),
            ("domain", "evil.example.com"),
            ("csrf", &app.csrf()),
        ])
        .await;
    assert_eq!(saved.status_code(), StatusCode::FORBIDDEN);
    let client = app.state.db.clients().get("app").await.unwrap().unwrap();
    assert_eq!(client.domains, ["app.example.com"]);
}

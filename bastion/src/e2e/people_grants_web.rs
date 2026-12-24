//! End-to-end tests for the pages which set what people may do: the roles of a client's schema,
//! and an account's grants and roles in a client.

use axum::http::StatusCode;
use oath_grants::{Detail, PatternKind, Schema};

use super::support::TestApp;
use crate::models::AccountId;

const PASSWORD: &str = "pw-12345678";

/// A signed-in administrator, a person `user`, and a client `pkg` whose schema has the role
/// `admin`.
async fn app_with_schema() -> (TestApp, AccountId) {
    let app = TestApp::spawn().await;
    app.register_client("pkg", "pkg.example.com", "Package registry", true)
        .await;
    app.seed_account("admin@example.com", PASSWORD, true).await;
    let user = app.seed_account("user@example.com", PASSWORD, false).await;
    app.login("admin@example.com", PASSWORD).await;
    let schema = Schema::new()
        .kind("repository", PatternKind::Repository, ["read", "publish"])
        .default_kind("repository")
        .role("admin")
        .role("auditor");
    app.state
        .db
        .grant_schemas()
        .set("pkg", &schema, false)
        .await
        .unwrap();
    (app, user.id)
}

/// The editor's form: the roles ticked, then each grant as a kind, a pattern and its actions.
fn access_form(roles: &[&str], grants: &[(&str, &str, &[&str])], csrf: &str) -> String {
    let mut form = form_urlencoded::Serializer::new(String::new());
    for role in roles {
        form.append_pair("role", role);
    }
    for (kind, pattern, actions) in grants {
        form.append_pair("grant-kind", kind);
        form.append_pair("grant-pattern", pattern);
        for action in *actions {
            form.append_pair("grant-action", action);
        }
    }
    form.append_pair("csrf", csrf);
    form.finish()
}

fn schema_form(roles: &str, csrf: &str) -> String {
    let mut form = form_urlencoded::Serializer::new(String::new());
    form.append_pair("kind-name", "repository");
    form.append_pair("kind-pattern", "repository");
    form.append_pair("kind-action", "read");
    form.append_pair("kind-action", "publish");
    form.append_pair("default-kind", "repository");
    form.append_pair("roles", roles);
    form.append_pair("csrf", csrf);
    form.finish()
}

#[tokio::test]
async fn an_administrator_sets_and_removes_what_an_account_may_do() {
    let (app, user) = app_with_schema().await;
    let path = format!("/account/{user}/access/pkg");

    let page = app.server.get(&path).await;
    assert_eq!(page.status_code(), StatusCode::OK);
    let page = page.text();
    assert!(page.contains(r#"value="auditor""#), "{page}");
    assert!(!page.contains("Remove all access"), "{page}");

    let saved = app
        .server
        .post(&path)
        .content_type("application/x-www-form-urlencoded")
        .text(access_form(
            &["admin"],
            &[("repository", "acme/*", &["read"])],
            &app.csrf(),
        ))
        .await;
    assert_eq!(saved.status_code(), StatusCode::SEE_OTHER);

    let record = app
        .state
        .db
        .account_grants()
        .get(user, "pkg")
        .await
        .unwrap()
        .expect("a record");
    assert_eq!(record.roles, ["admin"]);
    assert_eq!(
        record.grants,
        [Detail {
            kind: "repository".into(),
            identifier: "acme/*".into(),
            actions: vec!["read".into()],
        }]
    );

    // The record shows on the account's page, the client's page, and the edit page.
    let access = app.server.get(&format!("/account/{user}/access")).await;
    let access = access.text();
    assert!(access.contains("acme&#x2f;*"), "{access}");
    let profile = app.server.get(&format!("/account/{user}")).await.text();
    assert!(
        profile.contains(&path) && profile.contains("acme&#x2f;*"),
        "{profile}"
    );
    let client = app.server.get("/clients/pkg/").await.text();
    assert!(
        client.contains("user@example.com") && client.contains("acme&#x2f;*"),
        "{client}"
    );
    let edit = app.server.get(&path).await.text();
    assert!(edit.contains(r#"value="acme&#x2f;*""#), "{edit}");
    assert!(edit.contains("Remove all access"), "{edit}");

    let audit = app.server.get("/audit").await.text();
    assert!(audit.contains("account.grants_set"), "{audit}");

    let removed = app
        .server
        .post(&format!("{path}/delete"))
        .content_type("application/x-www-form-urlencoded")
        .text(format!("csrf={}", app.csrf()))
        .await;
    assert_eq!(removed.status_code(), StatusCode::SEE_OTHER);
    assert!(
        app.state
            .db
            .account_grants()
            .get(user, "pkg")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_schema_may_have_roles_and_no_kinds() {
    let (app, user) = app_with_schema().await;

    let form = form_urlencoded::Serializer::new(String::new())
        .append_pair("roles", "admin")
        .append_pair("default-kind", "")
        .append_pair("csrf", &app.csrf())
        .finish();
    let saved = app
        .server
        .post("/clients/pkg/grants-schema")
        .content_type("application/x-www-form-urlencoded")
        .text(form)
        .await;
    assert_eq!(saved.status_code(), StatusCode::SEE_OTHER);
    let schema = app.state.db.grant_schemas().get("pkg").await.unwrap();
    assert_eq!(schema, Some(Schema::new().role("admin")));

    // The role can be given, and there is nothing to grant.
    let path = format!("/account/{user}/access/pkg");
    let page = app.server.get(&path).await.text();
    assert!(page.contains(r#"value="admin""#), "{page}");
    assert!(!page.contains("Add grant"), "{page}");
    let publisher = app.server.get("/clients/pkg/publishers/new").await.text();
    assert!(publisher.contains("has no kinds"), "{publisher}");
    assert!(!publisher.contains("Add grant"), "{publisher}");

    let granted = app
        .server
        .post(&path)
        .content_type("application/x-www-form-urlencoded")
        .text(access_form(&["admin"], &[], &app.csrf()))
        .await;
    assert_eq!(granted.status_code(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn a_record_which_does_not_fit_the_schema_is_shown_back() {
    let (app, user) = app_with_schema().await;
    let path = format!("/account/{user}/access/pkg");

    for form in [
        access_form(&["owner"], &[], &app.csrf()),
        access_form(&[], &[("repository", "acme/*", &["delete"])], &app.csrf()),
    ] {
        let refused = app
            .server
            .post(&path)
            .content_type("application/x-www-form-urlencoded")
            .text(form)
            .await;
        assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
        assert!(refused.text().contains("alert-danger"));
    }
    assert!(
        app.state
            .db
            .account_grants()
            .get(user, "pkg")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn the_schema_form_keeps_roles_and_protects_the_accounts_that_hold_them() {
    let (app, user) = app_with_schema().await;
    let page = app.server.get("/clients/pkg/grants-schema").await.text();
    assert!(page.contains(r#"value="admin auditor""#), "{page}");

    // Saving the form as it was shown does not lose the roles.
    let saved = app
        .server
        .post("/clients/pkg/grants-schema")
        .content_type("application/x-www-form-urlencoded")
        .text(schema_form("admin auditor", &app.csrf()))
        .await;
    assert_eq!(saved.status_code(), StatusCode::SEE_OTHER);
    let schema = app
        .state
        .db
        .grant_schemas()
        .get("pkg")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(schema.roles().collect::<Vec<_>>(), ["admin", "auditor"]);

    app.server
        .post(&format!("/account/{user}/access/pkg"))
        .content_type("application/x-www-form-urlencoded")
        .text(access_form(&["auditor"], &[], &app.csrf()))
        .await;

    // A role which an account holds cannot be removed.
    let refused = app
        .server
        .post("/clients/pkg/grants-schema")
        .content_type("application/x-www-form-urlencoded")
        .text(schema_form("admin", &app.csrf()))
        .await;
    assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
    assert!(refused.text().contains("user@example.com"));
    let schema = app
        .state
        .db
        .grant_schemas()
        .get("pkg")
        .await
        .unwrap()
        .unwrap();
    assert!(schema.has_role("auditor"));

    let bad = app
        .server
        .post("/clients/pkg/grants-schema")
        .content_type("application/x-www-form-urlencoded")
        .text(schema_form("not a/role", &app.csrf()))
        .await;
    assert_eq!(bad.status_code(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_access_pages_are_for_administrators() {
    let (mut app, user) = app_with_schema().await;
    app.server.clear_cookies();
    app.login("user@example.com", PASSWORD).await;

    for path in [
        format!("/account/{user}/access"),
        format!("/account/{user}/access/pkg"),
    ] {
        assert_eq!(
            app.server.get(&path).await.status_code(),
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    let saved = app
        .server
        .post(&format!("/account/{user}/access/pkg"))
        .content_type("application/x-www-form-urlencoded")
        .text(access_form(&["admin"], &[], &app.csrf()))
        .await;
    assert_eq!(saved.status_code(), StatusCode::FORBIDDEN);
    assert!(
        app.state
            .db
            .account_grants()
            .get(user, "pkg")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_person_sees_their_own_access_and_cannot_change_it() {
    let (mut app, user) = app_with_schema().await;
    let path = format!("/account/{user}/access/pkg");
    let saved = app
        .server
        .post(&path)
        .content_type("application/x-www-form-urlencoded")
        .text(access_form(
            &["admin"],
            &[("repository", "acme/*", &["read"])],
            &app.csrf(),
        ))
        .await;
    assert_eq!(saved.status_code(), StatusCode::SEE_OTHER);

    app.server.clear_cookies();
    app.login("user@example.com", PASSWORD).await;
    let profile = app.server.get(&format!("/account/{user}")).await.text();
    assert!(
        profile.contains("Package registry") && profile.contains("acme&#x2f;*"),
        "{profile}"
    );
    // Every signed-in page says which build served it.
    assert!(profile.contains("<footer"), "{profile}");
    // Neither the button to manage access nor the one to edit a record.
    assert!(
        !profile.contains(&format!("/account/{user}/access")),
        "{profile}"
    );
}

//! End-to-end tests for the pages which set what one client may do in another.

use axum::http::StatusCode;
use axum_test::TestResponse;
use oath_grants::{Detail, PatternKind, Schema};

use super::support::TestApp;

const PASSWORD: &str = "pw-12345678";
const EDITOR: &str = "/clients/app.api/client-grants/app.worker";

/// A signed-in administrator, a client `app.api`, and two others: `app.worker`, which is
/// confidential, and `app.browser`, which is public.
async fn app_without_schema() -> TestApp {
    let app = TestApp::spawn().await;
    for (id, name, confidential) in [
        ("app.api", "Example API", true),
        ("app.worker", "Example worker", true),
        ("app.browser", "Example browser", false),
    ] {
        app.register_client(id, "app.example.com", name, confidential)
            .await;
    }
    app.seed_account("admin@example.com", PASSWORD, true).await;
    app.login("admin@example.com", PASSWORD).await;
    app
}

async fn app_with_schema() -> TestApp {
    let app = app_without_schema().await;
    let schema = Schema::new()
        .kind("repository", PatternKind::Repository, ["read", "publish"])
        .default_kind("repository")
        .role("auditor");
    app.state
        .db
        .grant_schemas()
        .set("app.api", &schema, false)
        .await
        .unwrap();
    app
}

/// The editor's form: each grant as a kind, a pattern and its actions.
fn grants_form(adding: bool, grants: &[(&str, &[&str])], csrf: &str) -> String {
    let mut form = form_urlencoded::Serializer::new(String::new());
    for (pattern, actions) in grants {
        form.append_pair("grant-kind", "repository");
        form.append_pair("grant-pattern", pattern);
        for action in *actions {
            form.append_pair("grant-action", action);
        }
    }
    if adding {
        form.append_pair("adding", "true");
    }
    form.append_pair("csrf", csrf);
    form.finish()
}

async fn post(app: &TestApp, path: &str, form: String) -> TestResponse {
    app.server
        .post(path)
        .content_type("application/x-www-form-urlencoded")
        .text(form)
        .await
}

async fn stored(app: &TestApp) -> Option<Vec<Detail>> {
    app.state
        .db
        .client_grants()
        .get("app.api", "app.worker")
        .await
        .unwrap()
        .map(|record| record.grants)
}

fn grant(pattern: &str, action: &str) -> Detail {
    Detail {
        kind: "repository".into(),
        identifier: pattern.into(),
        actions: vec![action.into()],
    }
}

#[tokio::test]
async fn an_administrator_adds_edits_and_removes_what_a_client_may_do() {
    let app = app_with_schema().await;

    // Only a client which can hold grants is offered, and not the client itself.
    let add = "/clients/app.api/client-grants";
    let client = app.server.get("/clients/app.api/").await.text();
    assert!(client.contains(add), "{client}");
    let choose = app.server.get(add).await.text();
    assert!(choose.contains(EDITOR), "{choose}");
    for other in ["app.browser", "app.api"] {
        assert!(!choose.contains(&format!("{add}/{other}")), "{choose}");
    }

    let page = app.server.get(EDITOR).await;
    assert_eq!(page.status_code(), StatusCode::OK);
    let page = page.text();
    assert!(page.contains(r#"name="adding""#), "{page}");
    assert!(!page.contains("auditor"), "{page}");
    assert!(!page.contains("Remove all grants"), "{page}");

    let form = grants_form(true, &[("acme/*", &["read"])], &app.csrf());
    let saved = post(&app, EDITOR, form).await;
    assert_eq!(saved.status_code(), StatusCode::SEE_OTHER);
    assert_eq!(stored(&app).await, Some(vec![grant("acme/*", "read")]));

    // The record shows on the client's page and in the editor, and is not offered again.
    let client = app.server.get("/clients/app.api/").await.text();
    assert!(
        client.contains("Example worker") && client.contains("acme&#x2f;*"),
        "{client}"
    );
    let choose = app.server.get(add).await.text();
    assert!(!choose.contains(EDITOR), "{choose}");
    let page = app.server.get(EDITOR).await.text();
    assert!(page.contains(r#"value="acme&#x2f;*""#), "{page}");
    assert!(!page.contains(r#"name="adding""#), "{page}");

    let form = grants_form(false, &[("acme/app", &["publish"])], &app.csrf());
    let edited = post(&app, EDITOR, form).await;
    assert_eq!(edited.status_code(), StatusCode::SEE_OTHER);
    assert_eq!(stored(&app).await, Some(vec![grant("acme/app", "publish")]));

    let form = format!("csrf={}", app.csrf());
    let removed = post(&app, &format!("{EDITOR}/delete"), form).await;
    assert_eq!(removed.status_code(), StatusCode::SEE_OTHER);
    assert_eq!(stored(&app).await, None);

    let audit = app.server.get("/audit").await.text();
    assert!(
        audit.contains("client.grants_set") && audit.contains("client.grants_delete"),
        "{audit}"
    );
}

#[tokio::test]
async fn adding_does_not_replace_a_record_made_meanwhile() {
    let app = app_with_schema().await;
    let first = grants_form(true, &[("acme/*", &["read"])], &app.csrf());
    post(&app, EDITOR, first).await;

    let second = grants_form(true, &[("other/*", &["publish"])], &app.csrf());
    let refused = post(&app, EDITOR, second).await;
    assert_eq!(refused.status_code(), StatusCode::CONFLICT);
    let page = refused.text();
    assert!(
        page.contains("alert-danger") && page.contains(r#"value="acme&#x2f;*""#),
        "{page}"
    );
    // The form now edits that record.
    assert!(!page.contains(r#"name="adding""#), "{page}");
    assert_eq!(stored(&app).await, Some(vec![grant("acme/*", "read")]));
}

#[tokio::test]
async fn grants_which_do_not_fit_the_schema_are_shown_back() {
    let app = app_with_schema().await;
    let form = grants_form(true, &[("acme/*", &["delete"])], &app.csrf());
    let refused = post(&app, EDITOR, form).await;
    assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
    let page = refused.text();
    assert!(
        page.contains("alert-danger") && page.contains(r#"value="acme&#x2f;*""#),
        "{page}"
    );
    assert_eq!(stored(&app).await, None);
}

#[tokio::test]
async fn a_client_which_cannot_hold_grants_is_refused() {
    let app = app_with_schema().await;
    for (subject, expected) in [
        ("app.browser", StatusCode::BAD_REQUEST),
        ("app.nobody", StatusCode::NOT_FOUND),
    ] {
        let path = format!("/clients/app.api/client-grants/{subject}");
        assert_eq!(app.server.get(&path).await.status_code(), expected);
        let form = grants_form(true, &[("acme/*", &["read"])], &app.csrf());
        assert_eq!(post(&app, &path, form).await.status_code(), expected);
    }
}

#[tokio::test]
async fn without_a_schema_the_pages_point_to_setting_one() {
    let app = app_without_schema().await;
    for path in ["/clients/app.api/client-grants", EDITOR] {
        let page = app.server.get(path).await.text();
        assert!(page.contains("no grants schema"), "{page}");
        assert!(page.contains("/clients/app.api/grants-schema"), "{page}");
        assert!(!page.contains("Add grant"), "{page}");
    }
    let form = grants_form(true, &[("acme/*", &["read"])], &app.csrf());
    let refused = post(&app, EDITOR, form).await;
    assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
    assert!(refused.text().contains("no grants schema"));
    assert_eq!(stored(&app).await, None);
}

#[tokio::test]
async fn the_schema_form_protects_the_clients_which_hold_grants() {
    let app = app_with_schema().await;
    let form = grants_form(true, &[("acme/*", &["read"])], &app.csrf());
    post(&app, EDITOR, form).await;

    let narrowed = form_urlencoded::Serializer::new(String::new())
        .append_pair("kind-name", "repository")
        .append_pair("kind-pattern", "repository")
        .append_pair("kind-action", "publish")
        .append_pair("csrf", &app.csrf())
        .finish();
    let refused = post(&app, "/clients/app.api/grants-schema", narrowed).await;
    assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
    assert!(refused.text().contains("app.worker"));
}

#[tokio::test]
async fn the_pages_are_for_administrators_and_need_a_csrf_token() {
    let mut app = app_with_schema().await;
    let delete = format!("{EDITOR}/delete");
    let form = grants_form(true, &[("acme/*", &["read"])], &app.csrf());
    post(&app, EDITOR, form).await;
    for path in [EDITOR, &delete] {
        let forged = post(&app, path, grants_form(false, &[], "forged")).await;
        assert_eq!(forged.status_code(), StatusCode::BAD_REQUEST, "{path}");
    }

    app.seed_account("user@example.com", PASSWORD, false).await;
    app.server.clear_cookies();
    app.login("user@example.com", PASSWORD).await;
    for path in ["/clients/app.api/client-grants", EDITOR] {
        let page = app.server.get(path).await;
        assert_eq!(page.status_code(), StatusCode::FORBIDDEN, "{path}");
    }
    for path in [EDITOR, &delete] {
        let form = grants_form(false, &[], &app.csrf());
        let refused = post(&app, path, form).await;
        assert_eq!(refused.status_code(), StatusCode::FORBIDDEN, "{path}");
    }
    assert_eq!(stored(&app).await, Some(vec![grant("acme/*", "read")]));
}

/// A registrar may give grants to an id which is not registered. They are listed, since they
/// take effect if it ever is, and can be removed.
#[tokio::test]
async fn grants_which_have_no_effect_are_listed_with_the_reason() {
    let app = app_with_schema().await;
    for subject in ["app.browser", "other.later"] {
        app.state
            .db
            .client_grants()
            .set("app.api", subject, &vec![grant("acme/*", "read")], "a test")
            .await
            .unwrap();
    }

    let page = app.server.get("/clients/app.api/").await.text();
    for (subject, reason) in [("app.browser", "public"), ("other.later", "not registered")] {
        let path = format!("/clients/app.api/client-grants/{subject}");
        assert!(page.contains(subject), "{page}");
        assert!(page.contains(&format!(">{reason}</span>")), "{page}");
        // The editor refuses both, so only removing them is offered.
        assert!(!page.contains(&format!("{path}\"")), "{page}");
        assert!(page.contains(&format!("{path}/delete\"")), "{page}");
    }

    let form = format!("csrf={}", app.csrf());
    let path = "/clients/app.api/client-grants/other.later/delete";
    let removed = post(&app, path, form).await;
    assert_eq!(removed.status_code(), StatusCode::SEE_OTHER);
    let page = app.server.get("/clients/app.api/").await.text();
    assert!(!page.contains("other.later"), "{page}");
}

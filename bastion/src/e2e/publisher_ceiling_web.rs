//! End-to-end tests for the pages of client-managed publishers: the role an account is given,
//! and the ceiling of a client (see `reference/CLIENT_PUBLISHERS.md`).

use axum::http::StatusCode;
use oath_testing::jwt::KeySet;

use super::support::TestApp;
use crate::models::AccountId;
use crate::oauth::account_grants::PUBLISHERS_ROLE;
use crate::oauth::testing::{TrustedKeySet as _, publisher};

const PASSWORD: &str = "pw-12345678";

/// A signed-in administrator, a person `user`, and a client `pkg` which has no grants schema.
/// The server trusts GitHub.
async fn app() -> (TestApp, AccountId) {
    let app = TestApp::spawn_trusting(Some(KeySet::trusted())).await;
    app.register_client("pkg", "pkg.example.com", "Package registry", true)
        .await;
    app.seed_account("admin@example.com", PASSWORD, true).await;
    let user = app.seed_account("user@example.com", PASSWORD, false).await;
    app.login("admin@example.com", PASSWORD).await;
    (app, user.id)
}

fn form(pairs: &[(&str, &str)]) -> String {
    let mut form = form_urlencoded::Serializer::new(String::new());
    for (key, value) in pairs {
        form.append_pair(key, value);
    }
    form.finish()
}

fn ceiling_form<'a>(
    issuers: &'a str,
    claims: &'a str,
    max_lifetime: &'a str,
    scopes: &'a str,
    csrf: &'a str,
) -> String {
    form(&[
        ("issuers", issuers),
        ("claims", claims),
        ("max_lifetime", max_lifetime),
        ("scopes", scopes),
        ("csrf", csrf),
    ])
}

async fn post(app: &TestApp, path: &str, body: String) -> axum_test::TestResponse {
    app.server
        .post(path)
        .content_type("application/x-www-form-urlencoded")
        .text(body)
        .await
}

#[tokio::test]
async fn the_role_is_given_on_a_client_with_no_schema_and_only_that_role() {
    let (app, user) = app().await;
    let path = format!("/account/{user}/access/pkg");

    let page = app.server.get(&path).await;
    assert_eq!(page.status_code(), StatusCode::OK);
    let page = page.text();
    assert!(page.contains(PUBLISHERS_ROLE), "{page}");
    assert!(page.contains("no grants schema"), "{page}");

    // The account's page offers the client, though it has no schema.
    let access = app.server.get(&format!("/account/{user}/access")).await;
    assert!(access.text().contains("Package registry"));

    let saved = post(
        &app,
        &path,
        form(&[("role", PUBLISHERS_ROLE), ("csrf", &app.csrf())]),
    )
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
    assert_eq!(record.roles, [PUBLISHERS_ROLE]);

    // The client's page lists the account without a schema, with the role.
    let client = app.server.get("/clients/pkg/").await.text();
    assert!(client.contains("user@example.com"), "{client}");
    assert!(client.contains(PUBLISHERS_ROLE), "{client}");

    // A role of the service's is not one without a schema.
    let refused = post(
        &app,
        &path,
        form(&[("role", "admin"), ("csrf", &app.csrf())]),
    )
    .await;
    assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
    assert!(refused.text().contains("no grants schema"));
}

#[tokio::test]
async fn an_administrator_sets_shows_and_removes_a_ceiling() {
    let (app, _) = app().await;
    let path = "/clients/pkg/publisher-ceiling";

    let page = app.server.get(path).await;
    assert_eq!(page.status_code(), StatusCode::OK);
    let page = page.text();
    assert!(page.contains("Save ceiling"), "{page}");
    assert!(!page.contains("Remove the ceiling"), "{page}");
    assert!(
        app.server
            .get("/clients/pkg/")
            .await
            .text()
            .contains("No ceiling")
    );

    let saved = post(
        &app,
        path,
        ceiling_form(
            "github",
            "repository=acme/",
            "600",
            "publish read",
            &app.csrf(),
        ),
    )
    .await;
    assert_eq!(saved.status_code(), StatusCode::SEE_OTHER);
    let stored = app
        .state
        .db
        .clients()
        .get("pkg")
        .await
        .unwrap()
        .unwrap()
        .publisher_ceiling
        .expect("a ceiling");
    assert_eq!(stored.max_lifetime, 600);
    assert_eq!(stored.claims[0].key, "repository");
    assert_eq!(stored.claims[0].prefix, "acme/");
    assert_eq!(stored.scopes.to_string(), "publish read");

    // It shows on the client's page, and is filled into the form to be edited.
    let client = app.server.get("/clients/pkg/").await.text();
    assert!(client.contains("Longest lifetime: 600"), "{client}");
    let page = app.server.get(path).await.text();
    assert!(page.contains("Remove the ceiling"), "{page}");
    assert!(page.contains("repository=acme"), "{page}");

    let removed = post(
        &app,
        &format!("{path}/delete"),
        form(&[("csrf", &app.csrf())]),
    )
    .await;
    assert_eq!(removed.status_code(), StatusCode::SEE_OTHER);
    let stored = app.state.db.clients().get("pkg").await.unwrap().unwrap();
    assert_eq!(stored.publisher_ceiling, None);
}

#[tokio::test]
async fn a_ceiling_the_api_would_refuse_is_shown_back_and_not_stored() {
    let (app, _) = app().await;
    let path = "/clients/pkg/publisher-ceiling";

    for (what, body) in [
        (
            "no pinned claim",
            ceiling_form("github", "repository", "600", "", &app.csrf()),
        ),
        (
            "an issuer the server does not trust",
            ceiling_form("gitlab", "repository=acme/", "600", "", &app.csrf()),
        ),
        (
            "a reserved scope",
            ceiling_form(
                "github",
                "repository=acme/",
                "600",
                "bastion:admin:clients",
                &app.csrf(),
            ),
        ),
        (
            "a lifetime that is no number",
            ceiling_form("github", "repository=acme/", "soon", "", &app.csrf()),
        ),
        (
            "no issuer",
            ceiling_form("", "repository=acme/", "600", "", &app.csrf()),
        ),
    ] {
        let response = post(&app, path, body).await;
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST, "{what}");
        // The form comes back as it was written.
        assert!(response.text().contains("alert-danger"), "{what}");
    }
    let stored = app.state.db.clients().get("pkg").await.unwrap().unwrap();
    assert_eq!(stored.publisher_ceiling, None);
}

#[tokio::test]
async fn a_publisher_over_the_ceiling_is_flagged_on_the_clients_page() {
    let (app, _) = app().await;
    app.state
        .db
        .trusted_publishers()
        .store(&publisher("pkg"))
        .await
        .unwrap();

    // Within the ceiling: nothing is said.
    let within = post(
        &app,
        "/clients/pkg/publisher-ceiling",
        ceiling_form(
            "github",
            "repository=me/",
            "600",
            "publish read",
            &app.csrf(),
        ),
    )
    .await;
    assert_eq!(within.status_code(), StatusCode::SEE_OTHER);
    let page = app.server.get("/clients/pkg/").await.text();
    assert!(!page.contains("over the ceiling"), "{page}");

    // Lowered below it: flagged, and still listed.
    let lowered = post(
        &app,
        "/clients/pkg/publisher-ceiling",
        ceiling_form("github", "repository=me/", "600", "read", &app.csrf()),
    )
    .await;
    assert_eq!(lowered.status_code(), StatusCode::SEE_OTHER);
    let page = app.server.get("/clients/pkg/").await.text();
    assert!(page.contains("over the ceiling"), "{page}");
    assert_eq!(
        app.state
            .db
            .trusted_publishers()
            .for_client("pkg")
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn the_ceiling_page_is_for_administrators() {
    let (mut app, _) = app().await;
    app.server.clear_cookies();
    app.login("user@example.com", PASSWORD).await;

    let page = app.server.get("/clients/pkg/publisher-ceiling").await;
    assert_eq!(page.status_code(), StatusCode::FORBIDDEN);
    let saved = post(
        &app,
        "/clients/pkg/publisher-ceiling",
        ceiling_form("github", "repository=acme/", "600", "", &app.csrf()),
    )
    .await;
    assert_eq!(saved.status_code(), StatusCode::FORBIDDEN);
    let stored = app.state.db.clients().get("pkg").await.unwrap().unwrap();
    assert_eq!(stored.publisher_ceiling, None);
}

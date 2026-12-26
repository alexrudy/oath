//! End-to-end tests for the grants pages: a client's schema, the grants on a publisher's form,
//! and the overview.

use axum::http::StatusCode;
use oath_grants::{Detail, PatternKind, Schema};
use oath_testing::jwt::KeySet;

use super::support::TestApp;
use crate::models::TrustedPublisher;
use crate::oauth::testing::TrustedKeySet as _;

const PASSWORD: &str = "pw-12345678";

/// A signed-in administrator, with the clients `pkg` and `ops`.
async fn admin_app() -> TestApp {
    let app = TestApp::spawn_trusting(Some(KeySet::trusted())).await;
    app.register_client("pkg", "pkg.example.com", "Package registry", true)
        .await;
    app.register_client("ops", "ops.example.com", "Operations", true)
        .await;
    app.seed_account("admin@example.com", PASSWORD, true).await;
    app.login("admin@example.com", PASSWORD).await;
    app
}

fn issuer_name(app: &TestApp) -> String {
    app.state
        .config
        .trusted
        .issuers
        .keys()
        .next()
        .expect("a trusted issuer")
        .to_string()
}

fn repositories() -> Schema {
    Schema::new()
        .kind("repository", PatternKind::Repository, ["read", "publish"])
        .default_kind("repository")
}

/// A kind as the schema form sends it: a name, a pattern type, and one input for each action.
type FormKind<'a> = (&'a str, &'a str, &'a [&'a str]);

fn schema_form(kinds: &[FormKind], default: &str, csrf: &str) -> String {
    let mut form = form_urlencoded::Serializer::new(String::new());
    for (name, pattern, actions) in kinds {
        form.append_pair("kind-name", name);
        form.append_pair("kind-pattern", pattern);
        for action in *actions {
            form.append_pair("kind-action", action);
        }
    }
    form.append_pair("default-kind", default);
    form.append_pair("csrf", csrf);
    form.finish()
}

/// A grant as the form sends it: a kind, a pattern, and the actions ticked.
type FormGrant<'a> = (&'a str, &'a str, &'a [&'a str]);

fn publisher_form(issuer: &str, grants: &[FormGrant], csrf: &str) -> String {
    let mut form = form_urlencoded::Serializer::new(String::new());
    form.append_pair("issuer", issuer);
    form.append_pair("claim-key", "repository");
    form.append_pair("claim-value", "me/repo");
    form.append_pair("scope", "read");
    for (kind, pattern, actions) in grants {
        form.append_pair("grant-kind", kind);
        form.append_pair("grant-pattern", pattern);
        for action in *actions {
            form.append_pair("grant-action", action);
        }
    }
    form.append_pair("lifetime", "15m");
    form.append_pair("csrf", csrf);
    form.finish()
}

async fn publishers(app: &TestApp, client_id: &str) -> Vec<TrustedPublisher> {
    app.state
        .db
        .trusted_publishers()
        .for_client(client_id)
        .await
        .unwrap()
}

#[tokio::test]
async fn an_administrator_sets_a_clients_schema() {
    let app = admin_app().await;

    let blank = app.server.get("/clients/pkg/grants-schema").await;
    assert_eq!(blank.status_code(), StatusCode::OK);

    // A refused schema is shown back, and stores nothing.
    let cases: Vec<(Vec<FormKind>, &str, &str)> = vec![
        (vec![], "", "at least one kind of thing or one role"),
        (
            vec![("a b", "repository", &["read"])],
            "",
            "not a kind name",
        ),
        (vec![("repo", "glob", &["read"])], "", "not a pattern type"),
        (
            vec![("repo", "repository", &["", " "])],
            "",
            "at least one action",
        ),
        (
            vec![("repo", "repository", &["read=1"])],
            "",
            "not an action name",
        ),
        (
            vec![
                ("repo", "repository", &["read"]),
                ("repo", "dns-host", &["read"]),
            ],
            "",
            "more than once",
        ),
        (
            vec![("repo", "repository", &["read"])],
            "host",
            "not one of the kinds",
        ),
    ];
    for (kinds, default, reason) in cases {
        let refused = app
            .server
            .post("/clients/pkg/grants-schema")
            .content_type("application/x-www-form-urlencoded")
            .text(schema_form(&kinds, default, &app.csrf()))
            .await;
        assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST, "{reason}");
        assert!(refused.text().contains(reason), "{reason}");
        assert!(
            app.state
                .db
                .grant_schemas()
                .get("pkg")
                .await
                .unwrap()
                .is_none()
        );
    }

    let saved = app
        .server
        .post("/clients/pkg/grants-schema")
        .content_type("application/x-www-form-urlencoded")
        .text(schema_form(
            &[
                ("repository", "repository", &["read", "publish"]),
                ("host", "dns-host", &["read", "deploy"]),
            ],
            "repository",
            &app.csrf(),
        ))
        .await;
    assert!(saved.status_code().is_redirection());

    let schema = app
        .state
        .db
        .grant_schemas()
        .get("pkg")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(schema.default_name(), Some("repository"));
    assert_eq!(
        schema.get("repository").unwrap().actions,
        ["read", "publish"]
    );
    assert_eq!(schema.get("host").unwrap().pattern, PatternKind::DnsHost);
    assert_eq!(schema.get("host").unwrap().actions, ["read", "deploy"]);

    let page = app.server.get("/clients/pkg/").await.text();
    assert!(
        page.contains(r#"<span class="token">deploy</span>"#),
        "{page}"
    );
    let form = app.server.get("/clients/pkg/grants-schema").await.text();
    assert!(
        form.contains(r#"name="kind-action" value="read""#),
        "{form}"
    );
    assert!(
        form.contains(r#"name="kind-action" value="publish""#),
        "{form}"
    );
}

/// A schema change cannot strand a grant a publisher holds.
#[tokio::test]
async fn a_schema_cannot_drop_what_a_publisher_holds() {
    let app = admin_app().await;
    app.state
        .db
        .grant_schemas()
        .set("pkg", &repositories(), false)
        .await
        .unwrap();
    let issuer = issuer_name(&app);
    let created = app
        .server
        .post("/clients/pkg/publishers/new")
        .content_type("application/x-www-form-urlencoded")
        .text(publisher_form(
            &issuer,
            &[("repository", "me/*", &["publish"])],
            &app.csrf(),
        ))
        .await;
    assert!(created.status_code().is_redirection());

    let refused = app
        .server
        .post("/clients/pkg/grants-schema")
        .content_type("application/x-www-form-urlencoded")
        .text(schema_form(
            &[("repository", "repository", &["read"])],
            "repository",
            &app.csrf(),
        ))
        .await;
    assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
    assert!(refused.text().contains("would no longer fit"));
    let schema = app
        .state
        .db
        .grant_schemas()
        .get("pkg")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(schema, repositories());
}

#[tokio::test]
async fn grants_are_set_on_a_publishers_form() {
    let app = admin_app().await;
    let issuer = issuer_name(&app);

    // Without a schema there is nothing to check a grant against.
    let page = app.server.get("/clients/pkg/publishers/new").await.text();
    assert!(page.contains("no grants schema"), "{page}");
    let refused = app
        .server
        .post("/clients/pkg/publishers/new")
        .content_type("application/x-www-form-urlencoded")
        .text(publisher_form(
            &issuer,
            &[("repository", "me/*", &["read"])],
            &app.csrf(),
        ))
        .await;
    assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
    assert!(publishers(&app, "pkg").await.is_empty());

    app.state
        .db
        .grant_schemas()
        .set("pkg", &repositories(), false)
        .await
        .unwrap();
    let page = app.server.get("/clients/pkg/publishers/new").await.text();
    assert!(page.contains("/clients/pkg/grants/row"), "{page}");

    let bad_grants: [FormGrant; 4] = [
        ("repository", "me/*", &[]),
        ("repository", "me/*", &["deploy"]),
        ("nope", "me/*", &["read"]),
        ("repository", "not a repo", &["read"]),
    ];
    for bad in bad_grants {
        let refused = app
            .server
            .post("/clients/pkg/publishers/new")
            .content_type("application/x-www-form-urlencoded")
            .text(publisher_form(&issuer, &[bad], &app.csrf()))
            .await;
        assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST, "{bad:?}");
        assert!(refused.text().contains("Invalid grant"), "{bad:?}");
    }
    assert!(publishers(&app, "pkg").await.is_empty());

    // Blank rows are skipped, and the grants are stored as they are carried in a token.
    let created = app
        .server
        .post("/clients/pkg/publishers/new")
        .content_type("application/x-www-form-urlencoded")
        .text(publisher_form(
            &issuer,
            &[
                ("repository", "", &[]),
                ("repository", "me/*", &["publish", "read"]),
            ],
            &app.csrf(),
        ))
        .await;
    assert!(created.status_code().is_redirection());
    let publisher = publishers(&app, "pkg").await.remove(0);
    assert_eq!(
        publisher.grants,
        [Detail {
            kind: "repository".into(),
            identifier: "me/*".into(),
            actions: vec!["read".into(), "publish".into()],
        }]
    );

    // The edit form shows them back, and an edit can change them.
    let path = format!("/clients/pkg/publishers/{}", publisher.id);
    let page = app.server.get(&path).await.text();
    assert!(
        page.contains(r#"name="grant-pattern" value="me&#x2f;*""#),
        "{page}"
    );
    assert!(page.contains(r#"value="read" checked"#), "{page}");
    let edited = app
        .server
        .post(&path)
        .content_type("application/x-www-form-urlencoded")
        .text(publisher_form(
            &issuer,
            &[("repository", "me/app", &["read"])],
            &app.csrf(),
        ))
        .await;
    assert!(edited.status_code().is_redirection());
    assert_eq!(
        publishers(&app, "pkg").await[0].grants[0].identifier,
        "me/app"
    );

    // Saving with none clears them.
    let cleared = app
        .server
        .post(&path)
        .content_type("application/x-www-form-urlencoded")
        .text(publisher_form(&issuer, &[], &app.csrf()))
        .await;
    assert!(cleared.status_code().is_redirection());
    assert!(publishers(&app, "pkg").await[0].grants.is_empty());
}

/// The editor asks for a row to add, and for the actions of a kind when the kind changes.
#[tokio::test]
async fn the_grants_editor_fetches_rows_and_actions() {
    let app = admin_app().await;
    let schema = repositories().kind("host", PatternKind::DnsHost, ["deploy"]);

    // Without a schema there is nothing to offer.
    for path in [
        "/clients/pkg/grants/row",
        "/clients/pkg/grants/actions?grant-kind=repository",
    ] {
        assert_eq!(
            app.server.get(path).await.status_code(),
            StatusCode::NOT_FOUND
        );
    }

    app.state
        .db
        .grant_schemas()
        .set("pkg", &schema, false)
        .await
        .unwrap();
    let row = app.server.get("/clients/pkg/grants/row").await;
    assert_eq!(row.status_code(), StatusCode::OK);
    let row = row.text();
    // The default kind is chosen, and its actions are offered, with the others for the select.
    assert!(
        row.contains(r#"<option value="repository" selected>"#),
        "{row}"
    );
    assert!(row.contains(r#"<option value="host" >"#), "{row}");
    assert!(
        row.contains(r#"value="publish""#) && !row.contains(r#"value="deploy""#),
        "{row}"
    );
    assert!(row.contains("/clients/pkg/grants/actions"), "{row}");

    let actions = app
        .server
        .get("/clients/pkg/grants/actions?grant-kind=host")
        .await;
    assert_eq!(actions.status_code(), StatusCode::OK);
    let actions = actions.text();
    assert!(
        actions.contains(r#"value="deploy""#) && !actions.contains(r#"value="read""#),
        "{actions}"
    );
    assert_eq!(
        app.server
            .get("/clients/pkg/grants/actions?grant-kind=nope")
            .await
            .status_code(),
        StatusCode::NOT_FOUND
    );
}

/// The schema editor asks for a kind to add, and for an action to add to it.
#[tokio::test]
async fn the_schema_editor_fetches_kinds_and_actions() {
    let app = admin_app().await;

    let kind = app.server.get("/clients/pkg/grants-schema/kind").await;
    assert_eq!(kind.status_code(), StatusCode::OK);
    let kind = kind.text();
    assert!(kind.contains(r#"name="kind-name""#), "{kind}");
    assert!(kind.contains(r#"<option value="dns-host" >"#), "{kind}");
    assert!(kind.contains("/clients/pkg/grants-schema/action"), "{kind}");

    let action = app.server.get("/clients/pkg/grants-schema/action").await;
    assert_eq!(action.status_code(), StatusCode::OK);
    assert!(action.text().contains(r#"name="kind-action""#));
}

/// A form that cannot show grants (the client has no schema) must not clear the ones a
/// publisher holds, as saving it says nothing about them.
#[tokio::test]
async fn a_form_without_a_schema_keeps_the_grants_it_cannot_show() {
    let app = admin_app().await;
    let issuer = issuer_name(&app);
    let publisher = TrustedPublisher {
        id: crate::models::PublisherId::generate(),
        issuer: issuer.parse().unwrap(),
        client_id: "pkg".into(),
        claims: [("repository".to_owned(), "me/repo".to_owned())].into(),
        scopes: "read".parse().unwrap(),
        grants: vec![Detail {
            kind: "repository".into(),
            identifier: "me/*".into(),
            actions: vec!["read".into()],
        }],
        lifetime: std::time::Duration::from_secs(60),
        created_at: jiff::Timestamp::now(),
    };
    app.state
        .db
        .trusted_publishers()
        .store(&publisher)
        .await
        .unwrap();

    let path = format!("/clients/pkg/publishers/{}", publisher.id);
    let edited = app
        .server
        .post(&path)
        .content_type("application/x-www-form-urlencoded")
        .text(publisher_form(&issuer, &[], &app.csrf()))
        .await;
    assert!(edited.status_code().is_redirection());
    let kept = publishers(&app, "pkg").await.remove(0);
    assert_eq!(kept.grants, publisher.grants);
}

#[tokio::test]
async fn the_overview_lists_and_filters_grants() {
    let app = admin_app().await;
    let issuer: crate::models::TrustedIssuer = issuer_name(&app).parse().unwrap();
    let hosts = Schema::new().kind("host", PatternKind::DnsHost, ["read", "deploy"]);
    app.state
        .db
        .grant_schemas()
        .set("pkg", &repositories(), false)
        .await
        .unwrap();
    app.state
        .db
        .grant_schemas()
        .set("ops", &hosts, false)
        .await
        .unwrap();

    let store = |client: &str, kind: &str, identifier: &str, actions: &[&str]| {
        let publisher = TrustedPublisher {
            id: crate::models::PublisherId::generate(),
            issuer: issuer.clone(),
            client_id: client.to_owned(),
            claims: [("repository".to_owned(), "me/repo".to_owned())].into(),
            scopes: "read".parse().unwrap(),
            grants: vec![Detail {
                kind: kind.into(),
                identifier: identifier.into(),
                actions: actions.iter().map(|a| (*a).into()).collect(),
            }],
            lifetime: std::time::Duration::from_secs(60),
            created_at: jiff::Timestamp::now(),
        };
        let db = app.state.db.clone();
        async move { db.trusted_publishers().store(&publisher).await.unwrap() }
    };
    store("pkg", "repository", "me/*", &["read"]).await;
    store("pkg", "repository", "other/app", &["publish"]).await;
    store("ops", "host", "*.example.com", &["deploy"]).await;
    // One with no grants, which is counted and not listed.
    let mut bare = publishers(&app, "pkg").await.remove(0);
    bare.id = crate::models::PublisherId::generate();
    bare.grants.clear();
    app.state
        .db
        .trusted_publishers()
        .store(&bare)
        .await
        .unwrap();

    let all = app.server.get("/grants").await;
    assert_eq!(all.status_code(), StatusCode::OK);
    let text = all.text();
    for shown in [
        "me&#x2f;*",
        "other&#x2f;app",
        "*.example.com",
        "1 trusted publisher holds no grants",
    ] {
        assert!(text.contains(shown), "{shown}: {text}");
    }

    let ops = app.server.get("/grants?client=ops").await.text();
    assert!(
        ops.contains("*.example.com") && !ops.contains("other&#x2f;app"),
        "{ops}"
    );

    let hosts_only = app.server.get("/grants?kind=host").await.text();
    assert!(hosts_only.contains("*.example.com") && !hosts_only.contains("me&#x2f;*"));

    // `Covers` answers who may touch a name.
    let covers = app.server.get("/grants?target=me%2Fapp").await.text();
    assert!(covers.contains("me&#x2f;*"), "{covers}");
    assert!(
        !covers.contains("other&#x2f;app") && !covers.contains("*.example.com"),
        "{covers}"
    );
    let host = app.server.get("/grants?target=a.example.com").await.text();
    assert!(
        host.contains("*.example.com") && !host.contains("me&#x2f;*"),
        "{host}"
    );
}

#[tokio::test]
async fn the_grants_pages_are_for_administrators() {
    let mut app = admin_app().await;
    app.seed_account("user@example.com", PASSWORD, false).await;
    app.server.clear_cookies();
    app.login("user@example.com", PASSWORD).await;

    for path in [
        "/clients/pkg/grants-schema/kind",
        "/clients/pkg/grants-schema/action",
        "/grants",
        "/clients/pkg/grants-schema",
        "/clients/pkg/grants/row",
        "/clients/pkg/grants/actions?grant-kind=repository",
    ] {
        assert_eq!(
            app.server.get(path).await.status_code(),
            StatusCode::FORBIDDEN
        );
    }
    let saved = app
        .server
        .post("/clients/pkg/grants-schema")
        .content_type("application/x-www-form-urlencoded")
        .text(schema_form(
            &[("repository", "repository", &["read"])],
            "",
            &app.csrf(),
        ))
        .await;
    assert_eq!(saved.status_code(), StatusCode::FORBIDDEN);
    assert!(
        app.state
            .db
            .grant_schemas()
            .get("pkg")
            .await
            .unwrap()
            .is_none()
    );
}

//! End-to-end tests for the administrator's registrar pages.

use axum::http::StatusCode;

use super::support::TestApp;
use crate::auth::registrar;
use crate::clients::ClientScopes;
use crate::models::Owner;
use crate::models::{Ceiling, Namespaces, Operation, Operations, Registrar, RegistrarId};

const DOMAIN: &str = "app.example.com";

fn ceiling() -> Ceiling {
    Ceiling {
        service_scopes: "read".parse().unwrap(),
        capabilities: Default::default(),
        resources: Vec::new(),
        redirect_hosts: vec![DOMAIN.into()],
        confidential: true,
        public: false,
        service_secret: false,
    }
}

/// A registrar and its credential, made without the page.
async fn make(
    app: &TestApp,
    name: &str,
    namespaces: &str,
    operations: &[Operation],
    ceiling: Ceiling,
) -> (Registrar, String) {
    let registrar = Registrar {
        id: RegistrarId::generate(),
        name: name.into(),
        namespaces: namespaces.parse::<Namespaces>().unwrap(),
        ceiling,
        namespace_ceilings: Default::default(),
        operations: Operations::new(operations.iter().copied()),
        created_at: app.state.db.clock().now(),
        expires_at: None,
        revoked_at: None,
    };
    assert!(app.state.db.registrars().create(&registrar).await.unwrap());
    let (_, secret) = registrar::issue(&app.state.db, &registrar, "initial", None)
        .await
        .unwrap();
    (registrar, secret.revealed().to_owned())
}

/// A client as the registrar would have made it.
async fn make_client(app: &TestApp, registrar: &Registrar, namespace: &str, id: &str) {
    app.state
        .clients
        .register_client_for(
            id,
            &[DOMAIN.to_owned()],
            "A client",
            true,
            ClientScopes::default(),
            Some(&Owner {
                namespace: namespace.to_owned(),
                registrar: registrar.id,
            }),
            false,
        )
        .await
        .unwrap();
}

async fn audit(app: &TestApp) -> Vec<(String, String, String)> {
    let events = app.state.db.audit().recent(100).await.unwrap();
    events
        .into_iter()
        .rev()
        .map(|e| (e.actor, e.action, e.target))
        .collect()
}

const PASSWORD: &str = "pw-12345678";

async fn admin(app: &TestApp) {
    app.seed_account("admin@example.com", PASSWORD, true).await;
    app.login("admin@example.com", PASSWORD).await;
}

fn form<'a>(csrf: &'a str, name: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("name", name),
        ("namespace", "bintainer"),
        ("rotate_secret", "on"),
        ("redirect_host", "app.example.com"),
        ("redirect_host", "*.apps.example.com"),
        ("redirect_host", " "),
        ("confidential", "on"),
        ("service_scope", "read"),
        ("credential_days", "30"),
        ("csrf", csrf),
    ]
}

#[tokio::test]
async fn an_administrator_sets_up_a_registrar_and_sees_its_credential_once() {
    let app = TestApp::spawn().await;
    admin(&app).await;

    let page = app.server.get("/registrars/new").await;
    assert_eq!(page.status_code(), StatusCode::OK);

    let made = app
        .server
        .post("/registrars/new")
        .form(&form(&app.csrf(), "host-a"))
        .await;
    assert_eq!(made.status_code(), StatusCode::OK);
    let html = made.text();
    let start = html.find(registrar::PREFIX).expect(&html);
    let token: String = html[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .collect();

    // What the form said is what the registrar holds.
    let db = &app.state.db;
    let held = db
        .registrars()
        .get_by_name("host-a")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.namespaces.to_string(), "bintainer");
    assert!(held.operations.allows(Operation::RotateSecret));
    assert!(!held.operations.allows(Operation::Delete));
    assert_eq!(
        held.ceiling.redirect_hosts,
        ["app.example.com", "*.apps.example.com"]
    );
    assert!(held.ceiling.confidential && !held.ceiling.public);
    let (authenticated, _) = registrar::authenticate(db, &token).await.unwrap();
    assert_eq!(authenticated.id, held.id);

    // Only the hash is kept: the registrar's page does not show the credential again.
    let page = app.server.get(&format!("/registrars/{}", held.id)).await;
    assert_eq!(page.status_code(), StatusCode::OK);
    assert!(!page.text().contains(&token));
    let list = app.server.get("/registrars").await.text();
    assert!(list.contains("host-a") && list.contains("active"), "{list}");

    assert!(audit(&app).await.iter().any(
        |(_, action, target)| action == "registrar.create" && target == "registrar host-a"
    ));
}

/// A list is one input to a name, so a row of two names is refused and not quietly split, and
/// each row is its own namespace and scope.
#[tokio::test]
async fn each_namespace_and_scope_is_its_own_input() {
    let app = TestApp::spawn().await;
    admin(&app).await;

    let csrf = app.csrf();
    for crowded in [("namespace", "one two"), ("namespace", "one,two")] {
        let mut bad = form(&csrf, "host-a");
        bad.push(crowded);
        let refused = app.server.post("/registrars/new").form(&bad).await;
        assert_eq!(
            refused.status_code(),
            StatusCode::BAD_REQUEST,
            "{crowded:?}"
        );
        assert!(refused.text().contains("must be one name"), "{crowded:?}");
    }
    let mut scopes = form(&csrf, "host-a");
    scopes.push(("service_scope", "read publish"));
    let refused = app.server.post("/registrars/new").form(&scopes).await;
    assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
    assert!(app.state.db.registrars().list().await.unwrap().is_empty());

    // The refused form is shown again with a row for each.
    let mut again = form(&csrf, "host-a");
    again.push(("namespace", "second"));
    again.push(("namespace", "not a name"));
    let refused = app.server.post("/registrars/new").form(&again).await.text();
    assert!(
        refused.contains(r#"name="namespace" value="bintainer""#),
        "{refused}"
    );
    assert!(
        refused.contains(r#"name="namespace" value="second""#),
        "{refused}"
    );

    let mut good = form(&csrf, "host-a");
    good.push(("namespace", "second"));
    good.push(("service_scope", "publish"));
    let made = app.server.post("/registrars/new").form(&good).await;
    assert_eq!(made.status_code(), StatusCode::OK);
    let held = app
        .state
        .db
        .registrars()
        .get_by_name("host-a")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.namespaces.to_string(), "bintainer second");
    assert_eq!(held.ceiling.service_scopes.to_string(), "read publish");
}

#[tokio::test]
async fn a_refused_form_is_shown_again_and_makes_nothing() {
    let app = TestApp::spawn().await;
    admin(&app).await;

    let csrf = app.csrf();
    let mut bad = form(&csrf, "host-a");
    bad.push(("namespace", "Not A Namespace"));
    bad.retain(|(key, value)| *key != "namespace" || *value != "bintainer");
    let refused = app.server.post("/registrars/new").form(&bad).await;
    assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
    assert!(refused.text().contains("host-a"));
    assert!(app.state.db.registrars().list().await.unwrap().is_empty());

    let mut days = form(&csrf, "host-a");
    days.push(("expires_in_days", "soon"));
    let refused = app.server.post("/registrars/new").form(&days).await;
    assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
    assert!(app.state.db.registrars().list().await.unwrap().is_empty());

    let forged = app
        .server
        .post("/registrars/new")
        .form(&form("forged", "host-a"))
        .await;
    assert_eq!(forged.status_code(), StatusCode::BAD_REQUEST);
    assert!(app.state.db.registrars().list().await.unwrap().is_empty());
}

#[tokio::test]
async fn only_an_administrator_uses_the_pages() {
    let app = TestApp::spawn().await;
    let (registrar, _) = make(&app, "host-a", "bintainer", &[], ceiling()).await;
    app.seed_account("user@example.com", PASSWORD, false).await;
    app.login("user@example.com", PASSWORD).await;

    for path in [
        "/registrars".to_string(),
        "/registrars/new".to_string(),
        format!("/registrars/{}", registrar.id),
        format!("/registrars/{}/revoke", registrar.id),
    ] {
        let response = app.server.get(&path).await;
        assert_eq!(response.status_code(), StatusCode::FORBIDDEN, "{path}");
    }
    let response = app
        .server
        .post(&format!("/registrars/{}/revoke", registrar.id))
        .form(&[("csrf", app.csrf().as_str()), ("reason", "x")])
        .await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
    let held = app.state.db.registrars().get(registrar.id).await.unwrap();
    assert!(held.unwrap().revoked_at.is_none());
}

#[tokio::test]
async fn credentials_are_added_and_revoked_one_by_one() {
    let app = TestApp::spawn().await;
    let (held, token) = make(&app, "host-a", "bintainer", &[], ceiling()).await;
    admin(&app).await;
    let db = &app.state.db;

    let added = app
        .server
        .post(&format!("/registrars/{}/credentials", held.id))
        .form(&[("name", "second"), ("days", "7"), ("csrf", &app.csrf())])
        .await;
    assert_eq!(added.status_code(), StatusCode::OK);
    let html = added.text();
    let start = html.find(registrar::PREFIX).expect(&html);
    let second: String = html[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .collect();
    assert!(registrar::authenticate(db, &second).await.is_ok());

    let credentials = db.registrars().credentials(held.id).await.unwrap();
    let first = credentials.iter().find(|c| c.name != "second").unwrap();
    let revoked = app
        .server
        .post(&format!(
            "/registrars/{}/credentials/{}/revoke",
            held.id, first.id
        ))
        .form(&[("csrf", app.csrf())])
        .await;
    assert_eq!(revoked.status_code(), StatusCode::SEE_OTHER);

    // Only that credential stopped, and the registrar did not.
    assert!(registrar::authenticate(db, &token).await.is_err());
    assert!(registrar::authenticate(db, &second).await.is_ok());
    assert!(
        db.registrars()
            .get(held.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );
}

#[tokio::test]
async fn revoking_shows_what_it_will_disable_then_does_it_and_enabling_is_separate() {
    let app = TestApp::spawn().await;
    let (held, token) = make(&app, "host-a", "bintainer", &Operation::ALL, ceiling()).await;
    for id in ["bintainer.users", "bintainer.device"] {
        make_client(&app, &held, "bintainer", id).await;
    }
    app.register_client("admin-made", DOMAIN, "Admin's", true)
        .await;
    admin(&app).await;
    let db = &app.state.db;

    let preview = app
        .server
        .get(&format!("/registrars/{}/revoke", held.id))
        .await
        .text();
    assert!(preview.contains("bintainer.users"), "{preview}");
    assert!(preview.contains("bintainer.device"), "{preview}");
    assert!(!preview.contains("admin-made"), "{preview}");
    // Looking changed nothing.
    assert!(
        db.registrars()
            .get(held.id)
            .await
            .unwrap()
            .unwrap()
            .is_active(db.clock().now())
    );
    assert!(
        db.clients()
            .get("bintainer.users")
            .await
            .unwrap()
            .unwrap()
            .disabled_at
            .is_none()
    );

    let done = app
        .server
        .post(&format!("/registrars/{}/revoke", held.id))
        .form(&[("csrf", app.csrf()), ("reason", "stolen".to_owned())])
        .await;
    assert_eq!(done.status_code(), StatusCode::SEE_OTHER);

    assert!(registrar::authenticate(db, &token).await.is_err());
    for id in ["bintainer.users", "bintainer.device"] {
        let client = db.clients().get(id).await.unwrap().unwrap();
        assert!(client.disabled_at.is_some(), "{id}");
        assert_eq!(client.disabled_reason.as_deref(), Some("stolen"));
    }
    assert!(
        db.clients()
            .get("admin-made")
            .await
            .unwrap()
            .unwrap()
            .disabled_at
            .is_none()
    );
    let page = app
        .server
        .get(&format!("/registrars/{}", held.id))
        .await
        .text();
    assert!(
        page.contains("revoked") && page.contains("stolen"),
        "{page}"
    );

    // Enabling replaces the secret, which is shown once.
    let before = db.clients().get("bintainer.users").await.unwrap().unwrap();
    let enabled = app
        .server
        .post("/clients/bintainer.users/enable")
        .form(&[("csrf", app.csrf())])
        .await;
    assert_eq!(enabled.status_code(), StatusCode::OK);
    assert!(enabled.text().contains("Client Enabled"));
    let after = db.clients().get("bintainer.users").await.unwrap().unwrap();
    assert!(after.disabled_at.is_none());
    assert_ne!(
        before.client_secret.unwrap().as_phc().to_string(),
        after.client_secret.unwrap().as_phc().to_string()
    );

    // Or keeps it, and goes back where the form said, if that is on this site.
    let kept = app
        .server
        .post("/clients/bintainer.device/enable")
        .form(&[
            ("csrf", app.csrf()),
            ("keep_secret", "on".to_owned()),
            ("back", "//elsewhere.example".to_owned()),
        ])
        .await;
    assert_eq!(kept.status_code(), StatusCode::SEE_OTHER);
    assert_eq!(kept.header("location"), "/clients");
    assert!(
        db.clients()
            .get("bintainer.device")
            .await
            .unwrap()
            .unwrap()
            .disabled_at
            .is_none()
    );

    let actions: Vec<_> = audit(&app).await.into_iter().map(|e| e.1).collect();
    assert!(
        actions.contains(&"registrar.revoke".to_owned()),
        "{actions:?}"
    );
    assert!(
        actions.iter().filter(|a| *a == "client.enable").count() == 2,
        "{actions:?}"
    );
}

#[tokio::test]
async fn an_administrator_edits_operations_and_ceiling_even_to_raise_them() {
    let app = TestApp::spawn().await;
    let (held, _) = make(&app, "host-a", "bintainer", &[], ceiling()).await;
    admin(&app).await;
    let url = format!("/registrars/{}/edit", held.id);

    // The form starts from what the registrar holds.
    let page = app.server.get(&url).await;
    assert_eq!(page.status_code(), StatusCode::OK);
    assert!(page.text().contains(DOMAIN));

    // A ceiling which lets it make nothing is refused, and changes nothing.
    let refused = app
        .server
        .post(&url)
        .form(&[("redirect_host", DOMAIN), ("csrf", &app.csrf())])
        .await;
    assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
    let db = &app.state.db;
    let same = db.registrars().get(held.id).await.unwrap().unwrap();
    assert_eq!(same.ceiling, held.ceiling);

    // Raising both is allowed.
    let saved = app
        .server
        .post(&url)
        .form(&[
            ("delete", "on"),
            ("redirect_host", DOMAIN),
            ("redirect_host", "*.apps.example.com"),
            ("confidential", "on"),
            ("public", "on"),
            ("service_scope", "read"),
            ("service_scope", "write"),
            ("device", "on"),
            ("audit", "on"),
            ("csrf", &app.csrf()),
        ])
        .await;
    assert_eq!(saved.status_code(), StatusCode::SEE_OTHER);
    let now = db.registrars().get(held.id).await.unwrap().unwrap();
    assert!(now.operations.allows(Operation::Delete));
    assert!(!now.operations.allows(Operation::Publishers));
    assert_eq!(now.ceiling.redirect_hosts.len(), 2);
    assert!(now.ceiling.public && now.ceiling.confidential);
    assert_eq!(now.ceiling.service_scopes.iter().count(), 2);
    assert_eq!(
        now.ceiling.capabilities.to_string(),
        "bastion:admin:device bastion:admin:audit:append"
    );
    // Both boxes are ticked when the form is next opened, so saving it keeps them.
    let form = app.server.get(&url).await.text();
    for name in ["device", "audit"] {
        let ticked = format!("name=\"{name}\" id=\"{name}\" checked");
        assert!(form.contains(&ticked), "{form}");
    }
    assert_eq!(now.name, "host-a");
    assert_eq!(now.namespaces.to_string(), "bintainer");

    assert!(
        audit(&app)
            .await
            .iter()
            .any(|(_, action, target)| action == "registrar.update" && target == "registrar host-a")
    );
}

#[tokio::test]
async fn the_ceiling_form_takes_resources() {
    let app = TestApp::spawn().await;
    admin(&app).await;

    let csrf = app.csrf();
    let mut fields = form(&csrf, "host-a");
    fields.extend([
        ("resource", "https://api.example.com"),
        // A row left blank is dropped.
        ("resource", " "),
    ]);
    let made = app.server.post("/registrars/new").form(&fields).await;
    assert_eq!(made.status_code(), StatusCode::OK, "{}", made.text());
    let held = app
        .state
        .db
        .registrars()
        .get_by_name("host-a")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.ceiling.resources, ["https://api.example.com"]);
    let page = app
        .server
        .get(&format!("/registrars/{}", held.id))
        .await
        .text();
    assert!(page.contains("https:&#x2f;&#x2f;api.example.com"), "{page}");

    // One which is not a URI is refused, and no registrar is made.
    let csrf = app.csrf();
    let mut fields = form(&csrf, "host-b");
    fields.push(("resource", "api"));
    let refused = app.server.post("/registrars/new").form(&fields).await;
    assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
    assert!(
        app.state
            .db
            .registrars()
            .get_by_name("host-b")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn the_pages_leave_out_a_ceiling_which_comes_from_files() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("host.toml"),
        "[[ceiling]]\nnamespace = \"bintainer\"\nredirect_hosts = [\"files.example.com\"]\n\
         confidential = true\n",
    )
    .unwrap();
    let path = directory.path().to_owned();
    let builder = crate::testing::TestApp::builder().configure(move |config| {
        config.registrar.files.insert("bintainer".into(), path);
    });
    let app = TestApp::from_builder(builder).await;
    admin(&app).await;

    // A new one needs no ceiling.
    let made = app
        .server
        .post("/registrars/new")
        .form(&[
            ("name", "host-a"),
            ("namespace", "bintainer"),
            ("credential_days", "30"),
            ("csrf", &app.csrf()),
        ])
        .await;
    assert_eq!(made.status_code(), StatusCode::OK, "{}", made.text());
    let held = app
        .state
        .db
        .registrars()
        .get_by_name("host-a")
        .await
        .unwrap()
        .unwrap();

    let page = app.server.get(&format!("/registrars/{}", held.id)).await;
    let html = page.text();
    assert!(html.contains("files.example.com"), "{html}");
    assert!(html.contains("host.toml"), "{html}");

    let edit = app
        .server
        .get(&format!("/registrars/{}/edit", held.id))
        .await;
    assert!(!edit.text().contains("name=\"redirect_host\""));

    // Saving the operations leaves the unused ceiling alone.
    let saved = app
        .server
        .post(&format!("/registrars/{}/edit", held.id))
        .form(&[("delete", "on"), ("csrf", &app.csrf())])
        .await;
    assert_eq!(
        saved.status_code(),
        StatusCode::SEE_OTHER,
        "{}",
        saved.text()
    );
    let after = app
        .state
        .db
        .registrars()
        .get(held.id)
        .await
        .unwrap()
        .unwrap();
    assert!(after.operations.allows(Operation::Delete));
    assert_eq!(after.ceiling, held.ceiling);
}

#[tokio::test]
async fn a_registrars_page_shows_its_keys() {
    let directory = tempfile::tempdir().unwrap();
    let (key, _) = bastion_api::registrar_key::RegistrarKey::generate().unwrap();
    let text = format!(
        "[[key]]\nregistrar = \"host-a\"\nnamespace = \"prd.app\"\npublic_key = \"\"\"\n{}\"\"\"\n\
         [[ceiling]]\nnamespace = \"prd\"\nredirect_hosts = [\"{DOMAIN}\"]\n\
         [[ceiling]]\nnamespace = \"prd.app\"\nconfidential = true\npublic = true\n",
        key.public().to_pem().unwrap()
    );
    std::fs::write(directory.path().join("app.toml"), &text).unwrap();
    let path = directory.path().to_owned();
    let builder = crate::testing::TestApp::builder().configure(move |config| {
        config.registrar.files.insert("prd".into(), path);
    });
    let app = TestApp::from_builder(builder).await;
    admin(&app).await;
    let (registrar, _) = make(&app, "host-a", "prd", &[], Ceiling::default()).await;
    // The service's own entry allows it, which the one for `prd` does not.
    make_client(&app, &registrar, "prd", "prd.app").await;

    let page = async || {
        app.server
            .get(&format!("/registrars/{}", registrar.id))
            .await
            .text()
    };
    let html = page().await;
    assert!(html.contains(key.public().thumbprint()), "{html}");
    assert!(!html.contains("over the ceiling"), "{html}");

    std::fs::write(directory.path().join("copy.toml"), &text).unwrap();
    let html = page().await;
    assert!(html.contains("more than one entry has it"), "{html}");
    assert!(html.contains("over the ceiling"), "{html}");
}

#[tokio::test]
async fn a_ceiling_for_a_namespace_adds_to_the_registrars_there_and_inside() {
    let app = TestApp::spawn().await;
    admin(&app).await;
    let (registrar, _) = make(&app, "host-a", "bintainer", &Operation::ALL, ceiling()).await;
    let base = format!("/registrars/{}", registrar.id);
    let held = async || {
        app.state
            .db
            .registrars()
            .get(registrar.id)
            .await
            .unwrap()
            .unwrap()
    };
    let add = async |namespace: &str| {
        app.server
            .post(&format!("{base}/add-ceiling"))
            .form(&[
                ("namespace", namespace),
                ("resource", "https://api.example.com"),
                ("public", "on"),
                ("csrf", &app.csrf()),
            ])
            .await
    };

    let outside = add("other").await;
    assert_eq!(outside.status_code(), StatusCode::BAD_REQUEST);
    assert!(held().await.namespace_ceilings.is_empty());

    let added = add("bintainer.ci").await;
    assert_eq!(
        added.status_code(),
        StatusCode::SEE_OTHER,
        "{}",
        added.text()
    );
    let now = held().await;
    let inside = now.ceiling_for("bintainer.ci.runner");
    assert_eq!(inside.resources, ["https://api.example.com"]);
    assert!(inside.public && inside.confidential);
    assert_eq!(now.ceiling_for("bintainer"), ceiling());
    assert!(app.server.get(&base).await.text().contains("bintainer.ci"));

    // Editing the operations keeps it.
    let saved = app
        .server
        .post(&format!("{base}/edit"))
        .form(&[
            ("redirect_host", DOMAIN),
            ("confidential", "on"),
            ("csrf", &app.csrf()),
        ])
        .await;
    assert_eq!(
        saved.status_code(),
        StatusCode::SEE_OTHER,
        "{}",
        saved.text()
    );
    assert_eq!(held().await.namespace_ceilings, now.namespace_ceilings);

    let entry = format!("{base}/ceilings/bintainer.ci");
    assert_eq!(app.server.get(&entry).await.status_code(), StatusCode::OK);
    let removed = app
        .server
        .post(&format!("{entry}/remove"))
        .form(&[("csrf", &app.csrf())])
        .await;
    assert_eq!(removed.status_code(), StatusCode::SEE_OTHER);
    assert!(held().await.namespace_ceilings.is_empty());
    assert!(
        audit(&app)
            .await
            .iter()
            .any(|(_, action, _)| action == "registrar.update")
    );
}

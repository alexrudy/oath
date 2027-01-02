//! Registrar keys through the router: see "Keys in ceiling files" in `reference/REGISTRARS.md`.

use bastion_api::client::{Client, TokenSource};
use bastion_api::registrar_key::RegistrarKey;
use http::{Method, StatusCode};
use jiff::SignedDuration;
use serde_json::{Value, json};

use super::registrars::{audit, make, send};
use crate::models::{Ceiling, Operation, Registrar};
use crate::testing::TestApp;

const ISSUER: &str = "https://bastion.example.com";
const SHARED: &str = "https://shared.example.com";
const APP: &str = "https://app.example.com";
const OTHER: &str = "https://other.example.com";

/// A Bastion whose `prd` is held by the registrar `host`, and whose ceilings are in files.
struct Fixture {
    app: TestApp,
    directory: tempfile::TempDir,
    registrar: Registrar,
    /// A credential of the registrar.
    bearer: String,
    /// The key for `prd.app`.
    key: RegistrarKey,
}

fn entry(key: &RegistrarKey, registrar: &str, namespace: &str, operations: &str) -> String {
    format!(
        "[[key]]\nregistrar = \"{registrar}\"\nnamespace = \"{namespace}\"\n\
         operations = [{operations}]\npublic_key = '''\n{}'''\n",
        key.public().to_pem().unwrap()
    )
}

fn body(id: &str, resources: &[&str]) -> Value {
    json!({
        "client_id": id, "name": "A client", "domains": ["app.example.com"],
        "confidential": true, "resources": resources,
    })
}

impl Fixture {
    async fn new() -> Self {
        Self::holding("prd", "prd", &Operation::ALL).await
    }

    /// The registrar holds `namespaces`, and the files are for `directory_of`.
    async fn holding(namespaces: &str, directory_of: &str, operations: &[Operation]) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let (path, name) = (directory.path().to_owned(), directory_of.to_owned());
        let app = TestApp::builder()
            .issuer(ISSUER)
            .configure(move |config| {
                config.registrar.files.insert(name, path);
            })
            .build()
            .await;
        let (registrar, bearer) =
            make(&app, "host", namespaces, operations, Ceiling::default()).await;
        let (key, _) = RegistrarKey::generate().unwrap();
        let fx = Self {
            app,
            directory,
            registrar,
            bearer,
            key,
        };
        fx.write(
            "host.toml",
            &format!(
                "[[ceiling]]\nnamespace = \"{directory_of}\"\n\
                 redirect_hosts = [\"*.example.com\"]\nresources = [\"{SHARED}\"]\n\
                 confidential = true\n"
            ),
        );
        fx.write_key("\"rotate_secret\", \"delete\"");
        fx
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.directory.path().join(name), text).unwrap();
    }

    /// The file of `prd.app`: its key, with `operations`, and a resource of its own.
    fn write_key(&self, operations: &str) {
        self.write(
            "app.toml",
            &format!(
                "{}[[ceiling]]\nnamespace = \"prd.app\"\nresources = [\"{APP}\"]\n",
                entry(&self.key, "host", "prd.app", operations)
            ),
        );
    }

    fn token(&self) -> String {
        self.signed_by(&self.key)
    }

    fn signed_by(&self, key: &RegistrarKey) -> String {
        key.sign(ISSUER, self.app.state.db.clock().now())
            .unwrap()
            .revealed()
            .to_owned()
    }

    async fn with(
        &self,
        token: &str,
        namespace: &str,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        send(&self.app, method, path, Some(token), Some(namespace), body).await
    }

    /// A request with the key for `prd.app`.
    async fn call(
        &self,
        namespace: &str,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        self.with(&self.token(), namespace, method, path, body)
            .await
    }

    /// Make `id` in `namespace` with the registrar's credential.
    async fn given(&self, namespace: &str, id: &str) {
        let (status, answer) = self
            .with(
                &self.bearer,
                namespace,
                Method::POST,
                "/api/clients",
                Some(body(id, &[])),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
    }

    async fn list(&self, namespace: &str) -> (StatusCode, Vec<String>) {
        let (status, listed) = self
            .call(namespace, Method::GET, "/api/clients", None)
            .await;
        let ids = listed.as_array().map_or_else(Vec::new, |clients| {
            clients
                .iter()
                .map(|client| client["client_id"].as_str().unwrap().to_owned())
                .collect()
        });
        (status, ids)
    }
}

#[tokio::test]
async fn a_key_makes_the_clients_of_its_service_as_the_registrar() {
    let fx = Fixture::new().await;
    for (namespace, id) in [("prd.app", "prd.app.ci"), ("prd", "prd.app")] {
        let (status, answer) = fx
            .call(
                namespace,
                Method::POST,
                "/api/clients",
                Some(body(id, &[SHARED, APP])),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
        let client = fx.app.state.db.clients().get(id).await.unwrap().unwrap();
        assert_eq!(client.namespace, namespace);
        assert_eq!(client.registrar, Some(fx.registrar.id));
        assert_eq!(
            fx.list(namespace).await,
            (StatusCode::OK, vec![id.to_owned()])
        );
    }
    let (actor, action, _) = audit(&fx.app).await.pop().unwrap();
    assert_eq!(action, "client.register");
    assert!(
        actor.starts_with("registrar host (") && actor.contains(fx.key.public().thumbprint()),
        "{actor}"
    );
}

#[tokio::test]
async fn a_key_reaches_no_other_client() {
    let fx = Fixture::new().await;
    for (namespace, id) in [
        ("prd", "prd.app"),
        ("prd", "prd.other"),
        ("prd", "prd.application"),
        ("prd.other", "prd.other.ci"),
    ] {
        fx.given(namespace, id).await;
    }
    assert_eq!(
        fx.list("prd").await,
        (StatusCode::OK, vec!["prd.app".to_owned()])
    );

    for id in ["prd.other", "prd.application"] {
        let path = format!("/api/clients/{id}");
        let rename = Some(json!({ "name": "Taken" }));
        for (method, path, sent, expected) in [
            (Method::GET, path.clone(), None, StatusCode::NOT_FOUND),
            (Method::PATCH, path.clone(), rename, StatusCode::NOT_FOUND),
            (Method::DELETE, path.clone(), None, StatusCode::NOT_FOUND),
            (
                Method::POST,
                format!("{path}/secret"),
                None,
                StatusCode::NOT_FOUND,
            ),
            (
                Method::PUT,
                path.clone(),
                Some(body(id, &[])),
                StatusCode::FORBIDDEN,
            ),
            (
                Method::POST,
                "/api/clients".to_owned(),
                Some(body(id, &[])),
                StatusCode::FORBIDDEN,
            ),
        ] {
            let (status, answer) = fx.call("prd", method.clone(), &path, sent).await;
            assert_eq!(status, expected, "{method} {path}: {answer}");
        }
    }
    // A new name beside it is no more its own than one which is taken.
    let (status, _) = fx
        .call(
            "prd",
            Method::POST,
            "/api/clients",
            Some(body("prd.app.ci", &[])),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    for namespace in ["prd.other", "prd.application", "stg", "app"] {
        assert_eq!(
            fx.list(namespace).await.0,
            StatusCode::FORBIDDEN,
            "{namespace}"
        );
    }
    assert!(
        audit(&fx.app)
            .await
            .iter()
            .any(|(actor, action, _)| action == "registrar.rejected"
                && actor.contains(fx.key.public().thumbprint()))
    );
}

#[tokio::test]
async fn a_key_cannot_take_what_another_service_is_allowed() {
    let fx = Fixture::new().await;
    fx.write(
        "other.toml",
        &format!("[[ceiling]]\nnamespace = \"prd.other\"\nresources = [\"{OTHER}\"]\n"),
    );
    for (namespace, id) in [("prd", "prd.app"), ("prd.app", "prd.app.ci")] {
        let (status, answer) = fx
            .call(
                namespace,
                Method::POST,
                "/api/clients",
                Some(body(id, &[OTHER])),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{id}: {answer}");
    }
    // The registrar's credential does not get the service's own entry in `prd`.
    let (status, _) = fx
        .with(
            &fx.bearer,
            "prd",
            Method::POST,
            "/api/clients",
            Some(body("prd.app", &[APP])),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_key_may_delete_only_if_it_and_its_registrar_may() {
    let fx = Fixture::new().await;
    let delete = async || {
        fx.call("prd", Method::DELETE, "/api/clients/prd.app", None)
            .await
            .0
    };
    fx.given("prd", "prd.app").await;
    fx.write_key("");
    assert_eq!(delete().await, StatusCode::FORBIDDEN);
    fx.write_key("\"delete\"");
    assert_eq!(delete().await, StatusCode::NO_CONTENT);

    let fx = Fixture::holding("prd", "prd", &[]).await;
    fx.given("prd", "prd.app").await;
    let (status, _) = fx
        .call("prd", Method::DELETE, "/api/clients/prd.app", None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_signed_token_stops_with_its_entry_or_its_registrar() {
    let fx = Fixture::new().await;
    let token = fx.token();
    let status = async || {
        fx.with(&token, "prd.app", Method::GET, "/api/clients", None)
            .await
            .0
    };
    assert_eq!(status().await, StatusCode::OK);

    // The same key in a second entry makes neither work.
    fx.write(
        "copy.toml",
        &entry(&fx.key, "host", "prd.other", "\"delete\""),
    );
    assert_eq!(status().await, StatusCode::UNAUTHORIZED);
    std::fs::remove_file(fx.directory.path().join("copy.toml")).unwrap();
    assert_eq!(status().await, StatusCode::OK);

    std::fs::remove_file(fx.directory.path().join("app.toml")).unwrap();
    assert_eq!(status().await, StatusCode::UNAUTHORIZED);
    fx.write_key("");
    assert_eq!(status().await, StatusCode::OK);

    fx.app
        .state
        .db
        .registrars()
        .revoke(fx.registrar.id, "lost", false)
        .await
        .unwrap();
    assert_eq!(status().await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_token_or_entry_which_is_wrong_is_refused() {
    let fx = Fixture::new().await;
    let now = fx.app.state.db.clock().now();
    let (stranger, _) = RegistrarKey::generate().unwrap();
    let day = SignedDuration::from_hours(24);
    for (what, token) in [
        ("audience", fx.key.sign(OTHER, now).unwrap()),
        ("lifetime", fx.key.sign_for(ISSUER, now, day).unwrap()),
        ("expired", fx.key.sign(ISSUER, now - day).unwrap()),
        ("unknown key", stranger.sign(ISSUER, now).unwrap()),
    ] {
        let (status, _) = fx
            .with(
                token.revealed(),
                "prd.app",
                Method::GET,
                "/api/clients",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{what}");
    }

    // A namespace is needed, as it is with a credential.
    let token = fx.token();
    let (status, _) = send(
        &fx.app,
        Method::GET,
        "/api/clients",
        Some(&token),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    fx.write(
        "app.toml",
        &entry(&fx.key, "nobody", "prd.app", "\"delete\""),
    );
    assert_eq!(fx.list("prd.app").await.0, StatusCode::UNAUTHORIZED);

    // The registrar must hold the namespace, whatever the file says.
    let fx = Fixture::holding("prd.other", "prd", &Operation::ALL).await;
    assert_eq!(fx.list("prd.app").await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_client_above_needs_the_registrar_and_the_files_to_hold_its_namespace() {
    for (namespaces, directory_of) in [("prd.app", "prd"), ("prd", "prd.app")] {
        let fx = Fixture::holding(namespaces, directory_of, &Operation::ALL).await;
        assert_eq!(fx.list("prd.app").await.0, StatusCode::OK);
        assert_eq!(
            fx.list("prd").await.0,
            StatusCode::FORBIDDEN,
            "{namespaces} {directory_of}"
        );
    }
}

#[tokio::test]
async fn a_key_is_no_administrator_and_is_told_of_itself_alone() {
    let fx = Fixture::new().await;
    for path in [
        "/api/registrars",
        "/api/accounts",
        "/api/oauth/userinfo",
        "/api/account",
    ] {
        let (status, _) = fx.call("prd.app", Method::GET, path, None).await;
        assert!(
            matches!(status, StatusCode::UNAUTHORIZED | StatusCode::NOT_FOUND),
            "{path}: {status}"
        );
    }
    let (status, info) = fx.call("prd", Method::GET, "/api/registrar", None).await;
    assert_eq!(status, StatusCode::OK, "{info}");
    assert_eq!(info["namespaces"], json!(["prd.app"]));
    assert_eq!(
        info["operations"],
        json!(["register", "rotate_secret", "delete"])
    );
    assert_eq!(info["ceiling"]["resources"], json!([APP, SHARED]));
}

#[tokio::test]
async fn a_declaration_is_applied_with_a_key_file() {
    let fx = Fixture::new().await;
    let (key, pem) = RegistrarKey::generate().unwrap();
    let file = fx.directory.path().join("app.key");
    std::fs::write(&file, pem.revealed()).unwrap();
    fx.write("app.toml", &entry(&key, "host", "prd.app", ""));

    let secret = fx.directory.path().join("secret");
    let declaration = serde_json::from_value(json!({
        "namespace": "prd",
        "clients": [{
            "id": ".app", "name": "App", "domains": ["app.example.com"],
            "confidential": true, "secret_file": secret,
        }],
    }))
    .unwrap();
    let client = Client::new(
        fx.app.router.clone(),
        ISSUER.parse().unwrap(),
        TokenSource::key_file(&file, format!("{ISSUER}/")).unwrap(),
    )
    .in_namespace("prd");
    for _ in 0..2 {
        let report = client.apply(&declaration).await;
        assert!(report.is_ok(), "{report}");
    }
    assert!(secret.exists());
}

#[tokio::test]
async fn disabling_what_a_key_reached_leaves_the_rest() {
    let fx = Fixture::new().await;
    for (namespace, id) in [
        ("prd", "prd.app"),
        ("prd.app", "prd.app.ci"),
        ("prd.app.deep", "prd.app.deep.x"),
        ("prd", "prd.application"),
        ("prd.other", "prd.other.ci"),
    ] {
        fx.given(namespace, id).await;
    }
    let registrars = fx.app.state.db.registrars();
    let reached = ["prd.app", "prd.app.ci", "prd.app.deep.x"];
    let disabled = async || {
        let clients = fx.app.state.db.clients().list().await.unwrap();
        let mut ids: Vec<String> = clients
            .into_iter()
            .filter(|client| client.is_disabled())
            .map(|client| client.client_id)
            .collect();
        ids.sort();
        ids
    };

    let would = registrars
        .disable_clients("prd.app", "stolen", true)
        .await
        .unwrap();
    assert_eq!(would, reached);
    assert!(disabled().await.is_empty());

    registrars
        .disable_clients("prd.app", "stolen", false)
        .await
        .unwrap();
    assert_eq!(disabled().await, reached);
}

#[tokio::test]
async fn an_administrator_sees_the_keys_of_a_registrar() {
    let fx = Fixture::new().await;
    let (admin, _) = crate::bootstrap::mint(
        &fx.app.state.token_manager,
        &fx.app.state.db,
        &"bastion:admin:clients:read".parse().unwrap(),
        std::time::Duration::from_mins(5),
    )
    .await
    .unwrap();
    let admin = admin.revealed();
    let path = format!("/api/registrars/{}", fx.registrar.id);
    let (status, found) = send(&fx.app, Method::GET, &path, Some(admin), None, None).await;
    assert_eq!(status, StatusCode::OK, "{found}");
    assert_eq!(
        found["keys"][0]["thumbprint"],
        json!(fx.key.public().thumbprint())
    );
    assert_eq!(found["keys"][0]["namespace"], json!("prd.app"));

    fx.write("copy.toml", &entry(&fx.key, "host", "prd.other", ""));
    let (_, found) = send(&fx.app, Method::GET, &path, Some(admin), None, None).await;
    assert!(found.get("keys").is_none(), "{found}");
    assert_eq!(found["file_errors"].as_array().map(Vec::len), Some(2));
}

/// A key says what any client may do in its service's own, including those beside it which it
/// can't reach. It is not told which of them exist, and can't do this to their clients.
#[tokio::test]
async fn a_key_gives_grants_in_its_own_client_only() {
    let fx = Fixture::new().await;
    fx.write_key("\"publishers\"");
    fx.given("prd", "prd.app").await;
    fx.given("prd", "prd.other").await;
    let schema = json!({
        "kinds": { "repository": { "pattern": "repository", "actions": ["read"] } },
    });
    let grants = json!({
        "grants": [{ "type": "repository", "identifier": "me/*", "actions": ["read"] }],
    });
    let (status, answer) = fx
        .call(
            "prd",
            Method::PUT,
            "/api/clients/prd.app/grants-schema",
            Some(schema),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");

    for (client, subject, expected) in [
        ("prd.app", "prd.other", StatusCode::OK),
        ("prd.app", "prd.nobody", StatusCode::OK),
        ("prd.app", "stg.app", StatusCode::OK),
        ("prd.other", "prd.app", StatusCode::NOT_FOUND),
    ] {
        let path = format!("/api/clients/{client}/client-grants/{subject}");
        let (status, answer) = fx
            .call("prd", Method::PUT, &path, Some(grants.clone()))
            .await;
        assert_eq!(status, expected, "{path}: {answer}");
    }
}

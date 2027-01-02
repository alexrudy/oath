//! Registrars through the router: see `reference/REGISTRARS.md`.

use axum::body::Body;
use http::{Method, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::auth::registrar;
use crate::models::{Ceiling, Namespaces, Operation, Operations, Registrar, RegistrarId};
use crate::oauth::testing::TrustedKeySet as _;
use crate::testing::TestApp;

const DOMAIN: &str = "app.example.com";

fn ceiling() -> Ceiling {
    Ceiling {
        service_scopes: "read".parse().unwrap(),
        capabilities: "bastion:admin:device".parse().unwrap(),
        resources: vec!["https://api.example.com".into()],
        redirect_hosts: vec![DOMAIN.into(), "*.example.org".into()],
        confidential: true,
        public: true,
        service_secret: false,
    }
}

struct Fixture {
    app: TestApp,
    /// A registrar for `bintainer`, with every operation, and its credential.
    registrar: Registrar,
    token: String,
}

impl Fixture {
    async fn new() -> Self {
        let app = TestApp::builder()
            .trust(oath_testing::jwt::KeySet::trusted().jwks())
            .build()
            .await;
        let (registrar, token) =
            make(&app, "host-a", "bintainer", &Operation::ALL, ceiling()).await;
        Self {
            app,
            registrar,
            token,
        }
    }

    /// A request as the registrar, in `namespace`.
    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        send(
            &self.app,
            method,
            path,
            Some(&self.token),
            Some("bintainer"),
            body,
        )
        .await
    }

    /// As [`call`](Self::call), and the headers of the answer.
    async fn call_raw(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, http::HeaderMap, Value) {
        send_raw(
            &self.app,
            method,
            path,
            Some(&self.token),
            Some("bintainer"),
            body,
        )
        .await
    }
}

pub(super) async fn make(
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

pub(super) async fn send(
    app: &TestApp,
    method: Method,
    path: &str,
    token: Option<&str>,
    namespace: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, _, body) = send_raw(app, method, path, token, namespace, body).await;
    (status, body)
}

/// As [`send`], and the headers of the answer.
async fn send_raw(
    app: &TestApp,
    method: Method,
    path: &str,
    token: Option<&str>,
    namespace: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, http::HeaderMap, Value) {
    let mut request = http::Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    if let Some(namespace) = namespace {
        request = request.header("bastion-namespace", namespace);
    }
    let body = body.map_or_else(Body::empty, |body| Body::from(body.to_string()));
    let response = app
        .router
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn client_body(id: &str) -> Value {
    json!({ "client_id": id, "name": "A client", "domains": [DOMAIN], "confidential": true })
}

pub(super) async fn audit(app: &TestApp) -> Vec<(String, String, String)> {
    let (events, _) = app.state.db.audit().recent(100).await.unwrap();
    events
        .into_iter()
        .rev()
        .map(|e| (e.actor, e.action, e.target))
        .collect()
}

#[tokio::test]
async fn a_registrar_makes_a_client_in_its_namespace() {
    let fx = Fixture::new().await;

    let (status, body) = fx
        .call(
            Method::POST,
            "/api/clients",
            Some(client_body("bintainer.users")),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(body["client_secret"].is_string());

    let client = fx
        .app
        .state
        .db
        .clients()
        .get("bintainer.users")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(client.namespace, "bintainer");
    assert_eq!(client.registrar, Some(fx.registrar.id));

    let (actor, action, target) = audit(&fx.app).await.pop().unwrap();
    assert_eq!(action, "client.register");
    assert!(
        actor.contains("host-a") && actor.contains("bintainer"),
        "{actor}"
    );
    assert_eq!(target, "client bintainer.users");
}

#[tokio::test]
async fn a_registrar_cannot_name_a_client_outside_its_namespace() {
    let fx = Fixture::new().await;

    for id in [
        "other.users",
        "users",
        "bintainer.",
        "bintainerx.users",
        "bastion:x",
    ] {
        let (status, _) = fx
            .call(Method::POST, "/api/clients", Some(client_body(id)))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{id}");
    }
    assert!(fx.app.state.db.clients().list().await.unwrap().is_empty());
}

#[tokio::test]
async fn the_namespace_is_declared_and_must_be_held() {
    let fx = Fixture::new().await;

    let (status, _) = send(
        &fx.app,
        Method::GET,
        "/api/clients",
        Some(&fx.token),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = send(
        &fx.app,
        Method::GET,
        "/api/clients",
        Some(&fx.token),
        Some("other"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        audit(&fx.app)
            .await
            .iter()
            .any(|(_, action, _)| action == "registrar.rejected")
    );
}

#[tokio::test]
async fn a_registrar_may_act_in_the_namespaces_inside_its_own() {
    let fx = Fixture::new().await;
    let (_, parent) = make(&fx.app, "prd", "prd", &Operation::ALL, ceiling()).await;
    let (_, child) = make(
        &fx.app,
        "prd-bintainer",
        "prd.bintainer",
        &Operation::ALL,
        ceiling(),
    )
    .await;
    let call = |token: &str, namespace: &str, method: Method, path: &str, body: Option<Value>| {
        let (app, token, namespace, path) = (
            &fx.app,
            token.to_owned(),
            namespace.to_owned(),
            path.to_owned(),
        );
        async move { send(app, method, &path, Some(&token), Some(&namespace), body).await }
    };

    // The registrar for `prd` makes a client in `prd.bintainer`, which is its own namespace.
    let (status, body) = call(
        &parent,
        "prd.bintainer",
        Method::POST,
        "/api/clients",
        Some(client_body("prd.bintainer.ci")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let client = fx
        .app
        .state
        .db
        .clients()
        .get("prd.bintainer.ci")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(client.namespace, "prd.bintainer");

    // The id must still be in the namespace the request names.
    let (status, _) = call(
        &parent,
        "prd.bintainer",
        Method::POST,
        "/api/clients",
        Some(client_body("prd.other")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The registrar for `prd.bintainer` sees it, and cannot reach up to `prd` or across.
    let (status, body) = call(&child, "prd.bintainer", Method::GET, "/api/clients", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body.as_array().map(Vec::len), Some(1), "{body}");
    for namespace in [
        "prd",
        "prd.other",
        "prdx",
        "prd.bintainer.deeper.still",
        "other",
    ] {
        let expected = if namespace.starts_with("prd.bintainer.") {
            StatusCode::OK
        } else {
            StatusCode::FORBIDDEN
        };
        let (status, _) = call(&child, namespace, Method::GET, "/api/clients", None).await;
        assert_eq!(status, expected, "{namespace}");
    }

    // A namespace lists only its own clients, not those inside it.
    let (status, body) = call(&parent, "prd", Method::GET, "/api/clients", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body.as_array().map(Vec::len), Some(0), "{body}");
    let (status, _) = call(&parent, "prdx", Method::GET, "/api/clients", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn what_is_over_the_ceiling_is_refused_and_recorded() {
    let fx = Fixture::new().await;

    for patch in [
        json!({ "service_scopes": "write" }),
        json!({ "domains": ["evil.example.net"] }),
        json!({ "capabilities": "bastion:admin:device bastion:admin:clients" }),
        json!({ "service_scopes": "bastion:admin:clients" }),
    ] {
        let mut body = client_body("bintainer.x");
        for (key, value) in patch.as_object().unwrap() {
            body[key] = value.clone();
        }
        let (status, _) = fx.call(Method::POST, "/api/clients", Some(body)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{patch}");
    }
    assert!(fx.app.state.db.clients().list().await.unwrap().is_empty());

    let rejected = audit(&fx.app)
        .await
        .into_iter()
        .filter(|(_, action, _)| action == "registrar.rejected")
        .count();
    assert_eq!(rejected, 4);

    // A ceiling that has no room for the kind of client.
    let (_, token) = make(
        &fx.app,
        "confidential-only",
        "other",
        &[],
        Ceiling {
            public: false,
            service_secret: false,
            ..ceiling()
        },
    )
    .await;
    let mut body = client_body("other.x");
    body["confidential"] = false.into();
    let (status, _) = send(
        &fx.app,
        Method::POST,
        "/api/clients",
        Some(&token),
        Some("other"),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_registrar_sees_only_its_namespace_and_cannot_tell_what_else_exists() {
    let fx = Fixture::new().await;
    fx.app
        .register_client("admin-made", DOMAIN, "Admin's", true)
        .await;
    fx.app
        .register_client("bintainer.admin-made", DOMAIN, "Also admin's", true)
        .await;
    let (_, other) = make(&fx.app, "host-b", "other", &[], ceiling()).await;
    let (status, _) = send(
        &fx.app,
        Method::POST,
        "/api/clients",
        Some(&other),
        Some("other"),
        Some(client_body("other.theirs")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    fx.call(
        Method::POST,
        "/api/clients",
        Some(client_body("bintainer.mine")),
    )
    .await;

    let (status, list) = fx.call(Method::GET, "/api/clients", None).await;
    assert_eq!(status, StatusCode::OK);
    let ids: Vec<_> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["client_id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ids, ["bintainer.mine"]);

    // The administrator's, another namespace's, and one that does not exist: all one answer.
    let mut answers = Vec::new();
    for id in [
        "admin-made",
        "bintainer.admin-made",
        "other.theirs",
        "bintainer.nope",
    ] {
        for method in [Method::GET, Method::DELETE] {
            answers.push(fx.call(method, &format!("/api/clients/{id}"), None).await);
        }
        answers.push(
            fx.call(Method::POST, &format!("/api/clients/{id}/secret"), None)
                .await,
        );
        answers.push(
            fx.call(
                Method::PATCH,
                &format!("/api/clients/{id}"),
                Some(json!({ "name": "x" })),
            )
            .await,
        );
    }
    assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
    assert_eq!(answers[0].0, StatusCode::NOT_FOUND);

    // An id an administrator used first is a conflict, not a takeover.
    let (status, _) = fx
        .call(
            Method::PUT,
            "/api/clients/bintainer.admin-made",
            Some(json!({"name": "x", "domains": [DOMAIN], "confidential": true})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let client = fx
        .app
        .state
        .db
        .clients()
        .get("bintainer.admin-made")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(client.name, "Also admin's");
}

#[tokio::test]
async fn put_then_patch_declares_a_client() {
    let fx = Fixture::new().await;
    let put = json!({ "name": "Users", "domains": [DOMAIN], "confidential": true });

    let (status, body) = fx
        .call(
            Method::PUT,
            "/api/clients/bintainer.users",
            Some(put.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = fx
        .call(Method::PUT, "/api/clients/bintainer.users", Some(put))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.get("client_secret").is_none() || body["client_secret"].is_null());

    let changed = json!({ "name": "Users", "domains": ["x.example.org"], "confidential": true });
    let (status, _) = fx
        .call(Method::PUT, "/api/clients/bintainer.users", Some(changed))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, body) = fx
        .call(
            Method::PATCH,
            "/api/clients/bintainer.users",
            Some(json!({ "name": "Renamed", "domains": ["x.example.org"] })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let client = fx
        .app
        .state
        .db
        .clients()
        .get("bintainer.users")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(client.name, "Renamed");
    assert_eq!(client.domains, ["x.example.org"]);
    assert_eq!(
        client.namespace, "bintainer",
        "a change does not move a client"
    );

    // Only what is named changes, and the type cannot.
    let (status, _) = fx
        .call(
            Method::PATCH,
            "/api/clients/bintainer.users",
            Some(json!({ "confidential": false })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = fx
        .call(
            Method::PATCH,
            "/api/clients/bintainer.users",
            Some(json!({ "domains": ["evil.net"] })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let client = fx
        .app
        .state
        .db
        .clients()
        .get("bintainer.users")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(client.name, "Renamed");
}

#[tokio::test]
async fn operations_are_held_one_by_one() {
    let app = TestApp::spawn().await;
    let (_, bare) = make(&app, "bare", "bintainer", &[], ceiling()).await;
    let (_, rotates) = make(
        &app,
        "rotates",
        "bintainer",
        &[Operation::RotateSecret],
        ceiling(),
    )
    .await;
    let (_, deletes) = make(
        &app,
        "deletes",
        "bintainer",
        &[Operation::Delete],
        ceiling(),
    )
    .await;
    let go = |token: &str, method: Method, path: &str, body: Option<Value>| {
        let token = token.to_owned();
        let path = path.to_owned();
        let app = app.clone();
        async move {
            send(&app, method, &path, Some(&token), Some("bintainer"), body)
                .await
                .0
        }
    };

    assert_eq!(
        go(
            &bare,
            Method::POST,
            "/api/clients",
            Some(client_body("bintainer.a"))
        )
        .await,
        StatusCode::CREATED
    );
    assert_eq!(
        go(&bare, Method::POST, "/api/clients/bintainer.a/secret", None).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        go(&bare, Method::DELETE, "/api/clients/bintainer.a", None).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        go(
            &bare,
            Method::GET,
            "/api/clients/bintainer.a/trusted-publishers",
            None
        )
        .await,
        StatusCode::FORBIDDEN
    );

    assert_eq!(
        go(
            &rotates,
            Method::POST,
            "/api/clients/bintainer.a/secret",
            None
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        go(&rotates, Method::DELETE, "/api/clients/bintainer.a", None).await,
        StatusCode::FORBIDDEN
    );

    assert_eq!(
        go(&deletes, Method::DELETE, "/api/clients/bintainer.a", None).await,
        StatusCode::NO_CONTENT
    );
    assert!(
        app.state
            .db
            .clients()
            .get("bintainer.a")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn publishers_stay_within_the_ceiling_and_the_namespace() {
    let fx = Fixture::new().await;
    fx.call(
        Method::POST,
        "/api/clients",
        Some(client_body("bintainer.pub")),
    )
    .await;
    fx.app
        .register_client("admin-made", DOMAIN, "Admin's", true)
        .await;
    let publisher = |scope: &str| {
        json!({
            "issuer": "github",
            "claims": [{ "key": "repository", "value": "me/repo" }],
            "scope": scope,
            "lifetime": 600,
        })
    };

    let (status, body) = fx
        .call(
            Method::POST,
            "/api/clients/bintainer.pub/trusted-publishers",
            Some(publisher("read")),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let id = body["id"].as_str().unwrap().to_owned();

    // Scopes beyond the ceiling's, and reserved ones.
    for (scope, expected) in [
        ("publish", StatusCode::FORBIDDEN),
        // A reserved scope is refused for everyone, before the ceiling is asked.
        ("read bastion:admin:clients", StatusCode::BAD_REQUEST),
    ] {
        let (status, _) = fx
            .call(
                Method::POST,
                "/api/clients/bintainer.pub/trusted-publishers",
                Some(publisher(scope)),
            )
            .await;
        assert_eq!(status, expected, "{scope}");
    }
    let (status, _) = fx
        .call(
            Method::PUT,
            &format!("/api/clients/bintainer.pub/trusted-publishers/{id}"),
            Some(publisher("publish")),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Another client's publishers are not its to see.
    let (status, _) = fx
        .call(
            Method::GET,
            "/api/clients/admin-made/trusted-publishers",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = fx
        .call(
            Method::POST,
            "/api/clients/admin-made/trusted-publishers",
            Some(publisher("read")),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Nor a publisher named without its client.
    let admin_publisher = crate::models::TrustedPublisher {
        id: crate::models::PublisherId::generate(),
        client_id: "admin-made".into(),
        issuer: crate::models::TrustedIssuer::GITHUB,
        claims: Default::default(),
        scopes: "read".parse().unwrap(),
        grants: Vec::new(),
        lifetime: std::time::Duration::from_secs(60),
        created_at: jiff::Timestamp::now(),
    };
    fx.app
        .state
        .db
        .trusted_publishers()
        .store(&admin_publisher)
        .await
        .unwrap();
    let theirs = fx
        .call(
            Method::GET,
            &format!("/api/trusted-publishers/{}/activity", admin_publisher.id),
            None,
        )
        .await;
    let nothing = fx
        .call(
            Method::GET,
            &format!(
                "/api/trusted-publishers/{}/activity",
                crate::models::PublisherId::generate()
            ),
            None,
        )
        .await;
    assert_eq!(theirs, nothing);
    let (status, _) = fx
        .call(
            Method::GET,
            &format!("/api/trusted-publishers/{id}/activity"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = fx
        .call(
            Method::DELETE,
            &format!("/api/clients/bintainer.pub/trusted-publishers/{id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

/// A registrar's ceiling is in scopes, which grants are not bounded by, so a registrar may not
/// set grants, nor clear an administrator's by replacing a publisher without them.
#[tokio::test]
async fn a_registrar_cannot_change_a_publishers_grants() {
    use oath_grants::{PatternKind, Schema};

    let fx = Fixture::new().await;
    fx.call(
        Method::POST,
        "/api/clients",
        Some(client_body("bintainer.pub")),
    )
    .await;
    let schema = Schema::new()
        .kind("repository", PatternKind::Repository, ["read", "publish"])
        .default_kind("repository");
    fx.app
        .state
        .db
        .grant_schemas()
        .set("bintainer.pub", &schema, false)
        .await
        .unwrap();

    let publisher = |grants: Value| {
        json!({
            "issuer": "github",
            "claims": [{ "key": "repository", "value": "me/repo" }],
            "scope": "read",
            "grants": grants,
            "lifetime": 600,
        })
    };
    let grant = json!([{ "type": "repository", "identifier": "me/*", "actions": ["publish"] }]);

    // Setting grants on creation.
    let (status, _) = fx
        .call(
            Method::POST,
            "/api/clients/bintainer.pub/trusted-publishers",
            Some(publisher(grant.clone())),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A publisher with none is fine, and an administrator's grants are not the registrar's to
    // change, even by leaving them out of a replacement.
    let (status, body) = fx
        .call(
            Method::POST,
            "/api/clients/bintainer.pub/trusted-publishers",
            Some(publisher(json!([]))),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let id: crate::models::PublisherId = body["id"].as_str().unwrap().parse().unwrap();
    let mut stored = fx
        .app
        .state
        .db
        .trusted_publishers()
        .get(id)
        .await
        .unwrap()
        .unwrap();
    stored.grants = serde_json::from_value(grant.clone()).unwrap();
    fx.app
        .state
        .db
        .trusted_publishers()
        .store(&stored)
        .await
        .unwrap();

    let path = format!("/api/clients/bintainer.pub/trusted-publishers/{id}");
    let (status, _) = fx
        .call(Method::PUT, &path, Some(publisher(json!([]))))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "clearing");
    let (status, body) = fx
        .call(Method::PUT, &path, Some(publisher(grant.clone())))
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "sending them back as they are: {body}"
    );

    let kept = fx.app.state.db.trusted_publishers().get(id).await.unwrap();
    assert_eq!(kept.unwrap().grants.len(), 1);
}

/// A registrar gives its clients grants in each other, under a schema it set and no other.
#[tokio::test]
async fn a_registrar_sets_client_grants_only_under_its_own_schema() {
    use oath_grants::{PatternKind, Schema};

    let fx = Fixture::new().await;
    for id in ["bintainer.pub", "bintainer.agent"] {
        fx.call(Method::POST, "/api/clients", Some(client_body(id)))
            .await;
    }
    let schema = json!({
        "kinds": {
            "repository": { "pattern": "repository", "actions": ["read", "publish"] },
        },
        "default_kind": "repository",
    });
    let grants = json!({
        "grants": [{ "type": "repository", "identifier": "me/*", "actions": ["read"] }],
    });
    let path = "/api/clients/bintainer.pub/client-grants/bintainer.agent";

    let (status, _) = fx.call(Method::PUT, path, Some(grants.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "no schema of its own");
    fx.call(
        Method::PUT,
        "/api/clients/bintainer.pub/grants-schema",
        Some(schema),
    )
    .await;
    let (status, body) = fx.call(Method::PUT, path, Some(grants.clone())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, body) = fx
        .call(
            Method::GET,
            "/api/clients/bintainer.pub/client-grants",
            None,
        )
        .await;
    assert_eq!(body[0]["subject"], "bintainer.agent", "{body}");

    // The client they are in must be one of its own, and so must exist one of its own which
    // would hold them.
    for path in [
        "/api/clients/other.theirs/client-grants/bintainer.agent",
        "/api/clients/bintainer.pub/client-grants/bintainer.nobody",
    ] {
        let (status, _) = fx.call(Method::PUT, path, Some(grants.clone())).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }

    // An administrator setting the schema takes it back.
    let admin_schema = Schema::new()
        .kind("repository", PatternKind::Repository, ["read", "publish"])
        .default_kind("repository");
    fx.app
        .state
        .db
        .grant_schemas()
        .set("bintainer.pub", &admin_schema, false)
        .await
        .unwrap();
    let (status, _) = fx.call(Method::PUT, path, Some(grants)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "setting");
    let (status, _) = fx.call(Method::DELETE, path, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "removing");
}

/// A registrar says what any client may do in its own, and is not told which others exist. The
/// grants wait for a client which is made later.
#[tokio::test]
async fn a_registrar_gives_grants_to_clients_outside_its_namespace() {
    let fx = Fixture::new().await;
    let schema = json!({
        "kinds": { "repository": { "pattern": "repository", "actions": ["read"] } },
    });
    let grants = json!({
        "grants": [{ "type": "repository", "identifier": "me/*", "actions": ["read"] }],
    });
    fx.call(
        Method::POST,
        "/api/clients",
        Some(client_body("bintainer.pub")),
    )
    .await;
    fx.call(
        Method::PUT,
        "/api/clients/bintainer.pub/grants-schema",
        Some(schema),
    )
    .await;
    fx.app
        .register_client("other.agent", DOMAIN, "Theirs", true)
        .await;
    fx.app
        .register_client("other.browser", DOMAIN, "Public", false)
        .await;

    // One which can hold grants, one which can't, and one which is not there.
    for subject in ["other.agent", "other.browser", "other.later"] {
        let path = format!("/api/clients/bintainer.pub/client-grants/{subject}");
        let (status, body) = fx.call(Method::PUT, &path, Some(grants.clone())).await;
        assert_eq!((status, &body), (StatusCode::OK, &grants), "{subject}");
    }
    let long = format!(
        "/api/clients/bintainer.pub/client-grants/other.{}",
        "a".repeat(300)
    );
    let (status, _) = fx.call(Method::PUT, &long, Some(grants.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // It may still do nothing to the client it gave them to.
    let (status, _) = fx.call(Method::GET, "/api/clients/other.agent", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let path = "/api/clients/bintainer.pub/client-grants/other.later";
    let (status, _) = fx.call(Method::DELETE, path, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

/// A registrar defines the grants schema of its own clients, and no one else's.
#[tokio::test]
async fn a_registrar_sets_the_schema_of_its_own_clients() {
    let fx = Fixture::new().await;
    fx.call(
        Method::POST,
        "/api/clients",
        Some(client_body("bintainer.pub")),
    )
    .await;
    let schema = json!({
        "kinds": {
            "repository": { "pattern": "repository", "actions": ["read", "publish"] },
        },
        "default_kind": "repository",
    });

    let path = "/api/clients/bintainer.pub/grants-schema";
    let (status, _) = fx.call(Method::GET, path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = fx.call(Method::PUT, path, Some(schema.clone())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = fx.call(Method::GET, path, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, schema);

    // A client outside its namespace is not found, as for every other client route.
    let (status, _) = fx
        .call(
            Method::PUT,
            "/api/clients/other.theirs/grants-schema",
            Some(schema),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// A registrar sets grants under a schema it set, and only under one: an administrator's schema
/// is not the registrar's to replace, and grants under it stay the administrator's.
#[tokio::test]
async fn a_registrar_sets_grants_only_under_its_own_schema() {
    use oath_grants::{PatternKind, Schema};

    let fx = Fixture::new().await;
    fx.call(
        Method::POST,
        "/api/clients",
        Some(client_body("bintainer.pub")),
    )
    .await;
    let schema = json!({
        "kinds": {
            "repository": { "pattern": "repository", "actions": ["read", "publish"] },
        },
        "default_kind": "repository",
    });
    let publisher = json!({
        "issuer": "github",
        "claims": [{ "key": "repository", "value": "me/repo" }],
        "scope": "read",
        "grants": [{ "type": "repository", "identifier": "me/*", "actions": ["publish"] }],
        "lifetime": 600,
    });
    let publishers = "/api/clients/bintainer.pub/trusted-publishers";
    let path = "/api/clients/bintainer.pub/grants-schema";

    // Under a schema the registrar set, its grants are accepted.
    let (status, _) = fx.call(Method::PUT, path, Some(schema.clone())).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = fx
        .call(Method::POST, publishers, Some(publisher.clone()))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // An administrator setting the schema takes it back, and the registrar can neither
    // replace it nor set grants under it.
    let admin_schema = Schema::new()
        .kind("repository", PatternKind::Repository, ["read", "publish"])
        .default_kind("repository");
    fx.app
        .state
        .db
        .grant_schemas()
        .set("bintainer.pub", &admin_schema, false)
        .await
        .unwrap();
    let (status, _) = fx.call(Method::PUT, path, Some(schema)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "replacing");
    let (status, _) = fx.call(Method::POST, publishers, Some(publisher)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "granting");
}

#[tokio::test]
async fn a_registrar_credential_is_nothing_but_a_registrars() {
    let fx = Fixture::new().await;
    fx.app
        .seed_account("admin@example.com", "pw-12345678", true)
        .await;

    for (method, path) in [
        (Method::GET, "/api/accounts"),
        (Method::GET, "/api/oauth/userinfo"),
        (Method::GET, "/api/api-tokens"),
        (Method::GET, "/api/account/authorizations"),
    ] {
        let (status, _) = send(
            &fx.app,
            method,
            path,
            Some(&fx.token),
            Some("bintainer"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }

    // And introspection says it is not a token.
    let request = http::Request::post("/api/oauth/introspect")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!("token={}", fx.token)))
        .unwrap();
    let response = fx.app.router.clone().oneshot(request).await.unwrap();
    assert!(
        !response.status().is_success() || {
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            serde_json::from_slice::<Value>(&bytes).unwrap()["active"] == false
        }
    );
}

#[tokio::test]
async fn a_credential_stops_when_it_is_revoked_expired_or_its_registrar_is() {
    let fx = Fixture::new().await;
    let ok = |token: String| {
        let app = fx.app.clone();
        async move {
            send(
                &app,
                Method::GET,
                "/api/clients",
                Some(&token),
                Some("bintainer"),
                None,
            )
            .await
            .0
        }
    };
    assert_eq!(ok(fx.token.clone()).await, StatusCode::OK);
    assert_eq!(ok(format!("{}x", fx.token)).await, StatusCode::UNAUTHORIZED);

    // Revoking one credential leaves the registrar's others.
    let (credential, second) = registrar::issue(&fx.app.state.db, &fx.registrar, "second", None)
        .await
        .unwrap();
    assert!(
        fx.app
            .state
            .db
            .registrars()
            .revoke_credential(credential.id)
            .await
            .unwrap()
    );
    assert_eq!(
        ok(second.revealed().to_owned()).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(ok(fx.token.clone()).await, StatusCode::OK);

    // One that has ended.
    let (_, short) = registrar::issue(
        &fx.app.state.db,
        &fx.registrar,
        "short",
        Some(std::time::Duration::from_secs(1)),
    )
    .await
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert_eq!(
        ok(short.revealed().to_owned()).await,
        StatusCode::UNAUTHORIZED
    );

    fx.app
        .state
        .db
        .registrars()
        .revoke(fx.registrar.id, "test", false)
        .await
        .unwrap();
    assert_eq!(ok(fx.token.clone()).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn revoking_a_registrar_disables_its_clients_and_only_an_administrator_enables_them() {
    let fx = Fixture::new().await;
    let db = &fx.app.state.db;
    let manager = &fx.app.state.clients;

    fx.call(
        Method::POST,
        "/api/clients",
        Some(client_body("bintainer.users")),
    )
    .await;
    fx.call(
        Method::POST,
        "/api/clients",
        Some(client_body("bintainer.device")),
    )
    .await;
    // Another namespace, with its own registrar, and a client an administrator made.
    let (_, other) = make(&fx.app, "host-b", "other", &[], ceiling()).await;
    send(
        &fx.app,
        Method::POST,
        "/api/clients",
        Some(&other),
        Some("other"),
        Some(client_body("other.x")),
    )
    .await;
    fx.app
        .register_client("admin-made", DOMAIN, "Admin's", true)
        .await;

    let account = fx
        .app
        .seed_account("alice@example.com", "pw-12345678", false)
        .await;
    db.authorizations()
        .grant(
            account.id,
            "bintainer.users",
            &"openid".parse().unwrap(),
            &[],
        )
        .await
        .unwrap();
    assert!(
        db.authorizations()
            .get(account.id, "bintainer.users")
            .await
            .unwrap()
            .is_some()
    );

    // A dry run changes nothing.
    let would = db
        .registrars()
        .revoke(fx.registrar.id, "r", true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(would.clients, ["bintainer.device", "bintainer.users"]);
    assert_eq!(
        fx.call(Method::GET, "/api/clients", None).await.0,
        StatusCode::OK
    );
    assert!(manager.client("bintainer.users").await.is_ok());

    let done = db
        .registrars()
        .revoke(fx.registrar.id, "stolen", false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(done.clients, would.clients);
    manager.forget_client("bintainer.users").await;

    // Its clients are refused by the protocol; the others are not.
    for id in ["bintainer.users", "bintainer.device"] {
        assert!(manager.client(id).await.is_err(), "{id}");
        let disabled = manager.client_any(id).await.unwrap();
        assert_eq!(disabled.disabled_reason.as_deref(), Some("stolen"));
    }
    assert!(manager.client("other.x").await.is_ok());
    assert!(manager.client("admin-made").await.is_ok());
    assert!(
        db.authorizations()
            .get(account.id, "bintainer.users")
            .await
            .unwrap()
            .is_none()
    );

    // The registrar is gone, and so is a new one's power over what it left.
    assert_eq!(
        fx.call(Method::GET, "/api/clients", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (_, fresh) = make(&fx.app, "host-a2", "bintainer", &Operation::ALL, ceiling()).await;
    for (method, path, body) in [
        (
            Method::PATCH,
            "/api/clients/bintainer.users",
            Some(json!({ "name": "x" })),
        ),
        (Method::POST, "/api/clients/bintainer.users/secret", None),
        (Method::DELETE, "/api/clients/bintainer.users", None),
    ] {
        let (status, _) = send(&fx.app, method, path, Some(&fresh), Some("bintainer"), body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }

    // An administrator enables it again.
    assert!(
        db.registrars()
            .enable_client("bintainer.users")
            .await
            .unwrap()
    );
    manager.forget_client("bintainer.users").await;
    assert!(manager.client("bintainer.users").await.is_ok());
    let (status, _) = send(
        &fx.app,
        Method::PATCH,
        "/api/clients/bintainer.users",
        Some(&fresh),
        Some("bintainer"),
        Some(json!({ "name": "back" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn lowering_a_ceiling_revokes_nothing() {
    // The ceiling is checked on a write, not kept: a client over it is left alone, and the
    // registrar's next change to it is refused until it fits.
    let fx = Fixture::new().await;
    fx.call(
        Method::POST,
        "/api/clients",
        Some(client_body("bintainer.users")),
    )
    .await;

    let (_, tight) = make(
        &fx.app,
        "tight",
        "bintainer",
        &[],
        Ceiling {
            redirect_hosts: vec!["elsewhere.example.org".into()],
            ..ceiling()
        },
    )
    .await;
    assert!(fx.app.state.clients.client("bintainer.users").await.is_ok());
    let (status, _) = send(
        &fx.app,
        Method::PATCH,
        "/api/clients/bintainer.users",
        Some(&tight),
        Some("bintainer"),
        Some(json!({ "name": "x" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = send(
        &fx.app,
        Method::PATCH,
        "/api/clients/bintainer.users",
        Some(&tight),
        Some("bintainer"),
        Some(json!({ "domains": ["elsewhere.example.org"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

/// A registrar can ask what it is: what to warn about, and what to check before sending.
#[tokio::test]
async fn a_registrar_describes_itself_and_its_credential() {
    let fx = Fixture::new().await;

    let (status, body) = fx.call(Method::GET, "/api/registrar", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        json!({
            "name": "host-a",
            "namespaces": ["bintainer"],
            "operations": ["register", "rotate_secret", "publishers", "delete"],
            "ceiling": {
                "service_scopes": "read",
                "capabilities": "bastion:admin:device",
                "resources": ["https://api.example.com"],
                "redirect_hosts": [DOMAIN, "*.example.org"],
                "confidential": true,
                "public": true,
                "service_secret": false,
            },
        })
    );

    // A credential which ends says when.
    let (_, short) = {
        let (credential, secret) = registrar::issue(
            &fx.app.state.db,
            &fx.registrar,
            "short",
            Some(std::time::Duration::from_secs(3600)),
        )
        .await
        .unwrap();
        (credential, secret.revealed().to_owned())
    };
    let (status, body) = send(
        &fx.app,
        Method::GET,
        "/api/registrar",
        Some(&short),
        Some("bintainer"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["credential_expires_at"].is_string(), "{body}");

    // It is for registrars: nobody else has one to describe.
    let (status, _) = send(&fx.app, Method::GET, "/api/registrar", None, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// A client's details say what it is, so a registrar can tell whether it differs.
#[tokio::test]
async fn a_client_says_what_it_is() {
    let fx = Fixture::new().await;
    let declared = json!({
        "client_id": "bintainer.web", "name": "Web", "domains": [DOMAIN, "b.example.org"],
        "confidential": true, "service_scopes": "read", "capabilities": "bastion:admin:device",
    });
    let (status, _) = fx.call(Method::POST, "/api/clients", Some(declared)).await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, body) = fx
        .call(Method::GET, "/api/clients/bintainer.web", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["domains"], json!([DOMAIN, "b.example.org"]));
    assert_eq!(body["confidential"], true);
    assert_eq!(body["service_scopes"], "read");
    assert_eq!(body["capabilities"], "bastion:admin:device");
    assert_eq!(body["namespace"], "bintainer");
    assert_eq!(body["created_by_registrar"], true);
    assert!(body.get("disabled_at").is_none());
    let made = body["secret_set_at"].as_str().expect("a secret was made");

    // A new secret moves the time, and nothing in the details is the secret.
    let (status, rotated) = fx
        .call(Method::POST, "/api/clients/bintainer.web/secret", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = fx
        .call(Method::GET, "/api/clients/bintainer.web", None)
        .await;
    let again = body["secret_set_at"].as_str().expect("still has a secret");
    // As times: written as text, a shorter fraction (`.13Z`) sorts after a longer (`.132Z`).
    let time = |text: &str| text.parse::<jiff::Timestamp>().unwrap();
    assert!(time(again) >= time(made), "{again} before {made}");
    assert!(
        !body
            .to_string()
            .contains(rotated["client_secret"].as_str().unwrap())
    );

    // A public client has no secret to have set.
    let public = json!({ "client_id": "bintainer.spa", "name": "Spa", "domains": [DOMAIN] });
    fx.call(Method::POST, "/api/clients", Some(public)).await;
    let (_, body) = fx
        .call(Method::GET, "/api/clients/bintainer.spa", None)
        .await;
    assert_eq!(body["confidential"], false);
    assert!(body.get("secret_set_at").is_none());

    // The list says which clients a registrar made, and not an administrator.
    fx.app
        .register_client("bintainer.admin", DOMAIN, "By an administrator", false)
        .await;
    let (_, list) = fx.call(Method::GET, "/api/clients", None).await;
    let ids: Vec<_> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["client_id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"bintainer.web"), "{list}");
    assert!(!ids.contains(&"bintainer.admin"), "{list}");
}

/// A second request for the publisher a client has is refused, and says which it is.
#[tokio::test]
async fn a_publisher_the_client_has_is_a_conflict_which_names_it() {
    let fx = Fixture::new().await;
    fx.call(
        Method::POST,
        "/api/clients",
        Some(client_body("bintainer.pub")),
    )
    .await;
    let publisher = json!({
        "issuer": "github",
        "claims": [{ "key": "repository", "value": "me/repo" }],
        "scope": "read",
        "lifetime": 600,
    });
    let path = "/api/clients/bintainer.pub/trusted-publishers";

    let (status, first) = fx.call(Method::POST, path, Some(publisher.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");

    // Different settings do not make a different publisher: the claims do.
    let mut other_settings = publisher.clone();
    other_settings["lifetime"] = json!(60);
    let (status, body) = fx.call(Method::POST, path, Some(other_settings)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["publisher_id"], first["id"]);
    assert!(
        body["error_description"]
            .as_str()
            .unwrap()
            .contains(first["id"].as_str().unwrap())
    );

    let mut other_claims = publisher;
    other_claims["claims"] = json!([{ "key": "repository", "value": "me/other" }]);
    let (status, _) = fx.call(Method::POST, path, Some(other_claims)).await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, all) = fx.call(Method::GET, path, None).await;
    assert_eq!(all.as_array().unwrap().len(), 2);
}

/// The schema says who set it, which decides whether a registrar may replace it.
#[tokio::test]
async fn a_schema_says_who_set_it() {
    let fx = Fixture::new().await;
    fx.call(
        Method::POST,
        "/api/clients",
        Some(client_body("bintainer.pub")),
    )
    .await;
    let schema = json!({
        "kinds": { "repository": { "pattern": "repository", "actions": ["read"] } },
        "default_kind": "repository",
    });
    let path = "/api/clients/bintainer.pub/grants-schema";
    fx.call(Method::PUT, path, Some(schema.clone())).await;

    let (status, headers, body) = fx.call_raw(Method::GET, path, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, schema, "the body is still only the schema");
    assert_eq!(headers["bastion-schema-owner"], "registrar");

    let admin = serde_json::from_value(schema).unwrap();
    fx.app
        .state
        .db
        .grant_schemas()
        .set("bintainer.pub", &admin, false)
        .await
        .unwrap();
    let (_, headers, _) = fx.call_raw(Method::GET, path, None).await;
    assert_eq!(headers["bastion-schema-owner"], "administrator");
}

/// A dry run makes every check of the real request, and changes nothing.
#[tokio::test]
async fn a_dry_run_checks_everything_and_changes_nothing() {
    let fx = Fixture::new().await;
    let dry = |path: &str| format!("{path}?dry_run=true");

    // A client which would be made is answered as it would be, with no secret.
    let (status, headers, body) = fx
        .call_raw(
            Method::POST,
            &dry("/api/clients"),
            Some(client_body("bintainer.web")),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(headers["bastion-dry-run"], "true");
    assert!(body.get("client_secret").is_none(), "{body}");
    let (status, _) = fx
        .call(Method::GET, "/api/clients/bintainer.web", None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "nothing was made");

    // And as the idempotent route would answer.
    let (status, _, _) = fx
        .call_raw(
            Method::PUT,
            &dry("/api/clients/bintainer.web"),
            Some(client_body("bintainer.web")),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = fx
        .call(Method::GET, "/api/clients/bintainer.web", None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // What a real request would refuse, it refuses: the ceiling, the id, a bad scope.
    let mut over = client_body("bintainer.web");
    over["domains"] = json!(["evil.example.net"]);
    let (status, _, _) = fx
        .call_raw(Method::POST, &dry("/api/clients"), Some(over))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = fx
        .call_raw(
            Method::POST,
            &dry("/api/clients"),
            Some(client_body("other.web")),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let mut reserved = client_body("bintainer.web");
    reserved["service_scopes"] = json!("bastion:admin:clients");
    let (status, _, _) = fx
        .call_raw(Method::POST, &dry("/api/clients"), Some(reserved))
        .await;
    assert!(status.is_client_error(), "{status}");

    // A client which exists makes the id taken.
    let (status, made) = fx
        .call(
            Method::POST,
            "/api/clients",
            Some(client_body("bintainer.web")),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let secret = made["client_secret"].clone();
    let (status, _, _) = fx
        .call_raw(
            Method::POST,
            &dry("/api/clients"),
            Some(client_body("bintainer.web")),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let events = audit(&fx.app).await.len();
    let before = fx
        .call(Method::GET, "/api/clients/bintainer.web", None)
        .await
        .1;

    // A change is checked, and not made.
    let (status, headers, _) = fx
        .call_raw(
            Method::PATCH,
            &dry("/api/clients/bintainer.web"),
            Some(json!({ "name": "Renamed" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["bastion-dry-run"], "true");
    let (status, _, _) = fx
        .call_raw(
            Method::PATCH,
            &dry("/api/clients/bintainer.web"),
            Some(json!({ "domains": ["evil.example.net"] })),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // So are a new secret and a deletion.
    let (status, _, body) = fx
        .call_raw(
            Method::POST,
            &dry("/api/clients/bintainer.web/secret"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.get("client_secret").is_none(), "{body}");
    let (status, _, _) = fx
        .call_raw(Method::DELETE, &dry("/api/clients/bintainer.web"), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // And a publisher: made, and refused when over the ceiling.
    let publisher = json!({
        "issuer": "github",
        "claims": [{ "key": "repository", "value": "me/repo" }],
        "scope": "read",
        "lifetime": 600,
    });
    let publishers = "/api/clients/bintainer.web/trusted-publishers";
    let (status, _, _) = fx
        .call_raw(Method::POST, &dry(publishers), Some(publisher.clone()))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let mut over = publisher.clone();
    over["scope"] = json!("publish");
    let (status, _, _) = fx
        .call_raw(Method::POST, &dry(publishers), Some(over))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (_, none) = fx.call(Method::GET, publishers, None).await;
    assert_eq!(none, json!([]), "no publisher was made");
    let (_, made) = fx
        .call(Method::POST, publishers, Some(publisher.clone()))
        .await;
    let (status, _, _) = fx
        .call_raw(Method::POST, &dry(publishers), Some(publisher))
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "the same publisher, as for real"
    );
    let one = format!("{publishers}/{}", made["id"].as_str().unwrap());
    let (status, _, _) = fx.call_raw(Method::DELETE, &dry(&one), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = fx.call(Method::GET, &one, None).await;
    assert_eq!(status, StatusCode::OK, "the publisher is still there");

    // Nothing changed, and nothing was recorded but the real requests above.
    // (The one publisher made for real is the only difference.)
    let mut after = fx
        .call(Method::GET, "/api/clients/bintainer.web", None)
        .await
        .1;
    assert_eq!(after["trusted_publishers"].as_array().unwrap().len(), 1);
    after["trusted_publishers"] = json!([]);
    assert_eq!(before, after);
    assert!(secret.is_string());
    let recorded = audit(&fx.app).await.len();
    assert_eq!(recorded, events + 1, "only the publisher made for real");

    // A value which is not a boolean is refused, so a typo cannot be a real change.
    let (status, _, _) = fx
        .call_raw(
            Method::DELETE,
            "/api/clients/bintainer.web?dry_run=yes",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = fx
        .call(Method::GET, "/api/clients/bintainer.web", None)
        .await;
    assert_eq!(status, StatusCode::OK);
}

/// The resources a client says it may ask for, as the registrar sees them.
async fn resources_of(fx: &Fixture) -> Value {
    fx.call(Method::GET, "/api/clients/bintainer.web", None)
        .await
        .1["resources"]
        .clone()
}

/// A registrar sets the resources a client may ask for tokens for, up to its ceiling's.
#[tokio::test]
async fn a_registrar_sets_the_resources_of_a_client_within_its_ceiling() {
    const API: &str = "https://api.example.com";
    const OTHER: &str = "https://other.example.com";
    let fx = Fixture::new().await;
    let declared = |resources: Value| {
        json!({
            "client_id": "bintainer.web", "name": "Web", "domains": [DOMAIN],
            "confidential": true, "resources": resources,
        })
    };

    // The ceiling says what it may give, to the registrar itself.
    let (_, me) = fx.call(Method::GET, "/api/registrar", None).await;
    assert_eq!(me["ceiling"]["resources"], json!([API]));

    // A resource beyond it is refused, by POST or PUT, and nothing is made.
    for method in [Method::POST, Method::PUT] {
        let path = if method == Method::POST {
            "/api/clients"
        } else {
            "/api/clients/bintainer.web"
        };
        let (status, body) = fx
            .call(method, path, Some(declared(json!([API, OTHER]))))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }
    assert!(
        fx.app
            .state
            .db
            .clients()
            .get("bintainer.web")
            .await
            .unwrap()
            .is_none()
    );

    // One within it is made, and shown.
    let (status, body) = fx
        .call(Method::POST, "/api/clients", Some(declared(json!([API]))))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(resources_of(&fx).await, json!([API]));

    // Declaring it again as it is changes nothing. With other resources it is another client.
    let (status, body) = fx
        .call(
            Method::PUT,
            "/api/clients/bintainer.web",
            Some(declared(json!([API]))),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = fx
        .call(
            Method::PUT,
            "/api/clients/bintainer.web",
            Some(declared(json!([]))),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Changing them is held to the ceiling too, and may take them all away.
    let patch = |resources: Value| Some(json!({ "resources": resources }));
    let (status, _) = fx
        .call(
            Method::PATCH,
            "/api/clients/bintainer.web",
            patch(json!([OTHER])),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(resources_of(&fx).await, json!([API]));
    let (status, body) = fx
        .call(
            Method::PATCH,
            "/api/clients/bintainer.web",
            patch(json!([])),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(resources_of(&fx).await.is_null());
}

/// A registrar whose ceiling has no resources can give a client none, and a client it made
/// can still be declared as it is.
#[tokio::test]
async fn a_ceiling_without_resources_gives_none() {
    let fx = Fixture::new().await;
    let (_, token) = make(
        &fx.app,
        "no-resources",
        "other",
        &[],
        Ceiling {
            resources: Vec::new(),
            ..ceiling()
        },
    )
    .await;
    let send_as = |body: Value| {
        send(
            &fx.app,
            Method::POST,
            "/api/clients",
            Some(&token),
            Some("other"),
            Some(body),
        )
    };

    let (status, _) = send_as(json!({
        "client_id": "other.web", "name": "Web", "domains": [DOMAIN],
        "confidential": true, "resources": ["https://api.example.com"],
    }))
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = send_as(json!({
        "client_id": "other.web", "name": "Web", "domains": [DOMAIN], "confidential": true,
    }))
    .await;
    assert_eq!(status, StatusCode::CREATED);
}

/// An administrator's ceiling is the administrator's to change, though a registrar may set and
/// change its own.
#[tokio::test]
async fn a_registrar_cannot_replace_or_remove_a_publisher_ceiling_an_administrator_set() {
    let fx = Fixture::new().await;
    fx.call(
        Method::POST,
        "/api/clients",
        Some(client_body("bintainer.pub")),
    )
    .await;
    let path = "/api/clients/bintainer.pub/publisher-ceiling";
    let ceiling = |prefix: &str| {
        json!({
            "issuers": ["github"],
            "claims": [{ "key": "repository", "prefix": prefix }],
            "max_lifetime": 600,
            "scopes": "read",
        })
    };

    // Its own, it may change and remove.
    let (status, body) = fx.call(Method::PUT, path, Some(ceiling("mine/"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = fx
        .call(Method::PUT, path, Some(ceiling("also-mine/")))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = fx.call(Method::DELETE, path, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // An administrator's, it may not.
    let admins: bastion_api::PublisherCeiling = serde_json::from_value(ceiling("acme/")).unwrap();
    fx.app
        .state
        .db
        .clients()
        .update_publisher_ceiling("bintainer.pub", Some(&admins), false)
        .await
        .unwrap();
    fx.app.state.clients.forget_client("bintainer.pub").await;

    let (status, _) = fx.call(Method::PUT, path, Some(ceiling("a"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = fx.call(Method::DELETE, path, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = fx.call(Method::GET, path, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["claims"][0]["prefix"], "acme/");
}

mod declaration {
    //! `Client::apply`, which `bastion apply` runs, against the router.

    use axum::Router;
    use bastion_api::client::{Action, Client, Report, SecretPolicy, TokenSource};
    use bastion_api::{
        ClaimBound, ClaimRule, ClientDeclaration, ClientGrantsDeclaration, Declaration,
        PublisherCeiling, PublisherDeclaration,
    };
    use oath_grants::{PatternKind, Schema};
    use secret::Secret;

    use super::*;

    fn client(fx: &Fixture, dry_run: bool) -> Client<Router> {
        Client::new(
            fx.app.router.clone(),
            "http://localhost".parse().unwrap(),
            TokenSource::Fixed(Secret::from(fx.token.clone())),
        )
        .in_namespace("bintainer")
        .dry_run(dry_run)
    }

    fn publisher(scope: &str, lifetime: u64) -> PublisherDeclaration {
        PublisherDeclaration {
            issuer: "github".into(),
            claims: vec![ClaimRule::new("repository".into(), "me/repo".into())],
            scope: scope.parse().unwrap(),
            grants: Vec::new(),
            lifetime,
        }
    }

    fn ci(secret_file: &std::path::Path) -> ClientDeclaration {
        ClientDeclaration {
            id: "bintainer.ci".into(),
            name: "CI".into(),
            domains: vec![DOMAIN.into()],
            redirect_uris: None,
            confidential: true,
            secret_file: Some(secret_file.to_owned()),
            service_secret_file: None,
            service_scopes: Some("read".parse().unwrap()),
            resources: None,
            capabilities: None,
            grants_schema: Some(Schema::new().kind(
                "repository",
                PatternKind::Repository,
                ["read"],
            )),
            publisher_ceiling: Some(PublisherCeiling {
                issuers: vec!["github".parse().unwrap()],
                claims: vec![ClaimBound {
                    key: "repository".into(),
                    prefix: "me/".into(),
                }],
                max_lifetime: 900,
                scopes: "read".parse().unwrap(),
            }),
            publishers: vec![publisher("read", 600)],
            client_grants: Vec::new(),
        }
    }

    fn web() -> ClientDeclaration {
        ClientDeclaration {
            id: "bintainer.web".into(),
            name: "Web".into(),
            domains: vec![DOMAIN.into()],
            redirect_uris: None,
            confidential: false,
            secret_file: None,
            service_secret_file: None,
            service_scopes: None,
            resources: None,
            capabilities: None,
            grants_schema: None,
            publisher_ceiling: None,
            publishers: Vec::new(),
            client_grants: Vec::new(),
        }
    }

    fn declaration(clients: Vec<ClientDeclaration>) -> Declaration {
        Declaration {
            namespace: Some("bintainer".into()),
            clients,
        }
    }

    fn actions(report: &Report, id: &str) -> Vec<Action> {
        let client = report
            .clients
            .iter()
            .find(|client| client.client_id == id)
            .unwrap_or_else(|| panic!("no report for {id}"));
        [client.client, client.schema, client.ceiling]
            .into_iter()
            .flatten()
            .chain(client.publishers.iter().map(|(_, action)| *action))
            .collect()
    }

    #[tokio::test]
    async fn applying_makes_the_clients_once_and_then_changes_nothing() {
        let fx = Fixture::new().await;
        let directory = tempfile::tempdir().unwrap();
        let secret_file = directory.path().join("run").join("ci-secret");
        let declared = declaration(vec![ci(&secret_file), web()]);

        // A dry run makes every check, and changes and writes nothing.
        let report = client(&fx, true).apply(&declared).await;
        assert!(report.is_ok(), "{report}");
        assert_eq!(actions(&report, "bintainer.ci"), [Action::Created; 4]);
        assert_eq!(actions(&report, "bintainer.web"), [Action::Created]);
        assert!(fx.app.state.db.clients().list().await.unwrap().is_empty());
        assert!(!secret_file.exists());

        let report = client(&fx, false).apply(&declared).await;
        assert!(report.is_ok(), "{report}");
        assert_eq!(actions(&report, "bintainer.ci"), [Action::Created; 4]);
        assert_eq!(
            report.clients[0].secret_file.as_deref(),
            Some(secret_file.as_path())
        );
        let secret = std::fs::read_to_string(&secret_file).unwrap();
        assert!(!secret.trim().is_empty());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&secret_file)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "only its owner may read a secret");
        }
        assert!(report.clients[1].secret_file.is_none());
        let made = fx
            .app
            .state
            .db
            .clients()
            .get("bintainer.ci")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(made.namespace, "bintainer");
        assert_eq!(made.registrar, Some(fx.registrar.id));

        // Again: nothing changes, and the secret is not replaced.
        let report = client(&fx, false).apply(&declared).await;
        assert!(report.is_ok(), "{report}");
        assert!(!report.changed(), "{report}");
        assert_eq!(std::fs::read_to_string(&secret_file).unwrap(), secret);
        assert!(report.clients.iter().all(|c| c.warnings.is_empty()));
    }

    #[tokio::test]
    async fn applying_changes_only_what_differs_and_removes_nothing() {
        let fx = Fixture::new().await;
        let directory = tempfile::tempdir().unwrap();
        let secret_file = directory.path().join("ci-secret");
        let declared = declaration(vec![ci(&secret_file)]);
        assert!(client(&fx, false).apply(&declared).await.is_ok());

        let mut changed = ci(&secret_file);
        changed.name = "Continuous integration".into();
        changed.publishers = vec![publisher("read", 300)];
        let report = client(&fx, false).apply(&declaration(vec![changed])).await;
        assert!(report.is_ok(), "{report}");
        assert_eq!(
            actions(&report, "bintainer.ci"),
            [
                Action::Updated,
                Action::Unchanged,
                Action::Unchanged,
                Action::Updated
            ]
        );
        let stored = fx
            .app
            .state
            .db
            .clients()
            .get("bintainer.ci")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.name, "Continuous integration");
        let (_, publishers) = fx
            .call(
                Method::GET,
                "/api/clients/bintainer.ci/trusted-publishers",
                None,
            )
            .await;
        assert_eq!(publishers[0]["lifetime"], 300);

        // A publisher which is no longer declared is left alone, and so is a schema and
        // ceiling which are left out.
        let mut bare = ci(&secret_file);
        bare.name = "Continuous integration".into();
        bare.publishers.clear();
        bare.grants_schema = None;
        bare.publisher_ceiling = None;
        let report = client(&fx, false).apply(&declaration(vec![bare])).await;
        assert!(report.is_ok() && !report.changed(), "{report}");
        let (_, publishers) = fx
            .call(
                Method::GET,
                "/api/clients/bintainer.ci/trusted-publishers",
                None,
            )
            .await;
        assert_eq!(publishers.as_array().map(Vec::len), Some(1));
    }

    #[tokio::test]
    async fn one_client_which_cannot_be_made_does_not_stop_the_others() {
        let fx = Fixture::new().await;
        let directory = tempfile::tempdir().unwrap();
        let mut over = web();
        over.id = "bintainer.over".into();
        // More than the registrar's ceiling gives a client.
        over.confidential = true;
        over.secret_file = Some(directory.path().join("over-secret"));
        over.service_scopes = Some("read publish".parse().unwrap());

        let report = client(&fx, false)
            .apply(&declaration(vec![over, web()]))
            .await;

        assert!(!report.is_ok());
        let error = report.clients[0].error.as_ref().expect("refused");
        assert_eq!(error.status(), Some(StatusCode::FORBIDDEN), "{error}");
        assert!(report.clients[1].error.is_none(), "{report}");
        assert!(
            fx.app
                .state
                .db
                .clients()
                .get("bintainer.web")
                .await
                .unwrap()
                .is_some(),
            "the one which was allowed is made"
        );
        assert!(!directory.path().join("over-secret").exists());
    }

    #[tokio::test]
    async fn a_publisher_which_is_refused_does_not_stop_the_others() {
        let fx = Fixture::new().await;
        let directory = tempfile::tempdir().unwrap();
        let mut declared = ci(&directory.path().join("ci-secret"));
        let good = publisher("read", 300);
        let mut unknown = good.clone();
        unknown.issuer = "nobody".into();
        declared.publishers = vec![unknown, good];

        let report = client(&fx, false).apply(&declaration(vec![declared])).await;

        assert!(!report.is_ok(), "{report}");
        let client = &report.clients[0];
        assert!(client.error.is_none(), "{report}");
        assert_eq!(client.publisher_errors.len(), 1, "{report}");
        assert!(
            report.to_string().contains("publisher nobody ["),
            "{report}"
        );
        assert_eq!(client.publishers.len(), 1, "{report}");
        let (_, publishers) = fx
            .call(
                Method::GET,
                "/api/clients/bintainer.ci/trusted-publishers",
                None,
            )
            .await;
        assert_eq!(publishers.as_array().map(Vec::len), Some(1));
    }

    #[tokio::test]
    async fn a_lost_secret_file_is_a_warning_and_not_a_new_secret() {
        let fx = Fixture::new().await;
        let directory = tempfile::tempdir().unwrap();
        let secret_file = directory.path().join("ci-secret");
        let declared = declaration(vec![ci(&secret_file)]);
        assert!(client(&fx, false).apply(&declared).await.is_ok());
        std::fs::remove_file(&secret_file).unwrap();

        let report = client(&fx, false).apply(&declared).await;

        assert!(report.is_ok() && !report.changed(), "{report}");
        assert!(report.clients[0].warnings[0].contains("secret"), "{report}");
        assert!(
            !secret_file.exists(),
            "a secret Bastion cannot send again is not invented"
        );
    }

    #[tokio::test]
    async fn what_a_declaration_leaves_out_is_left_as_it_is() {
        let fx = Fixture::new().await;
        let directory = tempfile::tempdir().unwrap();
        let secret_file = directory.path().join("ci-secret");
        let mut declared = ci(&secret_file);
        declared.service_scopes = None;
        assert!(
            client(&fx, false)
                .apply(&declaration(vec![declared.clone()]))
                .await
                .is_ok()
        );

        // Set by hand, as someone with the registrar's credential might.
        let (status, body) = fx
            .call(
                Method::PATCH,
                "/api/clients/bintainer.ci",
                Some(json!({
                    "redirect_uris": ["https://app.example.com/callback"],
                    "service_scopes": "read",
                })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let report = client(&fx, false)
            .apply(&declaration(vec![declared.clone()]))
            .await;
        assert!(report.is_ok() && !report.changed(), "{report}");
        let stored = fx
            .app
            .state
            .db
            .clients()
            .get("bintainer.ci")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.redirect_uris, ["https://app.example.com/callback"]);
        assert_eq!(stored.service_scopes.to_string(), "read");

        // Saying so, even saying nothing, is how it is cleared.
        declared.redirect_uris = Some(Vec::new());
        declared.service_scopes = Some(Default::default());
        let report = client(&fx, false).apply(&declaration(vec![declared])).await;
        assert!(report.is_ok(), "{report}");
        assert_eq!(report.clients[0].client, Some(Action::Updated));
        let stored = fx
            .app
            .state
            .db
            .clients()
            .get("bintainer.ci")
            .await
            .unwrap()
            .unwrap();
        assert!(stored.redirect_uris.is_empty() && stored.service_scopes.is_empty());
    }

    #[tokio::test]
    async fn a_secret_is_replaced_only_when_asked_to() {
        let fx = Fixture::new().await;
        let directory = tempfile::tempdir().unwrap();
        let secret_file = directory.path().join("ci-secret");
        let declared = declaration(vec![ci(&secret_file)]);
        let apply = |policy: SecretPolicy, dry_run: bool| {
            let client = client(&fx, dry_run).secrets(policy);
            let declared = &declared;
            async move { client.apply(declared).await }
        };
        assert!(apply(SecretPolicy::Keep, false).await.is_ok());
        let first = std::fs::read_to_string(&secret_file).unwrap();

        // Not unless asked, and not if the file is there.
        let report = apply(SecretPolicy::ReplaceMissing, false).await;
        assert!(report.is_ok() && !report.changed(), "{report}");
        assert_eq!(std::fs::read_to_string(&secret_file).unwrap(), first);

        // A dry run says so, and does not end the secret in use.
        let report = apply(SecretPolicy::Rotate, true).await;
        assert!(report.clients[0].rotated, "{report}");
        assert!(report.to_string().contains("would be replaced"), "{report}");
        assert_eq!(std::fs::read_to_string(&secret_file).unwrap(), first);

        // A lost file is replaced with a new secret.
        std::fs::remove_file(&secret_file).unwrap();
        let report = apply(SecretPolicy::ReplaceMissing, false).await;
        assert!(report.is_ok() && report.clients[0].rotated, "{report}");
        let second = std::fs::read_to_string(&secret_file).unwrap();
        assert!(!second.trim().is_empty() && second != first);

        // Rotating replaces a file which is there.
        let report = apply(SecretPolicy::Rotate, false).await;
        assert!(report.is_ok() && report.clients[0].rotated, "{report}");
        let third = std::fs::read_to_string(&secret_file).unwrap();
        assert!(third != second && third != first);
    }

    #[tokio::test]
    async fn grants_to_a_client_declared_later_are_applied_once() {
        let fx = Fixture::new().await;
        let directory = tempfile::tempdir().unwrap();
        let mut target = web();
        target.grants_schema =
            Some(Schema::new().kind("repository", PatternKind::Repository, ["read"]));
        target.client_grants = vec![ClientGrantsDeclaration {
            client: ".ci".into(),
            grants: vec![
                serde_json::from_value(
                    json!({ "type": "repository", "identifier": "me/*", "actions": ["read"] }),
                )
                .unwrap(),
            ],
        }];
        let declared = declaration(vec![target, ci(&directory.path().join("ci-secret"))]);

        let report = client(&fx, true).apply(&declared).await;
        assert!(report.is_ok(), "{report}");
        assert!(
            report
                .to_string()
                .contains("grants of bintainer.ci would create"),
            "{report}"
        );

        let report = client(&fx, false).apply(&declared).await;
        assert!(report.is_ok(), "{report}");
        assert_eq!(
            report.clients[0].client_grants,
            [("bintainer.ci".to_owned(), Action::Created)]
        );

        let report = client(&fx, false).apply(&declared).await;
        assert!(report.is_ok() && !report.changed(), "{report}");
    }

    #[tokio::test]
    async fn a_client_grant_which_fails_does_not_stop_the_others() {
        let fx = Fixture::new().await;
        let directory = tempfile::tempdir().unwrap();
        let grant = |client: &str| ClientGrantsDeclaration {
            client: client.into(),
            grants: Vec::new(),
        };
        let mut target = web();
        target.grants_schema =
            Some(Schema::new().kind("repository", PatternKind::Repository, ["read"]));
        target.client_grants = vec![grant(".nobody"), grant(".ci")];
        let declared = declaration(vec![target, ci(&directory.path().join("ci-secret"))]);

        let report = client(&fx, false).apply(&declared).await;

        assert!(!report.is_ok(), "{report}");
        assert_eq!(
            report.clients[0].client_grants,
            [("bintainer.ci".to_owned(), Action::Created)]
        );
        assert!(
            report
                .to_string()
                .contains("grants of bintainer.nobody failed"),
            "{report}"
        );
    }

    #[tokio::test]
    async fn replacing_a_secret_needs_the_operation_to() {
        let fx = Fixture::new().await;
        let (_, token) = make(
            &fx.app,
            "no-rotate",
            "bintainer",
            &[Operation::Publishers],
            ceiling(),
        )
        .await;
        let directory = tempfile::tempdir().unwrap();
        let secret_file = directory.path().join("ci-secret");
        let declared = declaration(vec![ci(&secret_file)]);
        assert!(client(&fx, false).apply(&declared).await.is_ok());
        let before = std::fs::read_to_string(&secret_file).unwrap();

        let limited = Client::new(
            fx.app.router.clone(),
            "http://localhost".parse().unwrap(),
            TokenSource::Fixed(Secret::from(token)),
        )
        .in_namespace("bintainer")
        .secrets(SecretPolicy::Rotate);
        let report = limited.apply(&declared).await;

        let error = report.clients[0].error.as_ref().expect("refused");
        assert_eq!(error.status(), Some(StatusCode::FORBIDDEN), "{error}");
        assert_eq!(std::fs::read_to_string(&secret_file).unwrap(), before);
    }

    /// A public client which wants a service secret, and a registrar which may give one.
    async fn with_service_secrets(file: &std::path::Path) -> (Fixture, String, Declaration) {
        let fx = Fixture::new().await;
        let (_, token) = make(
            &fx.app,
            "secrets",
            "bintainer",
            &Operation::ALL,
            Ceiling {
                service_secret: true,
                ..ceiling()
            },
        )
        .await;
        let declared = ClientDeclaration {
            service_secret_file: Some(file.to_owned()),
            ..web()
        };
        (fx, token, declaration(vec![declared]))
    }

    fn as_registrar(fx: &Fixture, token: &str) -> Client<Router> {
        Client::new(
            fx.app.router.clone(),
            "http://localhost".parse().unwrap(),
            TokenSource::Fixed(Secret::from(token.to_owned())),
        )
        .in_namespace("bintainer")
    }

    #[tokio::test]
    async fn an_id_with_a_leading_dot_is_in_the_registrars_namespace() {
        let directory = tempfile::tempdir().unwrap();
        let (fx, token, mut declared) =
            with_service_secrets(&directory.path().join("service-secret")).await;
        declared.clients[0].id = ".web".into();

        let report = as_registrar(&fx, &token).apply(&declared).await;
        assert!(report.is_ok() && report.changed(), "{report}");
        assert_eq!(report.clients[0].client_id, "bintainer.web");

        // It is the client which the full id names, so there is nothing more to do.
        declared.clients[0].id = "bintainer.web".into();
        let report = as_registrar(&fx, &token).apply(&declared).await;
        assert!(report.is_ok() && !report.changed(), "{report}");
    }

    #[tokio::test]
    async fn a_service_secret_is_made_once_and_replaced_only_when_asked_to() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("service-secret");
        let (fx, token, declared) = with_service_secrets(&file).await;
        let apply = |policy: SecretPolicy, dry_run: bool| {
            let client = as_registrar(&fx, &token).secrets(policy).dry_run(dry_run);
            let declared = &declared;
            async move { client.apply(declared).await }
        };
        let read = || std::fs::read_to_string(&file).unwrap();

        let report = apply(SecretPolicy::Keep, true).await;
        assert!(report.is_ok(), "{report}");
        assert!(report.clients[0].service_secret_created, "{report}");
        assert!(!file.exists());

        let report = apply(SecretPolicy::Keep, false).await;
        assert!(report.is_ok() && report.changed(), "{report}");
        assert_eq!(report.clients[0].secret_file.as_deref(), Some(&*file));
        let first = read();

        let report = apply(SecretPolicy::ReplaceMissing, false).await;
        assert!(report.is_ok() && !report.changed(), "{report}");
        let report = apply(SecretPolicy::Rotate, true).await;
        assert!(report.is_ok() && report.clients[0].rotated, "{report}");
        assert_eq!(read(), first);

        std::fs::remove_file(&file).unwrap();
        let report = apply(SecretPolicy::Keep, false).await;
        assert!(!report.changed() && !report.clients[0].warnings.is_empty());
        let report = apply(SecretPolicy::ReplaceMissing, false).await;
        assert!(report.is_ok() && report.clients[0].rotated, "{report}");
        let second = read();
        assert_ne!(second, first);

        let report = apply(SecretPolicy::Rotate, false).await;
        assert!(report.is_ok(), "{report}");
        assert_ne!(read(), second);
    }

    #[tokio::test]
    async fn an_existing_client_gets_a_service_secret_if_the_ceiling_allows() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("service-secret");
        let (fx, token, declared) = with_service_secrets(&file).await;
        assert!(
            client(&fx, false)
                .apply(&declaration(vec![web()]))
                .await
                .is_ok()
        );

        // The fixture's registrar may not, and a dry run says so too.
        for dry_run in [true, false] {
            let report = client(&fx, dry_run).apply(&declared).await;
            let error = report.clients[0].error.as_ref().expect("refused");
            assert_eq!(error.status(), Some(StatusCode::FORBIDDEN), "{error}");
        }
        assert!(!file.exists());

        // The one which may is not the one which made the client, but holds its namespace.
        let report = as_registrar(&fx, &token).apply(&declared).await;
        assert!(report.is_ok(), "{report}");
        assert!(report.clients[0].service_secret_created, "{report}");
        assert!(file.exists());
    }
}

#[tokio::test]
async fn an_administrator_reads_what_a_registrar_is() {
    let fx = Fixture::new().await;
    let (status, _) = fx
        .call(
            Method::POST,
            "/api/clients",
            Some(json!({ "client_id": "bintainer.web", "name": "web", "domains": [DOMAIN] })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (reader, _) = crate::bootstrap::mint(
        &fx.app.state.token_manager,
        &fx.app.state.db,
        &"bastion:admin:clients:read".parse().unwrap(),
        std::time::Duration::from_mins(5),
    )
    .await
    .unwrap();
    let reader = reader.revealed();
    let id = fx.registrar.id;

    let (status, headers, listed) = send_raw(
        &fx.app,
        Method::GET,
        "/api/registrars",
        Some(reader),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{headers:?} {listed}");
    let registrar = &listed[0];
    assert_eq!(registrar["id"], id.to_string());
    assert_eq!(registrar["name"], "host-a");
    assert_eq!(registrar["namespaces"], json!(["bintainer"]));
    assert_eq!(
        registrar["operations"],
        json!(["register", "rotate_secret", "publishers", "delete"])
    );
    assert_eq!(registrar["ceiling"]["service_scopes"], "read");
    assert_eq!(
        registrar["ceiling"]["redirect_hosts"],
        json!([DOMAIN, "*.example.org"])
    );
    assert_eq!(registrar["clients"], json!(["bintainer.web"]));
    assert_eq!(registrar["credentials"][0]["name"], "initial");
    assert!(registrar["credentials"][0]["last_used_at"].is_string());
    // Neither the credential nor its hash.
    assert!(!listed.to_string().contains(&fx.token));
    assert!(registrar["credentials"][0].get("hash").is_none());

    let one = format!("/api/registrars/{id}");
    let (status, found) = send(&fx.app, Method::GET, &one, Some(reader), None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&found, registrar);

    // A registrar learns only of itself.
    for path in ["/api/registrars", &one] {
        let (status, _) = fx.call(Method::GET, path, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }
}

/// An app which reads the ceilings of `bintainer` from `directory`.
async fn app_with_ceiling_files(directory: &std::path::Path) -> TestApp {
    let directory = directory.to_owned();
    TestApp::builder()
        .configure(move |config| {
            config.registrar.files.insert("bintainer".into(), directory);
        })
        .build()
        .await
}

#[tokio::test]
async fn a_managed_namespace_takes_its_ceiling_from_the_files() {
    let directory = tempfile::tempdir().unwrap();
    let app = app_with_ceiling_files(directory.path()).await;
    // The stored ceiling allows the client, and is not used.
    let (_, token) = make(
        &app,
        "host-a",
        "bintainer other",
        &Operation::ALL,
        ceiling(),
    )
    .await;
    let create = async |namespace: &str| {
        send(
            &app,
            Method::POST,
            "/api/clients",
            Some(&token),
            Some(namespace),
            Some(client_body(&format!("{namespace}.users"))),
        )
        .await
    };

    let (status, body) = create("bintainer").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // A file is read as soon as it is there.
    let file = directory.path().join("bintainer.toml");
    std::fs::write(
        &file,
        format!(
            "[[ceiling]]\nnamespace = \"bintainer\"\nredirect_hosts = [\"{DOMAIN}\"]\n\
             confidential = true\n"
        ),
    )
    .unwrap();
    let (status, body) = create("bintainer").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = send(
        &app,
        Method::GET,
        "/api/registrar",
        Some(&token),
        Some("bintainer"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ceiling"]["redirect_hosts"], json!([DOMAIN]));
    assert_eq!(body["ceiling"]["public"], json!(false));

    // A wrong file is left out, which takes away what it alone allowed and nothing else.
    std::fs::write(
        directory.path().join("app.toml"),
        "[[ceiling]]\nnamespace = \"bintainer\"\nhosts = []\n",
    )
    .unwrap();
    let patch = async |body: Value| {
        send(
            &app,
            Method::PATCH,
            "/api/clients/bintainer.users",
            Some(&token),
            Some("bintainer"),
            Some(body),
        )
        .await
    };
    let (status, body) = patch(json!({ "name": "Renamed" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = patch(json!({ "resources": ["https://api.example.com"] })).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.to_string().contains("ceiling file"), "{body}");
    assert!(!body.to_string().contains("app.toml"), "{body}");
}

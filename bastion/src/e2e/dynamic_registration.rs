//! Dynamic client registration (RFC 7591) through the router: see
//! `reference/DYNAMIC_REGISTRATION.md`.

use axum::body::Body;
use axum::extract::ConnectInfo;
use http::{Method, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::config::ClientAddrConfig;
use crate::listen::Peer;
use crate::models::RegisteredVia;
use crate::testing::TestApp;

const TAILNET: &str = "100.64.0.9:5000";
const INTERNET: &str = "203.0.113.5:5000";
const PASSWORD: &str = "pw-12345678";

async fn app(token: bool, network: bool, client_addr: ClientAddrConfig, cidrs: &[&str]) -> TestApp {
    let cidrs: Vec<String> = cidrs.iter().map(ToString::to_string).collect();
    TestApp::builder()
        .account("admin@example.com", PASSWORD, true)
        .configure(move |config| {
            let registration = &mut config.oauth.registration;
            registration.token = token;
            registration.network = network;
            registration.client_addr = client_addr;
            registration.allowed_cidrs = cidrs;
        })
        .build()
        .await
}

async fn network() -> TestApp {
    app(
        false,
        true,
        ClientAddrConfig::Connection,
        &["100.64.0.0/10"],
    )
    .await
}

fn metadata() -> Value {
    json!({
        "redirect_uris": ["https://app.example.com/callback"],
        "client_name": "An app",
        "token_endpoint_auth_method": "none",
    })
}

struct Reply {
    status: StatusCode,
    headers: http::HeaderMap,
    body: Value,
}

/// Post to the registration endpoint. A `peer` of `None` is a unix socket.
async fn register(
    app: &TestApp,
    peer: Option<&str>,
    headers: &[(&str, &str)],
    body: Value,
) -> Reply {
    let mut request = http::Request::builder()
        .method(Method::POST)
        .uri("/api/oauth/register")
        .header(header::CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let mut request = request.body(Body::from(body.to_string())).unwrap();
    request.extensions_mut().insert(ConnectInfo(
        peer.map_or(Peer::Unix, |peer| Peer::Tcp(peer.parse().unwrap())),
    ));
    let response = app.router.clone().oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    Reply {
        status: parts.status,
        headers: parts.headers,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

#[tokio::test]
async fn registration_is_off_by_default() {
    let app = TestApp::spawn().await;

    let reply = register(&app, Some(TAILNET), &[], metadata()).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);

    let discovery = app.state.config.oauth.issuer.clone();
    let request = http::Request::get("/.well-known/openid-configuration")
        .body(Body::empty())
        .unwrap();
    let response = app.router.clone().oneshot(request).await.unwrap();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let document: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        document.get("registration_endpoint").is_none(),
        "{discovery}"
    );
}

#[tokio::test]
async fn discovery_names_the_endpoint_when_it_is_on() {
    let app = network().await;
    let request = http::Request::get("/.well-known/openid-configuration")
        .body(Body::empty())
        .unwrap();
    let response = app.router.clone().oneshot(request).await.unwrap();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let document: Value = serde_json::from_slice(&bytes).unwrap();
    let endpoint = document["registration_endpoint"].as_str().unwrap();
    assert!(endpoint.ends_with("/api/oauth/register"), "{endpoint}");
}

#[tokio::test]
async fn a_client_on_the_network_registers_a_public_client() {
    let app = network().await;

    let reply = register(&app, Some(TAILNET), &[], metadata()).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");

    let client_id = reply.body["client_id"].as_str().unwrap();
    assert!(reply.body["client_id_issued_at"].is_i64());
    assert!(reply.body.get("client_secret").is_none());
    assert_eq!(reply.body["token_endpoint_auth_method"], "none");
    assert_eq!(reply.body["client_name"], "An app");

    let client = app
        .state
        .db
        .clients()
        .get(client_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!client.is_confidential());
    assert_eq!(client.registered_via, RegisteredVia::Dynamic);
    assert_eq!(client.redirect_uris, ["https://app.example.com/callback"]);
    assert!(client.service_scopes.is_empty() && !client.may_use_device_flow());

    let (events, _) = app.state.db.audit().recent(10).await.unwrap();
    let event = events
        .iter()
        .find(|event| event.action == "client.register")
        .expect("audited");
    assert!(event.target.contains(client_id));
    assert!(event.actor.contains("100.64.0.9"), "{}", event.actor);
}

#[tokio::test]
async fn each_registration_is_a_new_client() {
    let app = network().await;
    let one = register(&app, Some(TAILNET), &[], metadata()).await;
    let two = register(&app, Some(TAILNET), &[], metadata()).await;
    assert_ne!(one.body["client_id"], two.body["client_id"]);
}

#[tokio::test]
async fn a_request_from_outside_the_network_is_refused() {
    let app = network().await;

    for peer in [Some(INTERNET), Some("127.0.0.1:1"), None] {
        let reply = register(&app, peer, &[], metadata()).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{peer:?}");
    }
    assert!(app.state.db.clients().list().await.unwrap().is_empty());
}

#[tokio::test]
async fn forwarding_headers_are_not_trusted_unless_configured() {
    let app = network().await;

    // Evidently behind a proxy, so the connection says nothing about the client.
    let reply = register(
        &app,
        Some(TAILNET),
        &[("x-forwarded-for", "100.64.0.9")],
        metadata(),
    )
    .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    let reply = register(
        &app,
        Some(INTERNET),
        &[("x-forwarded-for", "100.64.0.9")],
        metadata(),
    )
    .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_trusted_header_says_where_the_client_is() {
    let app = app(
        false,
        true,
        ClientAddrConfig::TrustedHeader {
            header: "x-real-ip".into(),
        },
        &["100.64.0.0/10"],
    )
    .await;
    let proxy = Some("127.0.0.1:9");

    let inside = register(&app, proxy, &[("x-real-ip", "100.64.0.9")], metadata()).await;
    assert_eq!(inside.status, StatusCode::CREATED);

    let outside = register(&app, proxy, &[("x-real-ip", "203.0.113.5")], metadata()).await;
    assert_eq!(outside.status, StatusCode::FORBIDDEN);

    // A header which is not there says nothing, so the request is refused.
    let missing = register(&app, proxy, &[], metadata()).await;
    assert_eq!(missing.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn refused_metadata_is_a_400_in_the_rfc_shape() {
    let app = network().await;

    for (body, code) in [
        (
            json!({"redirect_uris": ["http://evil.example.com/cb"]}),
            "invalid_redirect_uri",
        ),
        (json!({}), "invalid_redirect_uri"),
        (
            json!({"redirect_uris": ["https://a.example.com/cb"], "token_endpoint_auth_method": "client_secret_basic"}),
            "invalid_client_metadata",
        ),
        (
            json!({"redirect_uris": ["https://a.example.com/cb"], "grant_types": ["client_credentials"]}),
            "invalid_client_metadata",
        ),
        (
            json!({"redirect_uris": ["https://a.example.com/cb"], "software_statement": "a.b.c"}),
            "invalid_client_metadata",
        ),
    ] {
        let reply = register(&app, Some(TAILNET), &[], body.clone()).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(reply.body["error"], code, "{body}");
        assert!(reply.body["error_description"].is_string());
    }
    assert!(app.state.db.clients().list().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_body_that_is_not_json_is_invalid_metadata() {
    let app = network().await;
    let mut request = http::Request::post("/api/oauth/register")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{nope"))
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(Peer::Tcp(TAILNET.parse().unwrap())));
    let response = app.router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn token_mode_wants_an_administrator() {
    let app = app(true, false, ClientAddrConfig::Connection, &[]).await;

    // The network is no credential in this mode.
    let anonymous = register(&app, Some(TAILNET), &[], metadata()).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    let cookie = app.login("admin@example.com", PASSWORD).await;
    let cookie = format!("{}={}", cookie.name(), cookie.value());
    let reply = register(&app, Some(TAILNET), &[("cookie", &cookie)], metadata()).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);

    let (events, _) = app.state.db.audit().recent(10).await.unwrap();
    assert!(events.iter().any(|e| e.action == "client.register"));
}

#[tokio::test]
async fn the_administrators_endpoints_are_unchanged() {
    // Network registration does not open the administrator's `POST /api/clients`.
    let app = network().await;
    for path in ["/api/clients", "/api/client/register"] {
        let mut request = http::Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"client_id": "x", "domains": ["a.example.com"], "name": "x"}).to_string(),
            ))
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(Peer::Tcp(TAILNET.parse().unwrap())));
        let response = app.router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
    }
}

#[tokio::test]
async fn a_dynamic_client_may_only_go_to_its_registered_uris() {
    let app = network().await;
    let reply = register(
        &app,
        Some(TAILNET),
        &[],
        json!({"redirect_uris": ["https://app.example.com/callback", "http://127.0.0.1:7000/cb"]}),
    )
    .await;
    let client_id = reply.body["client_id"].as_str().unwrap();
    let manager = &app.state.oauth_manager;
    let db = &app.state.db;

    for good in [
        "https://app.example.com/callback",
        "http://127.0.0.1:7000/cb",
        // A loopback client's port is whatever was free.
        "http://127.0.0.1:51234/cb",
    ] {
        manager
            .validate_redirect(db, client_id, good)
            .await
            .expect(good);
    }
    for bad in [
        // The host is the client's, but the path is not.
        "https://app.example.com/other",
        "https://app.example.com/callback?x=1",
        "https://evil.example.com/callback",
        "http://127.0.0.1:51234/other",
        "http://localhost:7000/cb",
        "https://app.example.com:8443/callback",
    ] {
        assert!(
            manager.validate_redirect(db, client_id, bad).await.is_err(),
            "{bad}"
        );
    }
}

#[tokio::test]
async fn the_consent_page_says_the_name_is_unverified() {
    let app = network().await;
    let reply = register(
        &app,
        Some(TAILNET),
        &[],
        json!({"redirect_uris": ["https://app.example.com/callback"], "client_name": "Totally Legit Bank"}),
    )
    .await;
    let client_id = reply.body["client_id"].as_str().unwrap();

    let cookie = app.login("admin@example.com", PASSWORD).await;
    let uri = format!(
        "/authorize?response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback\
         &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256"
    );
    let request = http::Request::get(uri)
        .header(
            header::COOKIE,
            format!("{}={}", cookie.name(), cookie.value()),
        )
        .body(Body::empty())
        .unwrap();
    let response = app.router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let page = String::from_utf8_lossy(&bytes);
    assert!(page.contains("Totally Legit Bank"), "{page}");
    assert!(page.contains("nobody has checked"), "{page}");
}

fn form_body(pairs: &[(&str, &str)]) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

/// A native app registers its own URI scheme. Allowing the consent sends the person to that
/// scheme with a code, and the code redeems at the token endpoint.
#[tokio::test]
async fn a_custom_scheme_redirect_gets_a_code_that_redeems() {
    use base64::Engine as _;
    use sha2::Digest as _;

    let app = network().await;
    let redirect = "com.example.app://callback/done";
    let reply = register(
        &app,
        Some(TAILNET),
        &[],
        json!({
            "redirect_uris": [redirect],
            "client_name": "Native",
            "token_endpoint_auth_method": "none",
        }),
    )
    .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let client_id = reply.body["client_id"].as_str().unwrap().to_owned();

    let verifier = "a-sufficiently-long-pkce-code-verifier-value-123456";
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest(verifier.as_bytes()));
    let cookie = app.login("admin@example.com", PASSWORD).await;
    let session = format!("{}={}", cookie.name(), cookie.value());
    let csrf = app.csrf_for(&cookie);

    let authorize = [
        ("response_type", "code"),
        ("client_id", client_id.as_str()),
        ("redirect_uri", redirect),
        ("scope", "openid"),
        ("state", "state-xyz"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];

    let page = http::Request::get(format!("/authorize?{}", form_body(&authorize)))
        .header(header::COOKIE, &session)
        .body(Body::empty())
        .unwrap();
    let response = app.router.clone().oneshot(page).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let mut consent = authorize.to_vec();
    consent.extend([("action", "allow"), ("csrf", csrf.as_str())]);
    let post = http::Request::post("/authorize")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, &session)
        .header(header::ORIGIN, app.state.config.server.origin.to_string())
        .body(Body::from(form_body(&consent)))
        .unwrap();
    let response = app.router.clone().oneshot(post).await.unwrap();
    let status = response.status();
    let location = response
        .headers()
        .get(header::LOCATION)
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert!(
        status.is_redirection(),
        "{status}: {}",
        String::from_utf8_lossy(&bytes)
    );
    let location = location.expect("a redirect to the client");
    let (base, query) = location.split_once('?').expect("a code in the redirect");
    assert_eq!(base, redirect);
    let code = form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == "code")
        .map(|(_, value)| value.into_owned())
        .expect("a code in the redirect");

    let exchange = http::Request::post("/api/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form_body(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", redirect),
            ("client_id", client_id.as_str()),
            ("code_verifier", verifier),
        ])))
        .unwrap();
    let response = app.router.clone().oneshot(exchange).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["access_token"].is_string(), "{body}");
}

/// Both ways on, with API tokens to hold.
async fn both() -> (TestApp, String) {
    let app = TestApp::builder()
        .account("admin@example.com", PASSWORD, true)
        .configure(|config| {
            config.api_tokens.enabled = true;
            let registration = &mut config.oauth.registration;
            registration.token = true;
            registration.network = true;
            registration.allowed_cidrs = vec!["100.64.0.0/10".into()];
        })
        .build()
        .await;
    let admin = app
        .state
        .db
        .accounts()
        .get_by_email("admin@example.com")
        .await
        .unwrap()
        .expect("the administrator");
    let (_, token) = crate::auth::api_tokens::issue(
        &app.state.config.api_tokens,
        &app.state.db,
        crate::auth::api_tokens::NewApiToken {
            account: admin.id,
            name: "script".into(),
            scope: "bastion:admin:clients".parse().unwrap(),
            ttl: None,
        },
    )
    .await
    .unwrap();
    (app, token.revealed().to_owned())
}

#[tokio::test]
async fn with_both_on_the_network_and_a_token_each_work() {
    let (app, token) = both().await;
    let bearer = format!("Bearer {token}");

    let from_network = register(&app, Some(TAILNET), &[], metadata()).await;
    assert_eq!(from_network.status, StatusCode::CREATED);

    // An administrator's token works from anywhere.
    let from_token = register(
        &app,
        Some(INTERNET),
        &[("authorization", &bearer)],
        metadata(),
    )
    .await;
    assert_eq!(
        from_token.status,
        StatusCode::CREATED,
        "{}",
        from_token.body
    );

    let outside = register(&app, Some(INTERNET), &[], metadata()).await;
    assert_eq!(outside.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_bearer_token_is_the_only_credential_considered() {
    let (app, _) = both().await;

    // On the network, but the token is bad: the network does not rescue it.
    let reply = register(
        &app,
        Some(TAILNET),
        &[("authorization", "Bearer not-a-token")],
        metadata(),
    )
    .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert!(app.state.db.clients().list().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_bearer_token_is_refused_when_tokens_are_off() {
    let app = network().await;
    let reply = register(
        &app,
        Some(TAILNET),
        &[("authorization", "Bearer anything")],
        metadata(),
    )
    .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
}

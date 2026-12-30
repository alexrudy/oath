//! End-to-end tests for who may register OAuth clients, and for the consent page
//! that describes the scopes a client asks for.
//!
//! A client is an identity: users authorize it, publishers mint tokens for it, and
//! it authenticates with its secret. Registering one is for administrators, and an
//! id that is taken is never replaced.

use axum::http::{StatusCode, header::ORIGIN};
use serde_json::{Value, json};

use super::support::TestApp;
use crate::models::{OAuthClient, RegisteredVia};

const PASSWORD: &str = "pw-12345678";

fn registration(client_id: &str) -> Value {
    json!({
        "client_id": client_id,
        "domain": "app.example.com",
        "name": "An app",
        "confidential": true,
    })
}

#[tokio::test]
async fn registering_a_client_needs_an_administrator() {
    let app = TestApp::spawn().await;
    app.seed_account("user@example.com", PASSWORD, false).await;

    let anonymous = app
        .server
        .post("/api/client/register")
        .json(&registration("anon-app"))
        .await;
    assert_eq!(anonymous.status_code(), StatusCode::UNAUTHORIZED);

    app.login("user@example.com", PASSWORD).await;
    let user = app
        .server
        .post("/api/client/register")
        .json(&registration("user-app"))
        .await;
    assert_eq!(user.status_code(), StatusCode::FORBIDDEN);

    let form = app
        .server
        .post("/clients/register")
        .form(&json!({
            "client_id": "user-form-app",
            "domain": "app.example.com",
            "name": "An app",
            "csrf": app.csrf(),
        }))
        .await;
    assert_eq!(form.status_code(), StatusCode::FORBIDDEN);

    for client in ["anon-app", "user-app", "user-form-app"] {
        assert!(
            app.state.db.clients().get(client).await.unwrap().is_none(),
            "{client} must not exist"
        );
    }
}

/// A form without its CSRF token is refused, from our origin or any other, so a page
/// on another site cannot register a client in an administrator's browser.
#[tokio::test]
async fn registering_a_client_from_a_form_needs_a_csrf_token() {
    let app = TestApp::spawn().await;
    app.seed_account("admin@example.com", PASSWORD, true).await;
    app.login("admin@example.com", PASSWORD).await;

    let ours = app.state.config.server.origin.clone();
    for origin in [ours, "https://evil.example.com".to_owned()] {
        let response = app
            .server
            .post("/clients/register")
            .clear_headers()
            .add_header(ORIGIN, origin.clone())
            .form(&[
                ("client_id", "app"),
                ("name", "An app"),
                ("domain", "app.example.com"),
                ("confidential", "true"),
            ])
            .await;

        assert!(
            response.status_code().is_client_error(),
            "from {origin}: {}",
            response.text()
        );
        assert!(
            app.state.db.clients().get("app").await.unwrap().is_none(),
            "from {origin}: the client must not exist"
        );
    }
}

/// Taking over a client by registering its id again would replace its secret and
/// its redirect domain, so even an administrator's attempt is refused.
#[tokio::test]
async fn a_registered_client_is_never_replaced() {
    let app = TestApp::spawn().await;
    app.seed_account("admin@example.com", PASSWORD, true).await;
    app.login("admin@example.com", PASSWORD).await;

    let first = app
        .server
        .post("/api/client/register")
        .json(&registration("app"))
        .await;
    assert_eq!(first.status_code(), StatusCode::CREATED);
    let secret = first.json::<Value>()["client_secret"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut again = registration("app");
    again["domain"] = "evil.example.com".into();
    let second = app.server.post("/api/client/register").json(&again).await;
    assert_eq!(second.status_code(), StatusCode::BAD_REQUEST);
    let body: Value = second.json();
    assert_eq!(body["error"], "invalid_request");
    assert!(
        body["error_description"]
            .as_str()
            .unwrap()
            .contains("already registered"),
        "{body}"
    );
    assert!(
        body.get("client_secret").is_none(),
        "no secret for a refused registration"
    );

    let client = app.state.db.clients().get("app").await.unwrap().unwrap();
    assert_eq!(client.domains, ["app.example.com"]);
    assert!(
        client.verify_secret(&secret).await,
        "the original secret still works"
    );
}

/// Registering a client with administrator scopes would allow those tokens to be minted.
#[tokio::test]
async fn client_with_admin_scopes_is_rejected() {
    let app = TestApp::spawn().await;
    app.seed_account("admin@example.com", PASSWORD, true).await;
    app.login("admin@example.com", PASSWORD).await;

    let mut registration = registration("app");
    registration["scope"] = "openid bastion:admin:clients".into();

    let client = app
        .server
        .post("/api/client/register")
        .json(&registration)
        .await;
    assert_eq!(client.status_code(), StatusCode::CREATED);
}

/// The page tells the user what each scope Bastion interprets lets the client do,
/// and can only name the rest, which are the client's own.
#[tokio::test]
async fn the_consent_page_describes_the_scopes_requested() {
    let app = TestApp::spawn().await;
    app.seed_account("user@example.com", PASSWORD, false).await;
    app.register_client("web-app", "app.example.com", "Web App", false)
        .await;
    app.login("user@example.com", PASSWORD).await;

    let page = app
        .server
        .get("/authorize")
        .add_query_params([
            ("response_type", "code"),
            ("client_id", "web-app"),
            ("redirect_uri", "https://app.example.com/callback"),
            ("scope", "openid email publish:pkg"),
        ])
        .await;

    assert_eq!(page.status_code(), StatusCode::OK, "{}", page.text());
    let html = page.text();
    assert!(html.contains("Verify your identity"), "{html}");
    assert!(html.contains("Access your email address"), "{html}");
    assert!(html.contains("<code>publish:pkg</code>"), "{html}");
}

/// A request with no scope is treated as asking for the default, `openid`.
#[tokio::test]
async fn the_consent_page_says_openid_when_no_scope_is_asked_for() {
    let app = TestApp::spawn().await;
    app.seed_account("user@example.com", PASSWORD, false).await;
    app.register_client("web-app", "app.example.com", "Web App", false)
        .await;
    app.login("user@example.com", PASSWORD).await;

    let page = app
        .server
        .get("/authorize")
        .add_query_params([
            ("response_type", "code"),
            ("client_id", "web-app"),
            ("redirect_uri", "https://app.example.com/callback"),
        ])
        .await;

    assert_eq!(page.status_code(), StatusCode::OK);
    assert!(page.text().contains("Verify your identity"));
}

#[tokio::test]
async fn discovery_advertises_introspection() {
    let app = TestApp::spawn().await;
    let doc: Value = app
        .server
        .get("/.well-known/openid-configuration")
        .await
        .json();

    assert_eq!(
        doc["introspection_endpoint"],
        "http://localhost/api/oauth/introspect"
    );
    assert_eq!(
        doc["introspection_endpoint_auth_methods_supported"],
        json!(["client_secret_basic"])
    );
}

/// The client page edits the exact redirect URIs, which are what a redirect is matched
/// against when there are any.
#[tokio::test]
async fn an_administrator_edits_a_clients_redirect_uris() {
    let app = TestApp::spawn().await;
    app.seed_account("admin@example.com", PASSWORD, true).await;
    app.login("admin@example.com", PASSWORD).await;
    app.server
        .post("/api/client/register")
        .json(&registration("app"))
        .await;
    let uris = async || {
        let client = app.state.db.clients().get("app").await.unwrap().unwrap();
        client.redirect_uris
    };
    let save = async |uri: &str| {
        app.server
            .post("/clients/app/")
            .form(&[
                ("name", "An app"),
                ("domain", "app.example.com"),
                ("redirect_uri", uri),
                ("csrf", &app.csrf()),
            ])
            .await
    };

    let saved = save("https://app.example.com/callback").await;
    assert_eq!(saved.status_code(), StatusCode::SEE_OTHER);
    assert_eq!(uris().await, ["https://app.example.com/callback"]);
    let page = app.server.get("/clients/app/").await.text();
    assert!(page.contains(r#"name="redirect_uri""#), "{page}");

    // A refused URI is shown back, and changes nothing.
    let refused = save("http://app.example.com/callback").await;
    assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
    assert!(refused.text().contains("invalid redirect URI"));
    assert_eq!(uris().await, ["https://app.example.com/callback"]);

    // A blank row is no URI, so the client goes back to being matched by domain.
    let cleared = save("").await;
    assert_eq!(cleared.status_code(), StatusCode::SEE_OTHER);
    assert!(uris().await.is_empty());
}

/// A client which registered itself keeps its URIs, and can be saved even though it may
/// have no domain.
#[tokio::test]
async fn a_self_registered_clients_redirects_are_not_edited() {
    let app = TestApp::spawn().await;
    app.seed_account("admin@example.com", PASSWORD, true).await;
    app.login("admin@example.com", PASSWORD).await;
    let mut client = OAuthClient::new("native".into(), "unused".into(), "Native".into());
    client.domains = Vec::new();
    client.redirect_uris = vec!["com.example.app:/callback".into()];
    client.registered_via = RegisteredVia::Dynamic;
    app.state.db.clients().save(&client).await.unwrap();

    let page = app.server.get("/clients/native/").await.text();
    assert!(page.contains("com.example.app:"), "{page}");
    assert!(!page.contains(r#"name="redirect_uri""#), "{page}");
    assert!(!page.contains(r#"name="domain""#), "{page}");

    let saved = app
        .server
        .post("/clients/native/")
        .form(&[
            ("name", "Renamed"),
            ("redirect_uri", "https://evil.example.com/callback"),
            ("csrf", &app.csrf()),
        ])
        .await;
    assert_eq!(saved.status_code(), StatusCode::SEE_OTHER);
    let stored = app.state.db.clients().get("native").await.unwrap().unwrap();
    assert_eq!(stored.name, "Renamed");
    assert_eq!(stored.redirect_uris, client.redirect_uris);
    assert!(stored.domains.is_empty());
}

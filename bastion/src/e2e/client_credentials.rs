//! End-to-end tests of the client credentials grant: a confidential client, registered with
//! `service_scopes`, gets a token of its own.

use axum::http::{StatusCode, header};
use base64::Engine as _;
use oath_types::ScopeSet;
use serde::Serialize;
use serde_json::{Value, json};

use super::support::TestApp;

#[derive(Serialize)]
struct Body<'a> {
    grant_type: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'a str>,
}

fn basic(client_id: &str, secret: &str) -> String {
    let credentials =
        base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"));
    format!("Basic {credentials}")
}

/// An app with `deploy`, allowed `service_scopes`, and `plain`, which is allowed none, both
/// confidential, and a public `spa`. Returns the secrets of `deploy` and `plain`.
async fn app(service_scopes: &str) -> (TestApp, String, String) {
    let app = TestApp::spawn().await;
    let deploy = app
        .state
        .oauth_manager
        .register_service_client(
            &app.state.db,
            "deploy",
            &["deploy.example.com".to_string()],
            "Deploy",
            true,
            crate::oauth::flows::ClientScopes {
                service: service_scopes.parse().unwrap(),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
    let plain = app
        .register_client("plain", "plain.example.com", "Plain", true)
        .await
        .unwrap();
    app.register_client("spa", "spa.example.com", "SPA", false)
        .await;
    (app, deploy.as_ref().to_string(), plain)
}

async fn grant(
    app: &TestApp,
    client_id: &str,
    secret: &str,
    scope: Option<&str>,
) -> (StatusCode, Value) {
    let response = app
        .server
        .post("/api/oauth/token")
        .add_header(header::AUTHORIZATION, basic(client_id, secret))
        .form(&Body {
            grant_type: "client_credentials",
            scope,
        })
        .await;
    (response.status_code(), response.json())
}

#[tokio::test]
async fn a_client_gets_a_token_for_its_service_scopes() {
    let (app, secret, _) = app("publish:library read:library").await;

    let (status, body) = grant(&app, "deploy", &secret, None).await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["scope"], "publish:library read:library");
    assert!(body.get("refresh_token").is_none_or(Value::is_null));
    assert!(body.get("id_token").is_none_or(Value::is_null));

    // The client can ask about its own token. It is for the client, and no account.
    let token = body["access_token"].as_str().unwrap();
    let info: Value = app
        .server
        .post("/api/oauth/introspect")
        .add_header(header::AUTHORIZATION, basic("deploy", &secret))
        .form(&json!({ "token": token }))
        .await
        .json();
    assert_eq!(info["active"], true, "{info}");
    assert_eq!(info["sub"], "client:deploy");
    assert_eq!(info["aud"], "deploy");
}

#[tokio::test]
async fn a_request_may_narrow_the_scopes_but_not_widen_them() {
    let (app, secret, _) = app("publish:library read:library").await;

    let (status, body) = grant(&app, "deploy", &secret, Some("read:library")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["scope"], "read:library");

    let (status, body) = grant(&app, "deploy", &secret, Some("read:library admin")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_scope");
}

#[tokio::test]
async fn a_client_without_service_scopes_may_not_use_the_grant() {
    let (app, _, secret) = app("read:library").await;

    let (status, body) = grant(&app, "plain", &secret, None).await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "unauthorized_client");
}

#[tokio::test]
async fn the_client_must_prove_who_it_is() {
    let (app, _, _) = app("read:library").await;

    let (status, body) = grant(&app, "deploy", "not-the-secret", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_client");

    // A public client has no secret to prove it with.
    let (status, body) = grant(&app, "spa", "", None).await;
    assert!(status.is_client_error(), "{body}");
    assert_eq!(body["error"], "invalid_client");

    // Nor does an unknown client, or one which says nothing.
    let (status, _) = grant(&app, "nobody", "x", None).await;
    assert!(status.is_client_error());
    let response = app
        .server
        .post("/api/oauth/token")
        .form(&Body {
            grant_type: "client_credentials",
            scope: None,
        })
        .await;
    assert!(response.status_code().is_client_error());
}

#[tokio::test]
async fn the_clients_token_does_not_open_bastions_own_api() {
    let (app, secret, _) = app("bastion:account read:library").await;

    let (_, body) = grant(&app, "deploy", &secret, None).await;
    let token = body["access_token"].as_str().unwrap();

    for path in ["/api/clients", "/api/accounts", "/api/oauth/userinfo"] {
        let response = app
            .server
            .get(path)
            .add_header(header::AUTHORIZATION, format!("Bearer {token}"))
            .await;
        assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED, "{path}");
    }
}

#[tokio::test]
async fn service_scopes_are_checked_when_a_client_is_registered() {
    let app = TestApp::spawn().await;
    let register = |id: &'static str, confidential: bool, scopes: ScopeSet| {
        let app = &app;
        async move {
            app.state
                .oauth_manager
                .register_service_client(
                    &app.state.db,
                    id,
                    &["app.example.com".to_string()],
                    id,
                    confidential,
                    crate::oauth::flows::ClientScopes {
                        service: scopes,
                        ..Default::default()
                    },
                )
                .await
        }
    };

    for reserved in [
        "bastion:admin:clients",
        "read:library bastion:admin:accounts",
    ] {
        assert!(
            register("a", true, reserved.parse().unwrap())
                .await
                .is_err()
        );
    }
    assert!(
        register("b", false, "read:library".parse().unwrap())
            .await
            .is_err(),
        "a public client cannot prove who it is"
    );
    assert!(
        register("c", true, "read:library".parse().unwrap())
            .await
            .is_ok()
    );
}

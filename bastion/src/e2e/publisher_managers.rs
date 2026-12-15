//! End-to-end: a person manages a client's trusted publishers with the token a client gets
//! through the authorization code flow, as Bintainer would (see
//! `reference/CLIENT_PUBLISHERS.md`). The token is for Bastion itself as a resource (RFC 8707),
//! because Bastion refuses a token for any other server.

use axum::http::{StatusCode, header};
use base64::Engine as _;
use oath_testing::http::query_param;
use oath_testing::jwt::KeySet;
use serde_json::{Value, json};

use super::oidc::consent;
use super::support::TestApp;
use crate::oauth::account_grants::PUBLISHERS_ROLE;
use crate::oauth::testing::TrustedKeySet as _;

const REDIRECT: &str = "https://app.example.com/callback";
/// Bastion's own issuer, which is what the test configuration names it.
const BASTION: &str = "http://localhost";
const OTHER: &str = "https://api.example.com";
const SCOPE: &str = "bastion:client:publishers";

/// A signed-in person `ivy`, who holds the role on the confidential client `web-app` and
/// whose client has a ceiling, and the client's secret. `web-app` may ask for tokens for Bastion
/// and for [`OTHER`].
async fn app() -> (TestApp, String) {
    let app = TestApp::spawn_trusting(Some(KeySet::trusted())).await;
    let ivy = app
        .seed_account("ivy@example.com", "pw-12345678", false)
        .await;
    let secret = app
        .register_client("web-app", "app.example.com", "Web App", true)
        .await
        .expect("confidential client has a secret");
    app.allow_resources("web-app", &[BASTION, OTHER]).await;

    app.state
        .db
        .account_grants()
        .set(
            ivy.id,
            "web-app",
            &bastion_api::AccountGrants {
                grants: Vec::new(),
                roles: vec![PUBLISHERS_ROLE.to_owned()],
            },
            "test",
        )
        .await
        .expect("grant the role");
    let ceiling: bastion_api::PublisherCeiling = serde_json::from_value(json!({
        "issuers": ["github"],
        "claims": [{ "key": "repository", "prefix": "acme/" }],
        "max_lifetime": 600,
        "scopes": "publish",
    }))
    .expect("a ceiling");
    app.state
        .db
        .clients()
        .update_publisher_ceiling("web-app", Some(&ceiling), false)
        .await
        .expect("set the ceiling");
    app.state.oauth_manager.forget_client("web-app").await;

    app.login("ivy@example.com", "pw-12345678").await;
    (app, secret)
}

/// The access token `web-app` gets for `resource`, with `scope`, for the signed-in person.
async fn token_for(app: &TestApp, secret: &str, scope: &str, resource: &str) -> String {
    let response = consent(
        app,
        &[
            ("response_type", "code"),
            ("client_id", "web-app"),
            ("redirect_uri", REDIRECT),
            ("scope", scope),
            ("resource", resource),
        ],
    )
    .await;
    let location = response.header(header::LOCATION);
    let code = query_param(location.to_str().unwrap(), "code")
        .unwrap_or_else(|| panic!("no code in {location:?}"));

    let credentials = base64::engine::general_purpose::STANDARD.encode(format!("web-app:{secret}"));
    let response = app
        .server
        .post("/api/oauth/token")
        .add_header(header::AUTHORIZATION, format!("Basic {credentials}"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
        ])
        .await;
    assert_eq!(
        response.status_code(),
        StatusCode::OK,
        "{}",
        response.text()
    );
    response.json::<Value>()["access_token"]
        .as_str()
        .expect("an access token")
        .to_owned()
}

fn publisher(repository: &str) -> Value {
    json!({
        "issuer": "github",
        "claims": [{ "key": "repository", "value": repository }],
        "scope": "publish",
        "lifetime": 300,
    })
}

#[tokio::test]
async fn a_person_manages_publishers_with_a_token_for_bastion() {
    let (app, secret) = app().await;
    let token = token_for(&app, &secret, &format!("openid {SCOPE}"), BASTION).await;
    let list = "/api/clients/web-app/trusted-publishers";

    let created = app
        .server
        .post(list)
        .authorization_bearer(&token)
        .json(&publisher("acme/widgets"))
        .await;
    assert_eq!(
        created.status_code(),
        StatusCode::CREATED,
        "{}",
        created.text()
    );

    let listed = app.server.get(list).authorization_bearer(&token).await;
    assert_eq!(listed.status_code(), StatusCode::OK);
    assert_eq!(listed.json::<Value>().as_array().unwrap().len(), 1);

    // The ceiling holds for the token as it does for any manager.
    let over = app
        .server
        .post(list)
        .authorization_bearer(&token)
        .json(&publisher("evil/widgets"))
        .await;
    assert_eq!(over.status_code(), StatusCode::FORBIDDEN, "{}", over.text());
}

#[tokio::test]
async fn the_login_token_is_not_bastions_and_a_second_authorization_gets_one_that_is() {
    let (app, secret) = app().await;
    let list = "/api/clients/web-app/trusted-publishers";

    // What a login gets: a token for the service, which Bastion refuses.
    let login = token_for(&app, &secret, "openid", OTHER).await;
    let response = app.server.get(list).authorization_bearer(&login).await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);

    // A second authorization by the same client, for the same person and for Bastion, which the
    // first does not stand in the way of. Bintainer asks for it when the page is opened.
    let managing = token_for(&app, &secret, &format!("openid {SCOPE}"), BASTION).await;
    let response = app.server.get(list).authorization_bearer(&managing).await;
    assert_eq!(
        response.status_code(),
        StatusCode::OK,
        "{}",
        response.text()
    );

    // The token for Bastion names Bastion as its audience, and the client it was issued to.
    let claims = oath_testing::jwt::decode_jwt_payload(&managing);
    assert_eq!(claims["aud"], BASTION);
    assert_eq!(claims["client_id"], "web-app");
    // Each is still what it was.
    let response = app.server.get(list).authorization_bearer(&login).await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_token_for_bastion_without_the_scope_is_refused() {
    let (app, secret) = app().await;
    let token = token_for(&app, &secret, "openid", BASTION).await;

    let response = app
        .server
        .get("/api/clients/web-app/trusted-publishers")
        .authorization_bearer(&token)
        .await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
}

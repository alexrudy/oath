//! End-to-end tests of resource indicators (RFC 8707): a client asks for a token for a
//! resource server, and the token's audience is that server.

use std::sync::Arc;

use async_trait::async_trait;
use axum::http::{StatusCode, header};
use axum_test::TestResponse;
use base64::Engine as _;
use jaws::key::{JwkSet, PublicWebKey};
use oath_resource::{Issuer, JwtVerifier, KeySource, KeySourceError};
use oath_testing::http::query_param;
use oath_testing::jwt::decode_jwt_payload;
use serde_json::{Value, json};

use super::oidc::{authorization_code, consent, exchange};
use super::support::TestApp;

const REDIRECT: &str = "https://app.example.com/callback";
const API: &str = "https://api.example.com";
const OTHER: &str = "https://other.example.com";

fn basic(client_id: &str, secret: &str) -> String {
    let credentials =
        base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"));
    format!("Basic {credentials}")
}

/// An app with a signed-in person and a confidential client `web-app`, which may ask for
/// tokens for [`API`]. Returns the client's secret.
async fn app() -> (TestApp, String) {
    let app = TestApp::spawn().await;
    app.seed_account("ivy@example.com", "pw-12345678", false)
        .await;
    let secret = app
        .register_client("web-app", "app.example.com", "Web App", true)
        .await
        .expect("confidential client has a secret");
    app.allow_resources("web-app", &[API]).await;
    app.login("ivy@example.com", "pw-12345678").await;
    (app, secret)
}

/// Ask to authorize `web-app`, naming each of `resources`, as the signed-in person.
async fn authorize(app: &TestApp, resources: &[&str]) -> TestResponse {
    let mut query = vec![
        ("response_type", "code"),
        ("client_id", "web-app"),
        ("redirect_uri", REDIRECT),
        ("scope", "openid"),
        ("state", "state-xyz"),
    ];
    query.extend(resources.iter().map(|resource| ("resource", *resource)));
    app.server.get("/authorize").add_query_params(query).await
}

/// The code for a person's consent to `web-app` for `resources`.
async fn code_for(app: &TestApp, resources: &[&str]) -> String {
    let mut request = vec![
        ("response_type", "code"),
        ("client_id", "web-app"),
        ("redirect_uri", REDIRECT),
        ("scope", "openid"),
    ];
    request.extend(resources.iter().map(|resource| ("resource", *resource)));
    let response = consent(app, &request).await;
    let location = response.header(header::LOCATION);
    query_param(location.to_str().unwrap(), "code")
        .unwrap_or_else(|| panic!("no code in {location:?}"))
}

/// Exchange `code` as `web-app`, naming each of `resources`.
async fn redeem(app: &TestApp, secret: &str, code: &str, resources: &[&str]) -> TestResponse {
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", REDIRECT),
    ];
    form.extend(resources.iter().map(|resource| ("resource", *resource)));
    app.server
        .post("/api/oauth/token")
        .add_header(header::AUTHORIZATION, basic("web-app", secret))
        .form(&form)
        .await
}

async fn refresh(
    app: &TestApp,
    secret: &str,
    refresh_token: &str,
    resources: &[&str],
) -> TestResponse {
    let mut form = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
    ];
    form.extend(resources.iter().map(|resource| ("resource", *resource)));
    app.server
        .post("/api/oauth/token")
        .add_header(header::AUTHORIZATION, basic("web-app", secret))
        .form(&form)
        .await
}

/// How a page shows `value`: the templates escape `/`.
fn escaped(value: &str) -> String {
    value.replace('/', "&#x2f;")
}

fn error_of(body: &Value) -> &str {
    body["error"].as_str().unwrap_or_default()
}

/// The tokens of a response which went well.
async fn tokens(response: TestResponse) -> Value {
    assert_eq!(
        response.status_code(),
        StatusCode::OK,
        "{}",
        response.text()
    );
    response.json()
}

fn assert_invalid_target(response: &TestResponse) {
    assert_eq!(
        response.status_code(),
        StatusCode::BAD_REQUEST,
        "{}",
        response.text()
    );
    assert_eq!(error_of(&response.json::<Value>()), "invalid_target");
}

fn assert_redirected_with_invalid_target(response: &TestResponse) {
    assert!(
        response.status_code().is_redirection(),
        "{} {}",
        response.status_code(),
        response.text()
    );
    let location = response.header(header::LOCATION);
    let location = location.to_str().unwrap();
    assert!(location.starts_with(REDIRECT), "{location}");
    assert_eq!(
        query_param(location, "error").as_deref(),
        Some("invalid_target")
    );
    assert_eq!(query_param(location, "state").as_deref(), Some("state-xyz"));
    assert_eq!(query_param(location, "code"), None);
}

#[tokio::test]
async fn a_token_without_a_resource_is_for_the_client() {
    let (app, secret) = app().await;
    app.allow_resources("web-app", &[]).await;
    let code = authorization_code(&app, "web-app", REDIRECT).await;

    let body = tokens(exchange(&app, "web-app", &secret, REDIRECT, &code).await).await;

    let claims = decode_jwt_payload(body["access_token"].as_str().unwrap());
    assert_eq!(claims["aud"], "web-app");
    assert_eq!(claims["client_id"], "web-app");
}

#[tokio::test]
async fn a_token_for_a_resource_has_it_as_its_audience() {
    let (app, secret) = app().await;
    let code = code_for(&app, &[API]).await;

    let body = tokens(redeem(&app, &secret, &code, &[]).await).await;

    let access = decode_jwt_payload(body["access_token"].as_str().unwrap());
    assert_eq!(access["aud"], API);
    assert_eq!(access["client_id"], "web-app");
    assert!(access.get("resource").is_none());

    // The refresh token is Bastion's and the client's, and remembers where its access
    // tokens go. The ID token is for the client, whatever the resource.
    let refresh = decode_jwt_payload(body["refresh_token"].as_str().unwrap());
    assert_eq!(refresh["aud"], "web-app");
    assert_eq!(refresh["resource"], API);
    let id_token = decode_jwt_payload(body["id_token"].as_str().unwrap());
    assert_eq!(id_token["aud"], "web-app");

    // The client is still the one who may ask about it.
    let info: Value = app
        .server
        .post("/api/oauth/introspect")
        .add_header(header::AUTHORIZATION, basic("web-app", &secret))
        .form(&json!({ "token": body["access_token"] }))
        .await
        .json();
    assert_eq!(info["active"], true, "{info}");
    assert_eq!(info["aud"], API);
    assert_eq!(info["client_id"], "web-app");
}

#[tokio::test]
async fn a_token_for_a_resource_does_not_open_bastions_api() {
    let (app, secret) = app().await;
    let code = code_for(&app, &[API]).await;
    let body = tokens(redeem(&app, &secret, &code, &[]).await).await;
    let token = body["access_token"].as_str().unwrap();

    // It is the resource's token. Whoever holds it there must not be able to use it here.
    let response = app
        .server
        .get("/api/oauth/userinfo")
        .authorization_bearer(token)
        .await;
    assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);

    // A token for the client itself does, which the client has only when it has no resources.
    app.allow_resources("web-app", &[]).await;
    let code = authorization_code(&app, "web-app", REDIRECT).await;
    let body = tokens(exchange(&app, "web-app", &secret, REDIRECT, &code).await).await;
    let response = app
        .server
        .get("/api/oauth/userinfo")
        .authorization_bearer(body["access_token"].as_str().unwrap())
        .await;
    assert_eq!(response.status_code(), StatusCode::OK);
}

#[tokio::test]
async fn bastion_accepts_a_token_for_itself_as_a_resource() {
    let (app, secret) = app().await;
    app.allow_resources("web-app", &["http://localhost"]).await;
    let code = code_for(&app, &["http://localhost"]).await;
    let body = tokens(redeem(&app, &secret, &code, &[]).await).await;

    let response = app
        .server
        .get("/api/oauth/userinfo")
        .authorization_bearer(body["access_token"].as_str().unwrap())
        .await;
    assert_eq!(response.status_code(), StatusCode::OK);
}

/// What a service which verifies tokens with `oath-resource` makes of Bastion's keys.
struct Keys(Arc<JwkSet<PublicWebKey>>);

#[async_trait]
impl KeySource for Keys {
    async fn fetch(&self, _: &str) -> Result<Arc<JwkSet<PublicWebKey>>, KeySourceError> {
        Ok(self.0.clone())
    }
}

#[tokio::test]
async fn the_resource_server_accepts_its_token_and_no_other() {
    let (app, secret) = app().await;
    app.allow_resources("web-app", &[API, OTHER]).await;
    let jwks: JwkSet<PublicWebKey> = app.server.get("/.well-known/jwks.json").await.json();
    let server = |audience: &str| {
        JwtVerifier::new(
            [Issuer::new("bastion", "http://localhost").audience(audience)],
            Arc::new(Keys(Arc::new(jwks.clone()))),
        )
        .unwrap()
    };

    let code = code_for(&app, &[API]).await;
    let body = tokens(redeem(&app, &secret, &code, &[]).await).await;
    let token = body["access_token"].as_str().unwrap();

    let verified = server(API).verify(token).await.expect("its own token");
    assert_eq!(verified.claims["client_id"], "web-app");
    assert!(server(OTHER).verify(token).await.is_err());
    assert!(server("web-app").verify(token).await.is_err());

    // A token for the client is no good to a resource server.
    app.allow_resources("web-app", &[]).await;
    let code = authorization_code(&app, "web-app", REDIRECT).await;
    let body = tokens(exchange(&app, "web-app", &secret, REDIRECT, &code).await).await;
    assert!(
        server(API)
            .verify(body["access_token"].as_str().unwrap())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_resource_server_takes_only_the_access_token() {
    let (app, secret) = app().await;
    app.allow_resources("web-app", &[]).await;
    let jwks: JwkSet<PublicWebKey> = app.server.get("/.well-known/jwks.json").await.json();
    let verifier = |requiring: bool| {
        let issuer = Issuer::new("bastion", "http://localhost").audience("web-app");
        let issuer = if requiring {
            issuer.requiring_access_token_type()
        } else {
            issuer
        };
        JwtVerifier::new([issuer], Arc::new(Keys(Arc::new(jwks.clone())))).unwrap()
    };

    let code = authorization_code(&app, "web-app", REDIRECT).await;
    let body = tokens(exchange(&app, "web-app", &secret, REDIRECT, &code).await).await;
    let access = body["access_token"].as_str().unwrap();
    let id_token = body["id_token"].as_str().unwrap();
    let refresh = body["refresh_token"].as_str().unwrap();

    for requiring in [false, true] {
        let verifier = verifier(requiring);
        assert!(
            verifier.verify(access).await.is_ok(),
            "access token, requiring {requiring}"
        );
        assert!(
            verifier.verify(id_token).await.is_err(),
            "ID token, requiring {requiring}"
        );
        assert!(
            verifier.verify(refresh).await.is_err(),
            "refresh token, requiring {requiring}"
        );
    }

    // The userinfo answer is about the person, and carries no token type.
    let response = app
        .server
        .get("/api/oauth/userinfo")
        .authorization_bearer(access)
        .await;
    assert_eq!(response.status_code(), StatusCode::OK);
    assert!(response.json::<Value>().get("token_type").is_none());
}

#[tokio::test]
async fn an_authorization_request_for_a_resource_the_client_may_not_have_is_refused() {
    let (app, _) = app().await;

    for resources in [
        // Not on the client's list.
        vec![OTHER],
        // Not a URI, or with a fragment.
        vec!["api"],
        vec!["https://api.example.com/#top"],
        // One of several which is not on the list spoils them all.
        vec![API, OTHER],
    ] {
        let response = authorize(&app, &resources).await;
        assert_redirected_with_invalid_target(&response);
    }

    // On the consent form too, which is what a person's answer posts to.
    let response = consent(
        &app,
        &[
            ("response_type", "code"),
            ("client_id", "web-app"),
            ("redirect_uri", REDIRECT),
            ("resource", OTHER),
        ],
    )
    .await;
    assert!(response.status_code().is_client_error() || response.status_code().is_redirection());
    assert!(
        response
            .maybe_header(header::LOCATION)
            .is_none_or(|location| query_param(location.to_str().unwrap(), "code").is_none())
    );
}

#[tokio::test]
async fn the_consent_page_says_which_resource_the_tokens_are_for() {
    let (app, _) = app().await;

    let response = authorize(&app, &[API]).await;

    assert_eq!(response.status_code(), StatusCode::OK);
    let page = response.text();
    assert!(page.contains(&escaped(API)), "{page}");
    assert!(
        page.contains(r#"name="resource""#),
        "the answer must carry the resource back"
    );
}

#[tokio::test]
async fn a_token_request_may_name_the_resource_a_code_was_given_for_and_no_other() {
    let (app, secret) = app().await;
    app.allow_resources("web-app", &[API, OTHER]).await;

    // The same one is fine.
    let code = code_for(&app, &[API]).await;
    let body = tokens(redeem(&app, &secret, &code, &[API]).await).await;
    assert_eq!(
        decode_jwt_payload(body["access_token"].as_str().unwrap())["aud"],
        API
    );

    // Another is not, and spends the code.
    let code = code_for(&app, &[API]).await;
    assert_invalid_target(&redeem(&app, &secret, &code, &[OTHER]).await);
    assert_eq!(
        redeem(&app, &secret, &code, &[]).await.status_code(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn a_client_with_resources_must_name_one() {
    let (app, secret) = app().await;

    // Else the token would be for the client, and say nothing of who holds it.
    assert_redirected_with_invalid_target(&authorize(&app, &[]).await);

    // A code given for none, from before the client had resources, is not enough either.
    app.allow_resources("web-app", &[]).await;
    let code = code_for(&app, &[]).await;
    app.allow_resources("web-app", &[API]).await;
    assert_invalid_target(&redeem(&app, &secret, &code, &[]).await);

    app.allow_resources("web-app", &[]).await;
    let code = authorization_code(&app, "web-app", REDIRECT).await;
    let first = tokens(exchange(&app, "web-app", &secret, REDIRECT, &code).await).await;
    app.allow_resources("web-app", &[API]).await;
    let refresh_token = first["refresh_token"].as_str().unwrap();
    assert_invalid_target(&refresh(&app, &secret, refresh_token, &[]).await);
}

#[tokio::test]
async fn a_token_request_for_a_resource_the_client_may_not_have_is_refused() {
    let (app, secret) = app().await;

    for resources in [vec![OTHER], vec!["api"], vec![API, OTHER], vec![""]] {
        let code = code_for(&app, &[API]).await;
        assert_invalid_target(&redeem(&app, &secret, &code, &resources).await);
    }
}

#[tokio::test]
async fn a_refresh_keeps_the_resource_and_cannot_change_it() {
    let (app, secret) = app().await;
    app.allow_resources("web-app", &[API, OTHER]).await;
    let code = code_for(&app, &[API]).await;
    let first = tokens(redeem(&app, &secret, &code, &[]).await).await;

    // Another resource is refused, and does not spend the refresh token.
    let refresh_token = first["refresh_token"].as_str().unwrap();
    assert_invalid_target(&refresh(&app, &secret, refresh_token, &[OTHER]).await);
    assert_invalid_target(&refresh(&app, &secret, refresh_token, &[API, OTHER]).await);

    // Naming it again, or nothing, gets a token for it, and a refresh token which still
    // remembers it.
    let second = tokens(refresh(&app, &secret, refresh_token, &[API]).await).await;
    assert_eq!(
        decode_jwt_payload(second["access_token"].as_str().unwrap())["aud"],
        API
    );
    let refresh_token = second["refresh_token"].as_str().unwrap();
    let third = tokens(refresh(&app, &secret, refresh_token, &[]).await).await;
    assert_eq!(
        decode_jwt_payload(third["access_token"].as_str().unwrap())["aud"],
        API
    );
    assert_eq!(
        decode_jwt_payload(third["refresh_token"].as_str().unwrap())["resource"],
        API
    );
}

#[tokio::test]
async fn a_refresh_of_tokens_for_the_client_may_name_a_resource() {
    let (app, secret) = app().await;
    app.allow_resources("web-app", &[]).await;
    let code = authorization_code(&app, "web-app", REDIRECT).await;
    let first = tokens(exchange(&app, "web-app", &secret, REDIRECT, &code).await).await;
    let refresh_token = first["refresh_token"].as_str().unwrap();
    app.allow_resources("web-app", &[API]).await;

    // Not one the client may not have.
    assert_invalid_target(&refresh(&app, &secret, refresh_token, &[OTHER]).await);

    let second = tokens(refresh(&app, &secret, refresh_token, &[API]).await).await;
    assert_eq!(
        decode_jwt_payload(second["access_token"].as_str().unwrap())["aud"],
        API
    );
}

#[tokio::test]
async fn a_refresh_for_a_resource_taken_off_the_clients_list_is_refused() {
    let (app, secret) = app().await;
    let code = code_for(&app, &[API]).await;
    let first = tokens(redeem(&app, &secret, &code, &[]).await).await;

    app.allow_resources("web-app", &[]).await;

    let refresh_token = first["refresh_token"].as_str().unwrap();
    assert_invalid_target(&refresh(&app, &secret, refresh_token, &[]).await);
}

#[tokio::test]
async fn a_client_with_no_resources_may_ask_for_none() {
    let (app, secret) = app().await;
    app.register_client("plain", "plain.example.com", "Plain", false)
        .await;

    let response = app
        .server
        .get("/authorize")
        .add_query_params([
            ("response_type", "code"),
            ("client_id", "plain"),
            ("redirect_uri", "https://plain.example.com/cb"),
            ("resource", API),
            ("state", "state-xyz"),
        ])
        .await;
    assert!(response.status_code().is_redirection());
    let location = response.header(header::LOCATION);
    assert_eq!(
        query_param(location.to_str().unwrap(), "error").as_deref(),
        Some("invalid_target")
    );
    let _ = secret;
}

#[tokio::test]
async fn the_client_credentials_grant_takes_a_resource() {
    let app = TestApp::spawn().await;
    let secret = app
        .state
        .clients
        .register_service_client(
            "deploy",
            &["deploy.example.com".to_string()],
            "Deploy",
            true,
            crate::clients::ClientScopes {
                service: "publish:library".parse().unwrap(),
                resources: vec![API.to_string()],
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
    let grant = |resources: Vec<&'static str>| {
        let app = &app;
        let secret = secret.as_ref().to_string();
        async move {
            let mut form = vec![("grant_type", "client_credentials")];
            form.extend(resources.into_iter().map(|resource| ("resource", resource)));
            app.server
                .post("/api/oauth/token")
                .add_header(header::AUTHORIZATION, basic("deploy", &secret))
                .form(&form)
                .await
        }
    };

    let body = tokens(grant(vec![API]).await).await;
    let claims = decode_jwt_payload(body["access_token"].as_str().unwrap());
    assert_eq!(claims["aud"], API);
    assert_eq!(claims["client_id"], "deploy");
    assert_eq!(claims["sub"], "client:deploy");

    // Without one, it would be for the client, which has resources of its own.
    for resources in [vec![], vec![OTHER], vec!["api"], vec![API, OTHER]] {
        assert_invalid_target(&grant(resources).await);
    }
}

/// A client which may ask for [`API`] and [`OTHER`].
async fn app_with_two_resources() -> (TestApp, String) {
    let (app, secret) = app().await;
    app.allow_resources("web-app", &[API, OTHER]).await;
    (app, secret)
}

fn audience_of(body: &Value) -> Value {
    decode_jwt_payload(body["access_token"].as_str().unwrap())["aud"].clone()
}

#[tokio::test]
async fn a_token_for_several_resources_has_them_all_as_its_audience() {
    let (app, secret) = app_with_two_resources().await;
    let code = code_for(&app, &[API, OTHER]).await;

    let body = tokens(redeem(&app, &secret, &code, &[]).await).await;

    assert_eq!(audience_of(&body), json!([API, OTHER]));
    let refresh = decode_jwt_payload(body["refresh_token"].as_str().unwrap());
    assert_eq!(refresh["aud"], "web-app");
    assert_eq!(refresh["resource"], json!([API, OTHER]));
    // Its client is still the one it was issued to.
    assert_eq!(
        decode_jwt_payload(body["access_token"].as_str().unwrap())["client_id"],
        "web-app"
    );
}

#[tokio::test]
async fn a_resource_named_twice_is_named_once() {
    let (app, secret) = app_with_two_resources().await;
    let code = code_for(&app, &[API, API]).await;

    let body = tokens(redeem(&app, &secret, &code, &[API, API]).await).await;

    assert_eq!(audience_of(&body), API);
}

#[tokio::test]
async fn the_consent_page_says_every_resource_the_tokens_are_for() {
    let (app, _) = app_with_two_resources().await;

    let response = authorize(&app, &[API, OTHER]).await;

    assert_eq!(response.status_code(), StatusCode::OK);
    let page = response.text();
    assert!(page.contains(&escaped(API)), "{page}");
    assert!(page.contains(&escaped(OTHER)), "{page}");
    assert_eq!(
        page.matches(r#"name="resource""#).count(),
        2,
        "the answer must carry each resource back"
    );
}

/// Ask to authorize `web-app` for `scope` at each of `resources`. Whether the person was
/// asked, rather than sent straight back with a code.
async fn asks(app: &TestApp, scope: &str, resources: &[&str]) -> bool {
    let response = app
        .server
        .get("/authorize")
        .add_query_params(request(scope, resources))
        .await;
    match response.status_code() {
        StatusCode::OK => true,
        status => {
            assert!(status.is_redirection(), "{status} {}", response.text());
            let location = response.header(header::LOCATION);
            let location = location.to_str().unwrap();
            assert!(query_param(location, "code").is_some(), "{location}");
            false
        }
    }
}

fn request<'a>(scope: &'a str, resources: &[&'a str]) -> Vec<(&'static str, &'a str)> {
    let mut request = vec![
        ("response_type", "code"),
        ("client_id", "web-app"),
        ("redirect_uri", REDIRECT),
        ("scope", scope),
    ];
    request.extend(resources.iter().map(|resource| ("resource", *resource)));
    request
}

#[tokio::test]
async fn a_person_is_asked_again_for_a_resource_they_have_not_approved() {
    let (app, _) = app_with_two_resources().await;
    consent(&app, &request("openid", &[API])).await;
    assert!(!asks(&app, "openid", &[API]).await);

    assert!(asks(&app, "openid", &[OTHER]).await);
    assert!(asks(&app, "openid", &[API, OTHER]).await);

    // Approving another keeps the first.
    consent(&app, &request("openid", &[OTHER])).await;
    assert!(!asks(&app, "openid", &[API]).await);
    assert!(!asks(&app, "openid", &[API, OTHER]).await);
}

#[tokio::test]
async fn a_scope_is_approved_only_at_the_resources_it_was_asked_for() {
    let (app, _) = app_with_two_resources().await;
    consent(&app, &request("openid read", &[API])).await;
    consent(&app, &request("openid write", &[OTHER])).await;

    assert!(!asks(&app, "read", &[API]).await);
    assert!(!asks(&app, "write", &[OTHER]).await);
    assert!(asks(&app, "write", &[API]).await);
    assert!(asks(&app, "read", &[API, OTHER]).await);
}

#[tokio::test]
async fn revoking_an_application_forgets_its_resources() {
    let (app, _) = app().await;
    consent(&app, &request("openid", &[API])).await;
    let manager = &app.state.oauth_manager;
    let accounts = app.state.db.accounts();
    let ivy = accounts
        .get_by_email("ivy@example.com")
        .await
        .unwrap()
        .unwrap();
    manager
        .revoke_authorization(&app.state.db, ivy.id, "web-app")
        .await
        .unwrap();

    assert!(asks(&app, "openid", &[API]).await);
}

#[tokio::test]
async fn a_token_request_may_ask_for_fewer_resources_than_the_code_was_given_for() {
    let (app, secret) = app_with_two_resources().await;

    // The same ones, in any order, or some of them. Not one more.
    for (asked, audience) in [
        (vec![OTHER, API], json!([OTHER, API])),
        (vec![OTHER], json!(OTHER)),
    ] {
        let code = code_for(&app, &[API, OTHER]).await;
        let body = tokens(redeem(&app, &secret, &code, &asked).await).await;
        assert_eq!(audience_of(&body), audience);
    }

    let code = code_for(&app, &[API]).await;
    assert_invalid_target(&redeem(&app, &secret, &code, &[API, OTHER]).await);
}

#[tokio::test]
async fn a_refresh_may_ask_for_fewer_resources_and_later_for_all_of_them() {
    let (app, secret) = app_with_two_resources().await;
    let code = code_for(&app, &[API, OTHER]).await;
    let first = tokens(redeem(&app, &secret, &code, &[]).await).await;

    let second =
        tokens(refresh(&app, &secret, first["refresh_token"].as_str().unwrap(), &[]).await).await;
    assert_eq!(audience_of(&second), json!([API, OTHER]));

    // Asking for fewer narrows that access token.
    let third = tokens(
        refresh(
            &app,
            &secret,
            second["refresh_token"].as_str().unwrap(),
            &[OTHER],
        )
        .await,
    )
    .await;
    assert_eq!(audience_of(&third), OTHER);

    // The refresh token still stands for everything: the other one can be asked for, and
    // naming none asks for them all.
    let refresh_token = third["refresh_token"].as_str().unwrap();
    let fourth = tokens(refresh(&app, &secret, refresh_token, &[API]).await).await;
    assert_eq!(audience_of(&fourth), API);
    let refresh_token = fourth["refresh_token"].as_str().unwrap();
    let fifth = tokens(refresh(&app, &secret, refresh_token, &[]).await).await;
    assert_eq!(audience_of(&fifth), json!([API, OTHER]));
}

#[tokio::test]
async fn a_code_redeemed_for_fewer_resources_can_be_refreshed_for_the_others() {
    let (app, secret) = app_with_two_resources().await;
    let code = code_for(&app, &[API, OTHER]).await;
    let first = tokens(redeem(&app, &secret, &code, &[API]).await).await;
    assert_eq!(audience_of(&first), API);

    let refresh_token = first["refresh_token"].as_str().unwrap();
    let second = tokens(refresh(&app, &secret, refresh_token, &[OTHER]).await).await;
    assert_eq!(audience_of(&second), OTHER);
}

#[tokio::test]
async fn a_refresh_is_for_no_more_than_the_code_was_given_for() {
    let (app, secret) = app_with_two_resources().await;

    // The client may ask for both, but the person approved one.
    let code = code_for(&app, &[API]).await;
    let first = tokens(redeem(&app, &secret, &code, &[]).await).await;
    let refresh_token = first["refresh_token"].as_str().unwrap();
    assert_invalid_target(&refresh(&app, &secret, refresh_token, &[API, OTHER]).await);

    // A code given for none, from before the client had resources, takes the one it is
    // redeemed for.
    app.allow_resources("web-app", &[]).await;
    let code = code_for(&app, &[]).await;
    app.allow_resources("web-app", &[API, OTHER]).await;
    let first = tokens(redeem(&app, &secret, &code, &[API]).await).await;
    let refresh_token = first["refresh_token"].as_str().unwrap();
    assert_invalid_target(&refresh(&app, &secret, refresh_token, &[OTHER]).await);
    let second = tokens(refresh(&app, &secret, refresh_token, &[]).await).await;
    assert_eq!(audience_of(&second), API);
}

#[tokio::test]
async fn each_resource_server_accepts_a_token_for_several() {
    let (app, secret) = app_with_two_resources().await;
    let jwks: JwkSet<PublicWebKey> = app.server.get("/.well-known/jwks.json").await.json();
    let server = |audience: &str| {
        JwtVerifier::new(
            [Issuer::new("bastion", "http://localhost").audience(audience)],
            Arc::new(Keys(Arc::new(jwks.clone()))),
        )
        .unwrap()
    };
    let code = code_for(&app, &[API, OTHER]).await;
    let body = tokens(redeem(&app, &secret, &code, &[]).await).await;
    let token = body["access_token"].as_str().unwrap();

    for audience in [API, OTHER] {
        server(audience).verify(token).await.expect(audience);
    }
    assert!(
        server("https://third.example.com")
            .verify(token)
            .await
            .is_err()
    );
    assert!(server("web-app").verify(token).await.is_err());
}

#[tokio::test]
async fn bastion_accepts_a_token_for_several_resources_only_if_it_is_one() {
    let (app, secret) = app().await;
    app.allow_resources("web-app", &["http://localhost", OTHER])
        .await;
    let userinfo = |token: String| {
        let app = &app;
        async move {
            app.server
                .get("/api/oauth/userinfo")
                .authorization_bearer(token)
                .await
                .status_code()
        }
    };

    let code = code_for(&app, &["http://localhost", OTHER]).await;
    let body = tokens(redeem(&app, &secret, &code, &[]).await).await;
    assert_eq!(
        userinfo(body["access_token"].as_str().unwrap().into()).await,
        StatusCode::OK
    );

    // Another resource server's token is not Bastion's, however many it is for.
    app.allow_resources("web-app", &[API, OTHER]).await;
    let code = code_for(&app, &[API, OTHER]).await;
    let body = tokens(redeem(&app, &secret, &code, &[]).await).await;
    assert_eq!(
        userinfo(body["access_token"].as_str().unwrap().into()).await,
        StatusCode::UNAUTHORIZED
    );
}

mod device {
    use std::time::Duration;

    use super::*;
    use crate::testing::TestApp as App;

    const GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

    async fn app() -> TestApp {
        let app = TestApp::from_builder(
            App::builder().configure(|config| config.oauth.device_poll_interval = Duration::ZERO),
        )
        .await;
        app.seed_account("ivy@example.com", "pw-12345678", false)
            .await;
        app.register_client("cli", "cli.example.com", "Command Line", false)
            .await;
        app.allow_device_flow("cli").await;
        app.allow_resources("cli", &[API]).await;
        app
    }

    async fn start(app: &TestApp, resources: &[&str]) -> TestResponse {
        let mut form = vec![("client_id", "cli"), ("scope", "openid")];
        form.extend(resources.iter().map(|resource| ("resource", *resource)));
        app.server
            .post("/api/oauth/device_authorization")
            .form(&form)
            .await
    }

    async fn poll(app: &TestApp, device_code: &str, resources: &[&str]) -> TestResponse {
        let mut form = vec![
            ("grant_type", GRANT),
            ("device_code", device_code),
            ("client_id", "cli"),
        ];
        form.extend(resources.iter().map(|resource| ("resource", *resource)));
        app.server.post("/api/oauth/token").form(&form).await
    }

    async fn approve(app: &TestApp, user_code: &str) {
        app.login("ivy@example.com", "pw-12345678").await;
        let csrf = app.csrf();
        app.server
            .post("/device")
            .form(&[
                ("user_code", user_code),
                ("action", "allow"),
                ("csrf", csrf.as_str()),
            ])
            .await;
    }

    #[tokio::test]
    async fn a_device_gets_a_token_for_the_resource_it_asked_for() {
        let app = app().await;
        let codes = tokens(start(&app, &[API]).await).await;
        let device_code = codes["device_code"].as_str().unwrap();

        // The person is told what the tokens are for.
        app.login("ivy@example.com", "pw-12345678").await;
        let page = app
            .server
            .get("/device")
            .add_query_param("user_code", codes["user_code"].as_str().unwrap())
            .await;
        assert!(page.text().contains(&escaped(API)), "{}", page.text());

        approve(&app, codes["user_code"].as_str().unwrap()).await;

        // The device cannot swap it for another when it collects them.
        assert_invalid_target(&poll(&app, device_code, &[OTHER]).await);
    }

    #[tokio::test]
    async fn the_collected_token_is_for_the_resource() {
        let app = app().await;
        let codes = tokens(start(&app, &[API]).await).await;
        approve(&app, codes["user_code"].as_str().unwrap()).await;

        let body = tokens(poll(&app, codes["device_code"].as_str().unwrap(), &[]).await).await;

        let claims = decode_jwt_payload(body["access_token"].as_str().unwrap());
        assert_eq!(claims["aud"], API);
        assert_eq!(claims["client_id"], "cli");
        assert_eq!(
            decode_jwt_payload(body["refresh_token"].as_str().unwrap())["resource"],
            API
        );
    }

    #[tokio::test]
    async fn approving_a_device_approves_its_resources() {
        let app = app().await;
        app.allow_resources("cli", &[API, OTHER]).await;
        let codes = tokens(start(&app, &[API]).await).await;
        approve(&app, codes["user_code"].as_str().unwrap()).await;

        for (resource, asked) in [(API, false), (OTHER, true)] {
            let response = app
                .server
                .get("/authorize")
                .add_query_params([
                    ("response_type", "code"),
                    ("client_id", "cli"),
                    ("redirect_uri", "https://cli.example.com/callback"),
                    ("scope", "openid"),
                    ("resource", resource),
                    (
                        "code_challenge",
                        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                    ),
                    ("code_challenge_method", "S256"),
                ])
                .await;
            assert_eq!(response.status_code().is_success(), asked, "{resource}");
        }
    }

    #[tokio::test]
    async fn a_device_may_ask_for_several_resources() {
        let app = app().await;
        app.allow_resources("cli", &[API, OTHER]).await;
        let codes = tokens(start(&app, &[API, OTHER]).await).await;
        approve(&app, codes["user_code"].as_str().unwrap()).await;

        let body = tokens(poll(&app, codes["device_code"].as_str().unwrap(), &[]).await).await;

        assert_eq!(audience_of(&body), json!([API, OTHER]));
    }

    #[tokio::test]
    async fn a_device_may_not_ask_for_what_its_client_may_not_have() {
        let app = app().await;

        for resources in [vec![OTHER], vec!["api"], vec![API, OTHER]] {
            assert_invalid_target(&start(&app, &resources).await);
        }
        assert_invalid_target(&start(&app, &[]).await);
    }
}

/// What an administrator can do about the resources of a client.
mod management {
    use super::*;

    async fn admin() -> TestApp {
        let app = TestApp::spawn().await;
        app.seed_account("admin@example.com", "pw-12345678", true)
            .await;
        app.login("admin@example.com", "pw-12345678").await;
        app
    }

    #[tokio::test]
    async fn the_api_registers_changes_and_shows_the_resources() {
        let app = admin().await;

        let registered = app
            .server
            .post("/api/clients")
            .json(&json!({
                "client_id": "web-app", "name": "Web", "domains": ["app.example.com"],
                "resources": [API],
            }))
            .await;
        assert_eq!(registered.status_code(), StatusCode::CREATED);
        let details = |app: &TestApp| {
            let request = app.server.get("/api/clients/web-app");
            async move { request.await.json::<Value>() }
        };
        assert_eq!(details(&app).await["resources"], json!([API]));

        let patched = app
            .server
            .patch("/api/clients/web-app")
            .json(&json!({ "resources": [API, OTHER] }))
            .await;
        assert_eq!(patched.status_code(), StatusCode::OK, "{}", patched.text());
        assert_eq!(details(&app).await["resources"], json!([API, OTHER]));

        // A patch which does not name them leaves them.
        app.server
            .patch("/api/clients/web-app")
            .json(&json!({ "name": "Renamed" }))
            .await;
        assert_eq!(details(&app).await["resources"], json!([API, OTHER]));

        // Declaring a client again with other resources is not the same client.
        let again = app
            .server
            .put("/api/clients/web-app")
            .json(&json!({
                "name": "Web", "domains": ["app.example.com"], "resources": [API],
            }))
            .await;
        assert_eq!(again.status_code(), StatusCode::CONFLICT);

        let cleared = app
            .server
            .patch("/api/clients/web-app")
            .json(&json!({ "resources": [] }))
            .await;
        assert_eq!(cleared.status_code(), StatusCode::OK);
        assert!(details(&app).await.get("resources").is_none());
    }

    #[tokio::test]
    async fn the_api_refuses_resources_which_are_not_uris() {
        let app = admin().await;
        app.register_client("web-app", "app.example.com", "Web", false)
            .await;

        for resources in [
            json!(["api"]),
            json!(["https://api.example.com/#top"]),
            json!([API, API]),
        ] {
            let patched = app
                .server
                .patch("/api/clients/web-app")
                .json(&json!({ "resources": resources }))
                .await;
            assert_eq!(
                patched.status_code(),
                StatusCode::BAD_REQUEST,
                "{resources}"
            );

            let registered = app
                .server
                .post("/api/clients")
                .json(&json!({
                    "client_id": "another", "name": "Another", "domains": ["app.example.com"],
                    "resources": resources,
                }))
                .await;
            assert_eq!(
                registered.status_code(),
                StatusCode::BAD_REQUEST,
                "{resources}"
            );
        }
        assert!(
            app.state
                .db
                .clients()
                .get("another")
                .await
                .unwrap()
                .is_none()
        );
        let client = app
            .state
            .db
            .clients()
            .get("web-app")
            .await
            .unwrap()
            .unwrap();
        assert!(client.resources.is_empty());
    }

    #[tokio::test]
    async fn the_pages_register_and_change_the_resources() {
        let app = admin().await;

        let registered = app
            .server
            .post("/clients/register")
            .form(&[
                ("client_id", "web-app"),
                ("name", "Web"),
                ("domain", "app.example.com"),
                ("resource", API),
                // A row left blank is dropped.
                ("resource", ""),
                ("csrf", &app.csrf()),
            ])
            .await;
        // A public client has no secret to show, so it goes back to the list.
        assert_eq!(
            registered.status_code(),
            StatusCode::SEE_OTHER,
            "{}",
            registered.text()
        );
        let client = app
            .state
            .db
            .clients()
            .get("web-app")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(client.resources, [API]);

        let page = app.server.get("/clients/web-app/").await.text();
        assert!(
            page.contains(&format!(r#"value="{}""#, escaped(API))),
            "{page}"
        );

        let changed = app
            .server
            .post("/clients/web-app/")
            .form(&[
                ("name", "Web"),
                ("domain", "app.example.com"),
                ("resource", OTHER),
                ("csrf", &app.csrf()),
            ])
            .await;
        assert_eq!(changed.status_code(), StatusCode::SEE_OTHER);
        let client = app
            .state
            .db
            .clients()
            .get("web-app")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(client.resources, [OTHER]);

        // A refused list is shown back, and changes nothing.
        let refused = app
            .server
            .post("/clients/web-app/")
            .form(&[
                ("name", "Web"),
                ("domain", "app.example.com"),
                ("resource", "not a uri"),
                ("csrf", &app.csrf()),
            ])
            .await;
        assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
        assert!(refused.text().contains("invalid resources"));
        let client = app
            .state
            .db
            .clients()
            .get("web-app")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(client.resources, [OTHER]);
    }

    /// A client which loses a resource loses it at once, not when a cache entry ages out.
    #[tokio::test]
    async fn taking_a_resource_away_takes_effect_at_once() {
        let (app, secret) = super::app().await;
        let code = code_for(&app, &[API]).await;
        tokens(redeem(&app, &secret, &code, &[]).await).await;

        app.allow_resources("web-app", &[]).await;

        let response = authorize(&app, &[API]).await;
        assert_redirected_with_invalid_target(&response);
    }
}

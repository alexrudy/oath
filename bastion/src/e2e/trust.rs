//! End-to-end tests for trusted publishing: exchanging an external OIDC token
//! for a Bastion token at the token endpoint.

use crate::models::PublisherId;
use std::time::Duration;

use axum::http::StatusCode;
use jiff::Timestamp;
use oath_testing::jwt::KeySet;
use oath_testing::log::capture_logs;
use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    models::{TrustedIssuer, TrustedPublisher},
    oauth::testing::{TrustedKeySet as _, publisher},
};

use super::support::TestApp;

/// The audience the external token must name: Bastion's own (the test issuer).
const AUDIENCE: &str = "http://localhost";

#[derive(Serialize)]
struct Exchange<'a> {
    grant_type: &'a str,
    subject_token: &'a str,
    subject_token_type: &'a str,
    resource: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    audience: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'a str>,
}

impl<'a> Exchange<'a> {
    fn new(subject_token: &'a str) -> Self {
        Self {
            grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
            subject_token,
            subject_token_type: "urn:ietf:params:oauth:token-type:jwt",
            resource: "pkg",
            audience: None,
            scope: None,
        }
    }
}

/// A publisher for `client_id` that requires repository `me/repo`.
fn publisher_with_scopes(client_id: &str, scopes: &str) -> TrustedPublisher {
    TrustedPublisher {
        id: PublisherId::generate(),
        issuer: TrustedIssuer::GITHUB,
        client_id: client_id.into(),
        claims: [("repository".to_string(), "me/repo".to_string())].into(),
        scopes: scopes.parse().unwrap(),
        grants: Vec::new(),
        lifetime: Duration::from_secs(600),
        created_at: Timestamp::now(),
    }
}

/// An app that trusts the test issuer, with a client `pkg` and a publisher for it
/// that requires repository `me/repo`.
async fn app() -> (TestApp, KeySet) {
    let issuer = KeySet::trusted().clone();
    let app = TestApp::spawn_trusting(Some(&issuer)).await;
    app.register_client("pkg", "pkg.example.com", "Package registry", true)
        .await;
    app.state
        .db
        .trusted_publishers()
        .store(&publisher("pkg"))
        .await
        .unwrap();
    (app, issuer)
}

async fn exchange(app: &TestApp, request: &Exchange<'_>) -> (StatusCode, Value) {
    let response = app.server.post("/api/oauth/token").form(request).await;
    (response.status_code(), response.json())
}

fn assert_invalid_grant(status: StatusCode, body: &Value) {
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        body,
        &json!({ "error": "invalid_grant", "error_description": "invalid grant" }),
        "a refused exchange must reveal nothing but invalid_grant"
    );
}

#[tokio::test]
async fn a_valid_token_is_exchanged() {
    let (app, issuer) = app().await;
    let token = issuer.token(AUDIENCE, "one");

    let (status, body) = exchange(&app, &Exchange::new(&token)).await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(
        body["issued_token_type"],
        "urn:ietf:params:oauth:token-type:access_token"
    );
    assert_eq!(body["expires_in"], 600);
    assert!(body["access_token"].as_str().unwrap().split('.').count() == 3);
    assert!(body.get("refresh_token").is_none());
}

/// The minted token lives for the publisher's lifetime, not the server-wide grant token lifetime.
#[tokio::test]
async fn the_minted_token_lives_for_the_publishers_lifetime() {
    use base64::Engine;

    let (app, issuer) = app().await;
    let token = issuer.token(AUDIENCE, "lifetime");

    let (status, body) = exchange(&app, &Exchange::new(&token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let payload = body["access_token"]
        .as_str()
        .unwrap()
        .split('.')
        .nth(1)
        .unwrap();
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .unwrap();
    let claims: Value = serde_json::from_slice(&payload).unwrap();
    let lifetime = claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap();
    assert_eq!(lifetime, 600);
    assert_eq!(body["expires_in"], lifetime);
}

/// The minted token is for the publisher's resource, whatever the caller asks.
#[tokio::test]
async fn the_minted_token_is_for_the_publishers_resource() {
    use base64::Engine;

    let (app, issuer) = app().await;
    let token = issuer.token(AUDIENCE, "minted");

    let (status, body) = exchange(&app, &Exchange::new(&token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let payload = body["access_token"]
        .as_str()
        .unwrap()
        .split('.')
        .nth(1)
        .unwrap();
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .unwrap();
    let claims: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(claims["aud"], "pkg");
    assert_eq!(claims["iss"], AUDIENCE);
}

/// A client with resources must name one to get tokens for itself, but the exchange names
/// the client in `resource`, not a resource server, so it is not held to that.
#[tokio::test]
async fn a_client_with_resources_is_still_exchanged_for_a_token_for_itself() {
    use base64::Engine;

    let (app, issuer) = app().await;
    app.allow_resources("pkg", &["https://api.example.com"])
        .await;
    let token = issuer.token(AUDIENCE, "with-resources");

    let (status, body) = exchange(&app, &Exchange::new(&token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let payload = body["access_token"]
        .as_str()
        .unwrap()
        .split('.')
        .nth(1)
        .unwrap();
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .unwrap();
    let claims: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(claims["aud"], "pkg");
    assert_eq!(claims["client_id"], "pkg");
}

/// `audience` is optional. If given it must name the publisher's resource.
#[tokio::test]
async fn the_audience_parameter_is_optional_and_must_match_if_given() {
    let (app, issuer) = app().await;

    let token = issuer.token(AUDIENCE, "no-audience");
    let (status, body) = exchange(&app, &Exchange::new(&token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let token = issuer.token(AUDIENCE, "matching-audience");
    let mut request = Exchange::new(&token);
    request.audience = Some("pkg");
    let (status, body) = exchange(&app, &request).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let token = issuer.token(AUDIENCE, "other-audience");
    let mut request = Exchange::new(&token);
    request.audience = Some("some-other-service");
    let (status, body) = exchange(&app, &request).await;
    assert_invalid_grant(status, &body);
}

/// A scope the publisher does not allow is `invalid_scope`. It is only reached by
/// a caller whose token passed every other check.
#[tokio::test]
async fn excessive_scope_is_invalid_scope() {
    let (app, issuer) = app().await;

    let token = issuer.token(AUDIENCE, "scope-ok");
    let mut request = Exchange::new(&token);
    request.scope = Some("publish");
    let (status, body) = exchange(&app, &request).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let token = issuer.token(AUDIENCE, "scope-too-much");
    let mut request = Exchange::new(&token);
    request.scope = Some("publish admin");
    let (status, body) = exchange(&app, &request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        body,
        json!({ "error": "invalid_scope", "error_description": "invalid scope" })
    );

    // The same excessive request without a valid token learns nothing about scope.
    let forged = KeySet::untrusted().token(AUDIENCE, "forged-scope");
    let mut request = Exchange::new(&forged);
    request.scope = Some("publish admin");
    let (status, body) = exchange(&app, &request).await;
    assert_invalid_grant(status, &body);

    // Excess admin scopes are denied
    app.register_client(
        "pkg-admin",
        "pkg.example.com",
        "Package registry (admin)",
        true,
    )
    .await;

    app.state
        .db
        .trusted_publishers()
        .store(&publisher_with_scopes(
            "pkg-bad",
            "publish bastion:admin:clients",
        ))
        .await
        .unwrap();
    let token = issuer.token(AUDIENCE, "scope-admin");
    let mut request = Exchange::new(&token);
    request.scope = Some("publish bastion:admin:clients");
    let (status, body) = exchange(&app, &request).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        body,
        json!({ "error": "invalid_scope", "error_description": "invalid scope" })
    );
}

/// Whatever is wrong, a refused caller sees the same status and the same body, so
/// the response cannot be used to learn which check failed, or what exists.
#[tokio::test]
async fn every_refusal_looks_the_same_to_the_caller() {
    let (app, issuer) = app().await;
    let now = jiff::Timestamp::now().as_second();
    let signed = |change: &dyn Fn(&mut Value)| {
        let mut claims = issuer.claims(AUDIENCE, &format!("jti-{}", rand::random::<u32>()));
        change(&mut claims);
        issuer.sign(claims)
    };

    let forged = KeySet::untrusted().token(AUDIENCE, "forged");
    let expired = signed(&|c| c["exp"] = (now - 3600).into());
    let wrong_audience = signed(&|c| c["aud"] = "https://someone-else".into());
    let wrong_repository = signed(&|c| c["repository"] = "other/repo".into());
    let good = issuer.token(AUDIENCE, "used-once");

    // Used once successfully, so presenting it again is a replay.
    let (status, _) = exchange(&app, &Exchange::new(&good)).await;
    assert_eq!(status, StatusCode::OK);

    // Requested for the publisher's own name, but not for Bastion.
    let for_another_service = issuer.token("pkg", "another-service");
    let mut matching_request_audience = Exchange::new(&for_another_service);
    matching_request_audience.audience = Some("pkg");
    let fresh = issuer.token(AUDIENCE, "wrong-request-audience");
    let mut wrong_request_audience = Exchange::new(&fresh);
    wrong_request_audience.audience = Some("not-this-publisher");

    let mut unknown_resource = Exchange::new(&forged);
    unknown_resource.resource = "no-such-resource";

    let requests = [
        ("garbage token", Exchange::new("not-a-jwt")),
        ("forged signature", Exchange::new(&forged)),
        ("expired", Exchange::new(&expired)),
        ("wrong audience claim", Exchange::new(&wrong_audience)),
        ("wrong repository", Exchange::new(&wrong_repository)),
        ("replay", Exchange::new(&good)),
        ("unknown resource", unknown_resource),
        ("token for another audience", matching_request_audience),
        (
            "request audience is not this publisher",
            wrong_request_audience,
        ),
    ];
    for (name, request) in &requests {
        let (status, body) = exchange(&app, request).await;
        println!("{name}: {status} {body}");
        assert_invalid_grant(status, &body);
    }
}

/// Publishers exist to mint tokens for their client, so they go when it does.
#[tokio::test]
async fn deleting_the_client_ends_its_publishers() {
    let (app, issuer) = app().await;
    let token = issuer.token(AUDIENCE, "before");
    let (status, body) = exchange(&app, &Exchange::new(&token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    assert!(app.state.clients.delete_client("pkg").await.unwrap());

    let token = issuer.token(AUDIENCE, "after");
    let (status, body) = exchange(&app, &Exchange::new(&token)).await;
    assert_invalid_grant(status, &body);
    assert!(
        app.state
            .db
            .trusted_publishers()
            .for_client("pkg")
            .await
            .unwrap()
            .is_empty()
    );
}

/// One client can have many publishers, each trusting a different workload, and
/// each limited to its own scopes.
#[tokio::test]
async fn each_publisher_of_a_client_grants_its_own_scopes() {
    let (app, issuer) = app().await;
    let mut library = publisher("pkg");
    library
        .claims
        .insert("repository".into(), "me/library".into());
    library.scopes = "publish:library".parse().unwrap();
    app.state
        .db
        .trusted_publishers()
        .store(&library)
        .await
        .unwrap();

    let token = issuer.token(AUDIENCE, "main-repo");
    let (status, body) = exchange(&app, &Exchange::new(&token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["scope"], "publish read");

    let mut claims = issuer.claims(AUDIENCE, "library-repo");
    claims["repository"] = "me/library".into();
    let token = issuer.sign(claims);
    let (status, body) = exchange(&app, &Exchange::new(&token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["scope"], "publish:library");
}

/// A malformed request depends only on what the caller sent, so it may say what
/// is wrong, as `invalid_request`.
#[tokio::test]
async fn malformed_requests_are_invalid_request_and_say_why() {
    let (app, issuer) = app().await;
    let token = issuer.token(AUDIENCE, "malformed");

    let mut wrong_type = Exchange::new(&token);
    wrong_type.subject_token_type = "urn:ietf:params:oauth:token-type:access_token";
    let empty_token = Exchange::new("");

    for (request, expected) in [
        (empty_token, "subject_token"),
        (wrong_type, "subject_token_type"),
    ] {
        let (status, body) = exchange(&app, &request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "invalid_request");
        assert!(
            body["error_description"]
                .as_str()
                .unwrap()
                .contains(expected),
            "{body}"
        );
    }

    // No subject_token at all fails request parsing, before the exchange.
    let response = app
        .server
        .post("/api/oauth/token")
        .form(&json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "resource": "pkg",
            "audience": "pkg",
        }))
        .await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    let body: Value = response.json();
    assert_eq!(body["error"], "invalid_request");
    assert!(
        body["error_description"]
            .as_str()
            .unwrap()
            .contains("subject_token")
    );
}

/// Scopes arrive from outside, so one that is not even a valid scope token is
/// refused where the request is read, not passed on to be granted.
#[tokio::test]
async fn a_scope_that_is_not_a_scope_token_is_a_bad_request() {
    let (app, issuer) = app().await;
    let token = issuer.token(AUDIENCE, "bad-scope");

    for scope in ["publish\"", "caf\u{e9}"] {
        let mut request = Exchange::new(&token);
        request.scope = Some(scope);
        let response = app.server.post("/api/oauth/token").form(&request).await;
        assert!(response.status_code().is_client_error(), "{scope:?}");
        assert_ne!(response.status_code(), StatusCode::OK);
    }

    // The token was never spent on them.
    let (status, body) = exchange(&app, &Exchange::new(&token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// The reasons withheld from the caller are in the server's logs.
#[tokio::test]
async fn refusals_are_logged_with_their_reasons() {
    let (logs, _guard) = capture_logs();
    let (app, issuer) = app().await;

    let mut claims = issuer.claims(AUDIENCE, "logged");
    claims["repository"] = "other/repo".into();
    let token = issuer.sign(claims);
    let (status, body) = exchange(&app, &Exchange::new(&token)).await;
    assert_invalid_grant(status, &body);

    let mut unknown = Exchange::new(&token);
    unknown.resource = "ghost";
    exchange(&app, &unknown).await;

    let text = logs.text();
    assert!(
        text.contains("Trusted publisher exchange rejected"),
        "{text}"
    );
    assert!(text.contains("publisher claims"), "stage: {text}");
    assert!(text.contains("other/repo"), "offending value: {text}");
    assert!(
        text.contains("the client has no trusted publishers"),
        "unknown client: {text}"
    );
    assert!(text.contains("ghost"), "{text}");
    assert!(
        !text.contains(&token),
        "the subject token must never be logged"
    );
}

/// The administration pages: an administrator adds, edits, lists and deletes a
/// client's publishers; everyone else is refused; and bad input is shown back.
#[tokio::test]
async fn publishers_are_administered_through_the_client_pages() {
    let issuer = KeySet::trusted();
    let mut app = TestApp::spawn_trusting(Some(issuer)).await;
    app.register_client("pkg", "pkg.example.com", "Package registry", true)
        .await;
    app.seed_account("admin@example.com", "pw-12345678", true)
        .await;
    app.seed_account("user@example.com", "pw-12345678", false)
        .await;

    app.login("user@example.com", "pw-12345678").await;
    let refused = app.server.get("/clients/pkg/publishers/new").await;
    assert_eq!(refused.status_code(), StatusCode::FORBIDDEN);

    app.server.clear_cookies();
    app.login("admin@example.com", "pw-12345678").await;
    let form = app.server.get("/clients/pkg/publishers/new").await;
    assert_eq!(form.status_code(), StatusCode::OK);
    let issuer_name = issuer_name(&app);

    // A bad submission is shown back with its error, and stores nothing.
    let bad = app
        .server
        .post("/clients/pkg/publishers/new")
        .content_type("application/x-www-form-urlencoded")
        .text(publisher_form(
            &issuer_name,
            &[("", "x")],
            &["publish"],
            "15m",
            &app.csrf(),
        ))
        .await;
    assert_eq!(bad.status_code(), StatusCode::BAD_REQUEST);
    assert!(bad.text().contains("must have a name and a value"));
    assert!(app.publishers("pkg").await.is_empty());

    let created = app
        .server
        .post("/clients/pkg/publishers/new")
        .content_type("application/x-www-form-urlencoded")
        .text(publisher_form(
            &issuer_name,
            &[("repository", "me/repo")],
            &["publish", "read"],
            "30m",
            &app.csrf(),
        ))
        .await;
    assert!(created.status_code().is_redirection());
    let publishers = app.publishers("pkg").await;
    assert_eq!(publishers.len(), 1);
    let publisher = &publishers[0];
    assert_eq!(publisher.claims["repository"], "me/repo");
    assert_eq!(publisher.lifetime.as_secs(), 30 * 60);

    let page = app.server.get("/clients/pkg/").await;
    assert_eq!(page.status_code(), StatusCode::OK);
    assert!(page.text().contains("me&#x2f;repo"));

    let path = format!("/clients/pkg/publishers/{}", publisher.id);
    assert_eq!(app.server.get(&path).await.status_code(), StatusCode::OK);
    let edited = app
        .server
        .post(&path)
        .content_type("application/x-www-form-urlencoded")
        .text(publisher_form(
            &issuer_name,
            &[("repository", "me/other")],
            &["publish"],
            "5m",
            &app.csrf(),
        ))
        .await;
    assert!(edited.status_code().is_redirection());
    let publisher = &app.publishers("pkg").await[0];
    assert_eq!(publisher.claims["repository"], "me/other");
    assert_eq!(publisher.id.to_string(), path.rsplit('/').next().unwrap());

    // Neither form makes a second publisher with the issuer and claims of the first.
    let same = |claim: &str| {
        publisher_form(
            &issuer_name,
            &[("repository", claim)],
            &["publish"],
            "5m",
            &app.csrf(),
        )
    };
    let duplicate = app
        .server
        .post("/clients/pkg/publishers/new")
        .content_type("application/x-www-form-urlencoded")
        .text(same("me/other"))
        .await;
    assert_eq!(duplicate.status_code(), StatusCode::CONFLICT);
    assert!(duplicate.text().contains("already has a publisher"));
    assert_eq!(app.publishers("pkg").await.len(), 1);

    let second = app
        .server
        .post("/clients/pkg/publishers/new")
        .content_type("application/x-www-form-urlencoded")
        .text(same("me/second"))
        .await;
    assert!(second.status_code().is_redirection());
    let other = app
        .publishers("pkg")
        .await
        .into_iter()
        .find(|other| other.id.to_string() != publisher.id.to_string())
        .expect("a second publisher");
    let clash = app
        .server
        .post(&format!("/clients/pkg/publishers/{}", other.id))
        .content_type("application/x-www-form-urlencoded")
        .text(same("me/other"))
        .await;
    assert_eq!(clash.status_code(), StatusCode::CONFLICT);
    assert!(clash.text().contains("already has a publisher"));
    assert!(
        app.publishers("pkg")
            .await
            .iter()
            .any(|p| p.id == other.id && p.claims["repository"] == "me/second")
    );
    let removed = app
        .server
        .delete(&format!("/clients/pkg/publishers/{}", other.id))
        .add_header("X-CSRF-Token", app.csrf())
        .await;
    assert_eq!(removed.status_code(), StatusCode::OK);

    // Another client's id does not reach this publisher.
    app.register_client("other", "other.example.com", "Other", false)
        .await;
    let wrong = path.replace("/pkg/", "/other/");
    assert_eq!(
        app.server.get(&wrong).await.status_code(),
        StatusCode::NOT_FOUND
    );

    let deleted = app
        .server
        .delete(&path)
        .add_header("X-CSRF-Token", app.csrf())
        .await;
    assert_eq!(deleted.status_code(), StatusCode::OK);
    assert!(app.publishers("pkg").await.is_empty());
}

/// A publisher form body, in the order the page's fields submit.
fn publisher_form(
    issuer: &str,
    claims: &[(&str, &str)],
    scopes: &[&str],
    lifetime: &str,
    csrf: &str,
) -> String {
    let mut form = form_urlencoded::Serializer::new(String::new());
    form.append_pair("issuer", issuer);
    for (key, value) in claims {
        form.append_pair("claim-key", key);
        form.append_pair("claim-value", value);
    }
    for scope in scopes {
        form.append_pair("scope", scope);
    }
    form.append_pair("lifetime", lifetime);
    form.append_pair("csrf", csrf);
    form.finish()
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

impl TestApp {
    async fn publishers(&self, client_id: &str) -> Vec<crate::models::TrustedPublisher> {
        self.state
            .db
            .trusted_publishers()
            .for_client(client_id)
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn an_administrator_can_read_a_publishers_activity() {
    let (app, issuer) = app().await;
    let token = issuer.token(AUDIENCE, "seen-in-activity");
    let (status, body) = exchange(&app, &Exchange::new(&token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    app.seed_account("admin@example.com", "pw-12345678", true)
        .await;
    app.login("admin@example.com", "pw-12345678").await;
    let publisher = &app.publishers("pkg").await[0];

    let page = app
        .server
        .get(&format!(
            "/clients/pkg/publishers/{}/activity",
            publisher.id
        ))
        .await;
    assert_eq!(page.status_code(), StatusCode::OK);
    let text = page.text();
    assert!(text.contains("seen-in-activity"), "{text}");
    assert!(text.contains("token issued"), "{text}");
}

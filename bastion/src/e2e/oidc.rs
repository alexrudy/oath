//! End-to-end tests for the OpenID Connect surface: discovery, JWKS, UserInfo, and the
//! full authorization-code → token → ID-token flow for both confidential and public clients.

use axum::http::{StatusCode, header};
use serde::Serialize;
use serde_json::Value;

use oath_testing::http::query_param;
use oath_testing::jwt::decode_jwt_payload;
use oath_types::ScopeSet;

use super::support::TestApp;

/// HTTP Basic credentials for a client.
fn basic(client_id: &str, secret: &str) -> String {
    use base64::Engine;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"))
    )
}

#[derive(Serialize)]
struct TokenBody<'a> {
    grant_type: &'a str,
    code: &'a str,
    redirect_uri: &'a str,
    client_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code_verifier: Option<&'a str>,
}

#[tokio::test]
async fn discovery_document_is_served() {
    let app = TestApp::spawn().await;
    let resp = app.server.get("/.well-known/openid-configuration").await;
    assert_eq!(resp.status_code(), StatusCode::OK);

    let doc: Value = resp.json();
    assert_eq!(doc["issuer"], "http://localhost");
    assert_eq!(doc["token_endpoint"], "http://localhost/api/oauth/token");
    assert_eq!(
        doc["userinfo_endpoint"],
        "http://localhost/api/oauth/userinfo"
    );
    assert_eq!(doc["jwks_uri"], "http://localhost/.well-known/jwks.json");

    let scopes = doc["scopes_supported"]
        .as_array()
        .expect("scopes_supported should be an array");
    assert!(scopes.iter().any(|s| s.as_str() == Some("openid")));
    assert!(scopes.iter().any(|s| s.as_str() == Some("email")));
    assert!(scopes.iter().any(|s| s.as_str() == Some("profile")));
}

#[tokio::test]
async fn jwks_endpoint_serves_a_key() {
    let app = TestApp::spawn().await;
    let resp = app.server.get("/.well-known/jwks.json").await;
    assert_eq!(resp.status_code(), StatusCode::OK);

    let doc: Value = resp.json();
    assert_eq!(doc["keys"][0]["kty"], "RSA");
}

#[tokio::test]
async fn userinfo_requires_a_bearer_token() {
    let app = TestApp::spawn().await;
    let resp = app.server.get("/api/oauth/userinfo").await;
    assert_eq!(resp.status_code(), StatusCode::UNAUTHORIZED);

    let challenge = resp.header(header::WWW_AUTHENTICATE);
    assert!(
        challenge.to_str().unwrap().contains("Bearer"),
        "expected Bearer challenge: {}",
        challenge.to_str().unwrap()
    );
}

#[tokio::test]
async fn authorization_code_flow_with_confidential_client() {
    let app = TestApp::spawn().await;
    let account = app
        .seed_account("dave@example.com", "pw-12345678", false)
        .await;
    app.state
        .account_manager
        .set_display_name(&app.state.db, account.id, "Dave")
        .await
        .unwrap();
    let secret = app
        .register_client("web-app", "app.example.com", "Web App", true)
        .await
        .expect("confidential client should return a secret");

    let login = app.login("dave@example.com", "pw-12345678").await;
    assert!(login.status_code().is_redirection());

    // Authorization request -> redirect back to the client with a code.
    let authorize = consent(
        &app,
        &[
            ("response_type", "code"),
            ("client_id", "web-app"),
            ("redirect_uri", "https://app.example.com/callback"),
            ("scope", "openid email profile"),
            ("state", "state-xyz"),
            ("nonce", "nonce-abc"),
        ],
    )
    .await;
    assert!(
        authorize.status_code().is_redirection(),
        "authorize should redirect, got {} ({})",
        authorize.status_code(),
        authorize.text()
    );
    let location = authorize.header(header::LOCATION);
    let location = location.to_str().unwrap();
    assert!(location.starts_with("https://app.example.com/callback"));
    assert_eq!(query_param(location, "state").as_deref(), Some("state-xyz"));
    let code = query_param(location, "code").expect("authorization code in redirect");

    // Exchange the code for tokens (client_secret_post).
    let token = app
        .server
        .post("/api/oauth/token")
        .form(&TokenBody {
            grant_type: "authorization_code",
            code: &code,
            redirect_uri: "https://app.example.com/callback",
            client_id: "web-app",
            client_secret: Some(&secret),
            code_verifier: None,
        })
        .await;
    assert_eq!(
        token.status_code(),
        StatusCode::OK,
        "token exchange failed: {}",
        token.text()
    );

    let body: Value = token.json();
    assert_eq!(body["token_type"], "Bearer");
    let access_token = body["access_token"]
        .as_str()
        .expect("access_token in response");
    let id_token = body["id_token"].as_str().expect("id_token in response");

    // The ID token carries the expected OIDC claims; sub is the account UUID.
    let claims = decode_jwt_payload(id_token);
    assert_eq!(claims["sub"], account.id.to_string());
    assert_eq!(claims["aud"], "web-app");
    assert_eq!(claims["iss"], "http://localhost");
    assert_eq!(claims["nonce"], "nonce-abc");
    assert_eq!(claims["email"], "dave@example.com");
    assert_eq!(claims["email_verified"], true);
    assert_eq!(claims["name"], "Dave");

    // UserInfo returns the subject and email for the access token.
    let userinfo = app
        .server
        .get("/api/oauth/userinfo")
        .authorization_bearer(access_token)
        .await;
    assert_eq!(userinfo.status_code(), StatusCode::OK);
    let info: Value = userinfo.json();
    assert_eq!(info["sub"], account.id.to_string());
    assert_eq!(info["email"], "dave@example.com");
    assert_eq!(info["name"], "Dave");
}

#[tokio::test]
async fn public_client_must_use_pkce() {
    use base64::Engine;
    use sha2::Digest;

    let app = TestApp::spawn().await;
    app.seed_account("erin@example.com", "pw-abcdefgh", false)
        .await;
    app.register_client("spa", "spa.example.com", "SPA", false)
        .await; // public client (no secret)

    app.login("erin@example.com", "pw-abcdefgh").await;

    let verifier = "a-sufficiently-long-pkce-code-verifier-value-123456";
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest(verifier.as_bytes()));

    let query = [
        ("response_type", "code"),
        ("client_id", "spa"),
        ("redirect_uri", "https://spa.example.com/cb"),
        ("scope", "openid"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];

    // A code obtained with a challenge cannot be exchanged WITHOUT a verifier.
    let authorize = consent(&app, &query).await;
    let location = authorize.header(header::LOCATION);
    let code = query_param(location.to_str().unwrap(), "code").expect("code");
    let missing = app
        .server
        .post("/api/oauth/token")
        .form(&TokenBody {
            grant_type: "authorization_code",
            code: &code,
            redirect_uri: "https://spa.example.com/cb",
            client_id: "spa",
            client_secret: None,
            code_verifier: None,
        })
        .await;
    assert_eq!(
        missing.status_code(),
        StatusCode::BAD_REQUEST,
        "a public client without a verifier should be rejected: {}",
        missing.text()
    );

    // A fresh code (the previous one was consumed) exchanges successfully WITH the verifier.
    let authorize = consent(&app, &query).await;
    let location = authorize.header(header::LOCATION);
    let code = query_param(location.to_str().unwrap(), "code").expect("code");
    let ok = app
        .server
        .post("/api/oauth/token")
        .form(&TokenBody {
            grant_type: "authorization_code",
            code: &code,
            redirect_uri: "https://spa.example.com/cb",
            client_id: "spa",
            client_secret: None,
            code_verifier: Some(verifier),
        })
        .await;
    assert_eq!(
        ok.status_code(),
        StatusCode::OK,
        "a valid verifier should succeed: {}",
        ok.text()
    );
    let body: Value = ok.json();
    assert!(body["id_token"].is_string());
}

/// Allow an authorization request on the consent form, as the signed-in user.
pub(super) async fn consent(app: &TestApp, request: &[(&str, &str)]) -> axum_test::TestResponse {
    let csrf = app.csrf();
    let mut form = request.to_vec();
    form.extend([("action", "allow"), ("csrf", csrf.as_str())]);
    app.server.post("/authorize").form(&form).await
}

/// As the signed-in user, authorize `client_id` and return the redirect's `code`.
pub(super) async fn authorization_code(
    app: &TestApp,
    client_id: &str,
    redirect_uri: &str,
) -> String {
    let authorize = consent(
        app,
        &[
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("scope", "openid email"),
        ],
    )
    .await;
    let location = authorize.header(header::LOCATION);
    query_param(location.to_str().unwrap(), "code").expect("authorization code in redirect")
}

pub(super) async fn exchange(
    app: &TestApp,
    client_id: &str,
    secret: &str,
    redirect_uri: &str,
    code: &str,
) -> axum_test::TestResponse {
    app.server
        .post("/api/oauth/token")
        .form(&TokenBody {
            grant_type: "authorization_code",
            code,
            redirect_uri,
            client_id,
            client_secret: Some(secret),
            code_verifier: None,
        })
        .await
}

#[tokio::test]
async fn an_authorization_code_works_only_once() {
    let app = TestApp::spawn().await;
    app.seed_account("frank@example.com", "pw-12345678", false)
        .await;
    let secret = app
        .register_client("web-app", "app.example.com", "Web App", true)
        .await
        .unwrap();
    app.login("frank@example.com", "pw-12345678").await;

    let redirect = "https://app.example.com/callback";
    let code = authorization_code(&app, "web-app", redirect).await;

    let first = exchange(&app, "web-app", &secret, redirect, &code).await;
    assert_eq!(first.status_code(), StatusCode::OK, "{}", first.text());

    let replay = exchange(&app, "web-app", &secret, redirect, &code).await;
    assert_eq!(replay.status_code(), StatusCode::BAD_REQUEST);
    let body: Value = replay.json();
    assert_eq!(body["error"], "invalid_grant");
}

#[tokio::test]
async fn a_revoked_token_stops_working() {
    let app = TestApp::spawn().await;
    app.seed_account("gina@example.com", "pw-12345678", false)
        .await;
    let secret = app
        .register_client("web-app", "app.example.com", "Web App", true)
        .await
        .unwrap();
    app.login("gina@example.com", "pw-12345678").await;

    let redirect = "https://app.example.com/callback";
    let code = authorization_code(&app, "web-app", redirect).await;
    let body: Value = exchange(&app, "web-app", &secret, redirect, &code)
        .await
        .json();
    let access_token = body["access_token"].as_str().unwrap();

    let userinfo = || async {
        app.server
            .get("/api/oauth/userinfo")
            .authorization_bearer(access_token)
            .await
            .status_code()
    };
    assert_eq!(userinfo().await, StatusCode::OK);

    #[derive(Serialize)]
    struct RevokeBody<'a> {
        token: &'a str,
    }
    let revoked = app
        .server
        .post("/api/oauth/revoke")
        .authorization(basic("web-app", &secret))
        .form(&RevokeBody {
            token: access_token,
        })
        .await;
    assert_eq!(revoked.status_code(), StatusCode::OK);

    assert_eq!(userinfo().await, StatusCode::UNAUTHORIZED);

    // Revoking again (or revoking garbage) is not an error.
    let again = app
        .server
        .post("/api/oauth/revoke")
        .authorization(basic("web-app", &secret))
        .form(&RevokeBody {
            token: access_token,
        })
        .await;
    assert_eq!(again.status_code(), StatusCode::OK);
}

#[tokio::test]
async fn consent_is_remembered_listed_and_revocable() {
    let app = TestApp::spawn().await;
    app.seed_account("hana@example.com", "pw-12345678", false)
        .await;
    app.register_client("web-app", "app.example.com", "Web App", true)
        .await;
    app.login("hana@example.com", "pw-12345678").await;

    let query = [
        ("response_type", "code"),
        ("client_id", "web-app"),
        ("redirect_uri", "https://app.example.com/callback"),
        ("scope", "openid"),
    ];

    // The first request asks for consent...
    let first = app.server.get("/authorize").add_query_params(query).await;
    assert_eq!(
        first.status_code(),
        StatusCode::OK,
        "expected the consent page"
    );

    // ...which, once granted, is remembered: the next request redirects with a code.
    #[derive(Serialize)]
    struct Consent<'a> {
        client_id: &'a str,
        redirect_uri: &'a str,
        scope: &'a str,
        action: &'a str,
        csrf: &'a str,
    }
    let csrf = app.csrf();
    let allowed = app
        .server
        .post("/authorize")
        .form(&Consent {
            client_id: "web-app",
            redirect_uri: "https://app.example.com/callback",
            scope: "openid",
            action: "allow",
            csrf: &csrf,
        })
        .await;
    assert!(allowed.status_code().is_redirection());

    let remembered = app.server.get("/authorize").add_query_params(query).await;
    assert!(remembered.status_code().is_redirection());
    assert!(
        query_param(
            remembered.header(header::LOCATION).to_str().unwrap(),
            "code"
        )
        .is_some()
    );

    // It is listed...
    let listed = app.server.get("/api/account/authorizations").await;
    assert_eq!(listed.status_code(), StatusCode::OK);
    let listed: Value = listed.json();
    let authorizations = listed["authorizations"].as_array().unwrap();
    assert_eq!(authorizations.len(), 1);
    assert_eq!(authorizations[0]["client_id"], "web-app");
    let id = authorizations[0]["id"].as_str().unwrap().to_string();

    // ...and revoking it brings the consent page back.
    let revoked = app
        .server
        .post("/api/account/@me/authorizations/revoke")
        .json(&serde_json::json!({ "authorization_id": id }))
        .await;
    assert_eq!(revoked.status_code(), StatusCode::OK, "{}", revoked.text());
    let body: Value = revoked.json();
    assert_eq!(body["success"], true);

    let after = app.server.get("/authorize").add_query_params(query).await;
    assert_eq!(
        after.status_code(),
        StatusCode::OK,
        "expected the consent page again"
    );

    // Revoking something that is already gone reports it.
    let gone = app
        .server
        .post("/api/account/@me/authorizations/revoke")
        .json(&serde_json::json!({ "authorization_id": id }))
        .await;
    let body: Value = gone.json();
    assert_eq!(body["success"], false);
}

#[tokio::test]
async fn deleting_a_client_revokes_consent_and_blocks_new_codes() {
    let app = TestApp::spawn().await;
    let ivan = app
        .seed_account("ivan@example.com", "pw-12345678", false)
        .await;
    app.register_client("web-app", "app.example.com", "Web App", true)
        .await;
    app.login("ivan@example.com", "pw-12345678").await;
    authorization_code(&app, "web-app", "https://app.example.com/callback").await;
    app.state
        .oauth_manager
        .authorize_client(
            &app.state.db,
            ivan.id,
            "web-app".into(),
            &ScopeSet::default(),
            &[],
        )
        .await
        .unwrap();

    assert!(app.state.clients.delete_client("web-app").await.unwrap());

    // Consent went with the client...
    assert!(
        !app.state
            .db
            .authorizations()
            .exists(ivan.id, "web-app")
            .await
            .unwrap()
    );
    // ...so even re-registering the same id does not resurrect it.
    app.register_client("web-app", "evil.example.com", "Impostor", true)
        .await;
    let resp = app
        .server
        .get("/authorize")
        .add_query_params([
            ("response_type", "code"),
            ("client_id", "web-app"),
            ("redirect_uri", "https://evil.example.com/callback"),
            ("scope", "openid"),
        ])
        .await;
    assert_eq!(
        resp.status_code(),
        StatusCode::OK,
        "an impostor must be shown the consent page, not handed a code"
    );
}

/// Errors from the API describe the kind of failure, not the server's reasoning:
/// an authorization code redeemed by the wrong client used to be answered with
/// "client_id mismatch: expected <the real client>, got <you>".
#[tokio::test]
async fn api_errors_do_not_reveal_internal_details() {
    let app = TestApp::spawn().await;
    app.seed_account("jo@example.com", "pw-12345678", false)
        .await;
    app.register_client("web-app", "app.example.com", "Web App", true)
        .await
        .unwrap();
    let other_secret = app
        .register_client("other-app", "other.example.com", "Other", true)
        .await
        .unwrap();
    app.login("jo@example.com", "pw-12345678").await;

    let code = authorization_code(&app, "web-app", "https://app.example.com/callback").await;

    // The code belongs to web-app; other-app presents it with valid credentials.
    let stolen = exchange(
        &app,
        "other-app",
        &other_secret,
        "https://other.example.com/callback",
        &code,
    )
    .await;
    assert_eq!(stolen.status_code(), StatusCode::BAD_REQUEST);
    let text = stolen.text();
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["error"], "invalid_grant");
    assert_eq!(body["error_description"], "invalid grant");
    assert!(
        !text.contains("web-app"),
        "must not name the real client: {text}"
    );

    // A request that is simply malformed still says what is missing.
    let malformed = app
        .server
        .post("/api/oauth/token")
        .form(&serde_json::json!({ "grant_type": "authorization_code" }))
        .await;
    assert_eq!(malformed.status_code(), StatusCode::BAD_REQUEST);
    let body: Value = malformed.json();
    assert_eq!(body["error"], "invalid_request");
    assert!(
        body["error_description"]
            .as_str()
            .unwrap()
            .contains("code is required")
    );
}

#[derive(Serialize)]
struct RefreshBody<'a> {
    grant_type: &'a str,
    refresh_token: &'a str,
    client_id: &'a str,
    client_secret: &'a str,
}

/// Tokens belong to the account they were issued to, not to its email. If that
/// account is deleted and the address registered again, they must not work for
/// the new account: neither at UserInfo nor to refresh.
#[tokio::test]
async fn tokens_do_not_pass_to_a_new_account_with_the_same_email() {
    let app = TestApp::spawn().await;
    let old = app
        .seed_account("harriet@example.com", "pw-12345678", false)
        .await;
    let secret = app
        .register_client("web-app", "app.example.com", "Web App", true)
        .await
        .unwrap();
    app.login("harriet@example.com", "pw-12345678").await;

    let redirect = "https://app.example.com/callback";
    let code = authorization_code(&app, "web-app", redirect).await;
    let tokens: Value = exchange(&app, "web-app", &secret, redirect, &code)
        .await
        .json();
    let access_token = tokens["access_token"].as_str().unwrap();
    let refresh_token = tokens["refresh_token"].as_str().unwrap();

    app.state.db.accounts().delete(old.id).await.unwrap();
    let new = app
        .seed_account("harriet@example.com", "pw-12345678", false)
        .await;
    assert_ne!(new.id, old.id);

    let userinfo = app
        .server
        .get("/api/oauth/userinfo")
        .authorization_bearer(access_token)
        .await;
    assert_eq!(userinfo.status_code(), StatusCode::UNAUTHORIZED);

    let refreshed = app
        .server
        .post("/api/oauth/token")
        .form(&RefreshBody {
            grant_type: "refresh_token",
            refresh_token,
            client_id: "web-app",
            client_secret: &secret,
        })
        .await;
    assert!(
        !refreshed.status_code().is_success(),
        "the old account's refresh token must not mint tokens for the new account: {}",
        refreshed.text()
    );
}

/// An authorization code names the account it was issued to. If that account is
/// deleted before the code is redeemed, a new account with the same address
/// cannot redeem it.
#[tokio::test]
async fn a_code_does_not_pass_to_a_new_account_with_the_same_email() {
    let app = TestApp::spawn().await;
    let old = app
        .seed_account("ines@example.com", "pw-12345678", false)
        .await;
    let secret = app
        .register_client("web-app", "app.example.com", "Web App", true)
        .await
        .unwrap();
    app.login("ines@example.com", "pw-12345678").await;

    let redirect = "https://app.example.com/callback";
    let code = authorization_code(&app, "web-app", redirect).await;

    app.state.db.accounts().delete(old.id).await.unwrap();
    app.seed_account("ines@example.com", "pw-12345678", false)
        .await;

    let resp = exchange(&app, "web-app", &secret, redirect, &code).await;
    assert!(
        !resp.status_code().is_success(),
        "the code was issued to a different account: {}",
        resp.text()
    );
}

/// A token request whose form cannot be read is malformed, so it is a bad request, not
/// a failed login. The answer does not repeat what was sent, which may include a secret.
#[tokio::test]
async fn a_token_request_which_cannot_be_read_is_a_bad_request() {
    let app = TestApp::spawn().await;

    // The form has no `grant_type`.
    let no_grant = app
        .server
        .post("/api/oauth/token")
        .form(&serde_json::json!({ "client_secret": "hunter2", "scope": "openid" }))
        .await;
    assert_eq!(
        no_grant.status_code(),
        StatusCode::BAD_REQUEST,
        "{}",
        no_grant.text()
    );
    let body: Value = no_grant.json();
    assert_eq!(body["error"], "invalid_request");
    assert!(
        !no_grant.text().contains("hunter2"),
        "the answer repeats the request: {}",
        no_grant.text()
    );

    // The body is not a form at all.
    let not_a_form = app
        .server
        .post("/api/oauth/token")
        .text("grant_type=client_credentials")
        .await;
    assert_eq!(
        not_a_form.status_code(),
        StatusCode::BAD_REQUEST,
        "{}",
        not_a_form.text()
    );
    let body: Value = not_a_form.json();
    assert_eq!(body["error"], "invalid_request");
}

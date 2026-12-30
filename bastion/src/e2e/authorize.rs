//! End-to-end tests of what the authorization and token endpoints refuse, and how they say so:
//! redirects only ever go to a client's registered host, a denial reaches the client, and the
//! token endpoint answers with the error codes RFC 6749 names.

use axum::http::{StatusCode, header};
use axum_test::TestResponse;
use base64::Engine as _;
use serde::Serialize;
use serde_json::Value;

use oath_testing::http::query_param;

use super::oidc::{authorization_code, consent, exchange};
use super::support::TestApp;

const REDIRECT: &str = "https://app.example.com/callback";

/// An app with a signed-in user, a confidential client `web-app` and a public client `spa`.
/// Returns the confidential client's secret.
async fn app() -> (TestApp, String) {
    let app = TestApp::spawn().await;
    app.seed_account("ivy@example.com", "pw-12345678", false)
        .await;
    let secret = app
        .register_client("web-app", "app.example.com", "Web App", true)
        .await
        .expect("confidential client has a secret");
    app.register_client("spa", "spa.example.com", "SPA", false)
        .await;
    app.login("ivy@example.com", "pw-12345678").await;
    (app, secret)
}

fn query<'a>(client_id: &'a str, redirect_uri: &'a str) -> [(&'a str, &'a str); 5] {
    [
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("scope", "openid"),
        ("state", "state-xyz"),
    ]
}

#[derive(Serialize)]
struct Consent<'a> {
    client_id: &'a str,
    redirect_uri: &'a str,
    scope: &'a str,
    state: &'a str,
    action: &'a str,
    csrf: &'a str,
}

fn consent_form<'a>(
    client_id: &'a str,
    redirect_uri: &'a str,
    action: &'a str,
    csrf: &'a str,
) -> Consent<'a> {
    Consent {
        client_id,
        redirect_uri,
        scope: "openid",
        state: "state-xyz",
        action,
        csrf,
    }
}

/// A response that is not a redirect at all, and so cannot have sent anything anywhere.
fn assert_refused(response: &axum_test::TestResponse) {
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    assert!(
        response.maybe_header(header::LOCATION).is_none(),
        "refusal redirected to {:?}",
        response.maybe_header(header::LOCATION)
    );
}

#[tokio::test]
async fn no_client_is_redirected_to_a_host_it_did_not_register() {
    let (app, _) = app().await;

    for client in ["web-app", "spa"] {
        for evil in [
            "https://evil.test/callback",
            "https://app.example.com.evil.test/",
        ] {
            let q = query(client, evil);

            // The consent page and the consent POST both refuse.
            assert_refused(&app.server.get("/authorize").add_query_params(q).await);

            let csrf = app.csrf();
            for action in ["allow", "deny"] {
                let posted = app
                    .server
                    .post("/authorize")
                    .form(&consent_form(client, evil, action, &csrf))
                    .await;
                assert!(
                    posted.maybe_header(header::LOCATION).is_none(),
                    "{client} {action} to {evil} redirected to {:?}",
                    posted.maybe_header(header::LOCATION)
                );
                assert!(
                    posted.status_code().is_client_error(),
                    "{}",
                    posted.status_code()
                );
            }
        }
    }
}

/// A client matched by its host alone is sent only to http or https on that host: another
/// scheme on its own host is refused, on the consent page and in the consent POST.
#[tokio::test]
async fn a_host_matched_client_is_refused_another_scheme_on_its_host() {
    let (app, _) = app().await;

    for (client, host) in [("web-app", "app.example.com"), ("spa", "spa.example.com")] {
        for redirect in [
            format!("javascript://{host}/%0aalert(1)"),
            format!("custom://{host}/"),
        ] {
            let q = query(client, &redirect);

            assert_refused(&app.server.get("/authorize").add_query_params(q).await);

            let csrf = app.csrf();
            for action in ["allow", "deny"] {
                let posted = app
                    .server
                    .post("/authorize")
                    .form(&consent_form(client, &redirect, action, &csrf))
                    .await;
                assert!(
                    posted.maybe_header(header::LOCATION).is_none(),
                    "{client} {action} to {redirect} redirected to {:?}",
                    posted.maybe_header(header::LOCATION)
                );
                assert!(
                    posted.status_code().is_client_error(),
                    "{}",
                    posted.status_code()
                );
            }
        }
    }
}

#[tokio::test]
async fn an_unknown_client_is_refused_not_bounced_to_login() {
    let (app, _) = app().await;
    let q = query("nobody", REDIRECT);

    assert_refused(&app.server.get("/authorize").add_query_params(q).await);
}

#[tokio::test]
async fn a_malformed_redirect_uri_is_refused() {
    let (app, _) = app().await;
    assert_refused(
        &app.server
            .get("/authorize")
            .add_query_params(query("web-app", "https://app.example.com/call back"))
            .await,
    );
}

#[tokio::test]
async fn a_registered_redirect_keeps_its_own_query() {
    let (app, _) = app().await;
    let redirect = "https://app.example.com/callback?tenant=a";

    let response = consent(&app, &query("web-app", redirect)).await;
    assert!(
        response.status_code().is_redirection(),
        "{}",
        response.text()
    );
    let location = response.header(header::LOCATION);
    let location = location.to_str().unwrap();
    assert!(
        location.starts_with("https://app.example.com/callback?tenant=a&code="),
        "{location}"
    );
    assert_eq!(query_param(location, "tenant").as_deref(), Some("a"));
    assert_eq!(query_param(location, "state").as_deref(), Some("state-xyz"));
}

/// Assert that the client is told `invalid_scope`, and given no code.
fn assert_invalid_scope(response: &TestResponse) {
    assert!(
        response.status_code().is_redirection(),
        "{}: {}",
        response.status_code(),
        response.text()
    );
    let location = response.header(header::LOCATION);
    let location = location.to_str().unwrap();

    assert!(location.starts_with(REDIRECT), "{location}");
    assert_eq!(
        query_param(location, "error").as_deref(),
        Some("invalid_scope")
    );
    assert_eq!(query_param(location, "state").as_deref(), Some("state-xyz"));
    assert_eq!(query_param(location, "code"), None);
}

#[tokio::test]
async fn authorize_rejects_admin_scopes() {
    let (app, _) = app().await;
    let mut query = query("web-app", REDIRECT);
    query[3] = ("scope", "openid bastion:admin:clients bastion:account");

    let response = app.server.get("/authorize").add_query_params(query).await;

    assert_invalid_scope(&response);
}

/// Only a session authorizes a client. Were a token enough, a client holding one
/// could grant itself, or another client, more than the person ever agreed to.
#[tokio::test]
async fn a_users_token_does_not_authorize_a_client() {
    let (mut app, secret) = app().await;
    let code = authorization_code(&app, "web-app", REDIRECT).await;
    let tokens: Value = exchange(&app, "web-app", &secret, REDIRECT, &code)
        .await
        .json();
    let access_token = tokens["access_token"].as_str().unwrap();
    app.server.clear_cookies();

    let response = app
        .server
        .get("/authorize")
        .authorization_bearer(access_token)
        .add_query_params(query("spa", "https://spa.example.com/callback"))
        .await;

    assert!(
        response.status_code().is_redirection(),
        "{}: {}",
        response.status_code(),
        response.text()
    );
    let location = response.header(header::LOCATION);
    let location = location.to_str().unwrap();
    assert!(location.starts_with("/login?return_to="), "{location}");

    let account = app
        .state
        .db
        .accounts()
        .get_by_email("ivy@example.com")
        .await
        .unwrap()
        .expect("the account");
    let granted = app
        .state
        .db
        .authorizations()
        .list(account.id)
        .await
        .unwrap();
    let clients: Vec<&str> = granted.iter().map(|a| a.client_id.as_str()).collect();
    assert_eq!(clients, ["web-app"]);
}

#[tokio::test]
async fn consent_rejects_admin_scopes() {
    let (app, _) = app().await;
    let redirect = "https://app.example.com/callback?tenant=a";
    let csrf = app.csrf();

    let response = app
        .server
        .post("/authorize")
        .form(&Consent {
            client_id: "web-app",
            redirect_uri: redirect,
            scope: "openid bastion:admin:clients bastion:account",
            state: "state-xyz",
            action: "allow",
            csrf: &csrf,
        })
        .await;

    // Error URL should be redirected to client
    assert!(
        response.status_code().is_redirection(),
        "{}",
        response.text()
    );

    let location = response.header(header::LOCATION);
    let location = location.to_str().unwrap();

    assert!(location.starts_with(REDIRECT), "{location}");
    assert_eq!(
        query_param(location, "error").as_deref(),
        Some("access_denied")
    );
    assert_eq!(query_param(location, "state").as_deref(), Some("state-xyz"));
    assert_eq!(query_param(location, "code"), None);
}

#[tokio::test]
async fn denying_consent_tells_the_client() {
    let (app, _) = app().await;
    let csrf = app.csrf();

    let response = app
        .server
        .post("/authorize")
        .form(&consent_form("web-app", REDIRECT, "deny", &csrf))
        .await;
    assert!(
        response.status_code().is_redirection(),
        "{}",
        response.status_code()
    );
    let location = response.header(header::LOCATION);
    let location = location.to_str().unwrap();

    assert!(location.starts_with(REDIRECT), "{location}");
    assert_eq!(
        query_param(location, "error").as_deref(),
        Some("access_denied")
    );
    assert_eq!(query_param(location, "state").as_deref(), Some("state-xyz"));
    assert_eq!(query_param(location, "code"), None);

    // A denial doesn't count as consent.
    let again = app
        .server
        .get("/authorize")
        .add_query_params(query("web-app", REDIRECT))
        .await;
    assert_eq!(
        again.status_code(),
        StatusCode::OK,
        "expected the consent page"
    );
}

/// A redirect with no host names no host the client registered, so the consent POST refuses
/// it rather than guess one.
#[tokio::test]
async fn consent_refuses_a_redirect_with_no_host() {
    let (app, _) = app().await;
    let csrf = app.csrf();

    let posted = app
        .server
        .post("/authorize")
        .form(&consent_form("web-app", "/callback", "allow", &csrf))
        .await;
    assert_refused(&posted);

    let account = app
        .state
        .db
        .accounts()
        .get_by_email("ivy@example.com")
        .await
        .unwrap()
        .expect("the account");
    let granted = app
        .state
        .db
        .authorizations()
        .list(account.id)
        .await
        .unwrap();
    assert!(
        granted.iter().all(|a| a.client_id != "web-app"),
        "consent was recorded for a redirect with no host"
    );
}

async fn authorization_code_with_scope(
    app: &TestApp,
    client_id: &str,
    redirect_uri: &str,
    scope: &str,
) -> String {
    let authorize = consent(
        app,
        &[
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("scope", scope),
        ],
    )
    .await;
    let location = authorize.header(header::LOCATION);
    query_param(location.to_str().unwrap(), "code").expect("authorization code in redirect")
}

#[tokio::test]
async fn authorization_code_cant_issue_reserved_scopes() {
    let (app, _) = app().await;
    let mut query = query("web-app", REDIRECT);
    query[3] = ("scope", "openid bastion:admin:clients");

    let response = app.server.get("/authorize").add_query_params(query).await;

    assert_invalid_scope(&response);
}

#[derive(Serialize)]
struct RefreshBody<'a> {
    grant_type: &'a str,
    refresh_token: &'a str,
    client_id: &'a str,
    client_secret: &'a str,
    scope: &'a str,
}

async fn refresh_with_scope(
    app: &TestApp,
    secret: &str,
    refresh_token: &str,
    scope: &str,
) -> TestResponse {
    app.server
        .post("/api/oauth/token")
        .form(&RefreshBody {
            grant_type: "refresh_token",
            refresh_token,
            client_id: "web-app",
            client_secret: secret,
            scope,
        })
        .await
}

#[tokio::test]
async fn a_refresh_cant_widen_scopes() {
    let (app, secret) = app().await;
    let code = authorization_code_with_scope(&app, "web-app", REDIRECT, "openid").await;
    let tokens: Value = exchange(&app, "web-app", &secret, REDIRECT, &code)
        .await
        .json();

    let refresh_token = tokens["refresh_token"].as_str().unwrap();

    let response = refresh_with_scope(&app, &secret, refresh_token, "openid another-scope").await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
}

/// RFC 6749 section 6: a refresh may ask for a token with fewer scopes, and the refresh token
/// which comes with it still has the scopes of the one it replaces.
#[tokio::test]
async fn a_refresh_for_fewer_scopes_does_not_give_up_the_others() {
    let (app, secret) = app().await;
    let code = authorization_code_with_scope(&app, "web-app", REDIRECT, "openid email").await;
    let first: Value = exchange(&app, "web-app", &secret, REDIRECT, &code)
        .await
        .json();
    let access_scope = |body: &Value| {
        oath_testing::jwt::decode_jwt_payload(body["access_token"].as_str().unwrap())["scope"]
            .clone()
    };
    let refresh_token = |body: &Value| body["refresh_token"].as_str().unwrap().to_owned();

    let narrow = refresh_with_scope(&app, &secret, &refresh_token(&first), "openid").await;
    assert_eq!(narrow.status_code(), StatusCode::OK, "{}", narrow.text());
    let narrow: Value = narrow.json();
    assert_eq!(access_scope(&narrow), "openid");
    assert_eq!(narrow["scope"], "openid");

    // What the person approved is still the limit.
    let token = refresh_token(&narrow);
    let wider = refresh_with_scope(&app, &secret, &token, "openid email another-scope").await;
    assert_eq!(wider.json::<Value>()["error"], "invalid_scope");

    let full = refresh_with_scope(&app, &secret, &token, "openid email").await;
    assert_eq!(full.status_code(), StatusCode::OK, "{}", full.text());
    assert_eq!(access_scope(&full.json()), "openid email");
}

#[tokio::test]
async fn a_refresh_cant_issue_reserved_scopes() {
    let (app, secret) = app().await;
    let code = authorization_code(&app, "web-app", REDIRECT).await;
    let tokens: Value = exchange(&app, "web-app", &secret, REDIRECT, &code)
        .await
        .json();

    let refresh_token = tokens["refresh_token"].as_str().unwrap();

    let response = refresh_with_scope(
        &app,
        &secret,
        refresh_token,
        "openid bastion:admin:accounts",
    )
    .await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_spent_refresh_token_is_an_invalid_grant() {
    let (app, secret) = app().await;
    let code = authorization_code(&app, "web-app", REDIRECT).await;
    let tokens: Value = exchange(&app, "web-app", &secret, REDIRECT, &code)
        .await
        .json();
    let refresh_token = tokens["refresh_token"].as_str().unwrap();

    let refresh = || async {
        app.server
            .post("/api/oauth/token")
            .form(&RefreshBody {
                grant_type: "refresh_token",
                refresh_token,
                client_id: "web-app",
                client_secret: &secret,
                scope: "openid",
            })
            .await
    };

    assert_eq!(refresh().await.status_code(), StatusCode::OK);

    let spent = refresh().await;
    assert_eq!(spent.status_code(), StatusCode::BAD_REQUEST);
    let body: Value = spent.json();
    assert_eq!(body["error"], "invalid_grant");

    // So is something that was never a token.
    let garbage = app
        .server
        .post("/api/oauth/token")
        .form(&RefreshBody {
            grant_type: "refresh_token",
            refresh_token: "not.a.token",
            client_id: "web-app",
            client_secret: &secret,
            scope: "openid",
        })
        .await;
    let body: Value = garbage.json();
    assert_eq!(body["error"], "invalid_grant");
}

#[derive(Serialize)]
struct BareCodeBody<'a> {
    grant_type: &'a str,
    code: &'a str,
    redirect_uri: &'a str,
}

fn basic(client_id: &str, secret: &str) -> String {
    let credentials =
        base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"));
    format!("Basic {credentials}")
}

/// RFC 6749 section 3.2.1: a client that authenticates with HTTP Basic doesn't repeat its
/// `client_id` in the body.
#[tokio::test]
async fn basic_auth_alone_identifies_the_client_for_a_code() {
    let (app, secret) = app().await;

    let exchange = |code: String, authorization: String| {
        let app = &app;
        async move {
            app.server
                .post("/api/oauth/token")
                .add_header(header::AUTHORIZATION, authorization)
                .form(&BareCodeBody {
                    grant_type: "authorization_code",
                    code: &code,
                    redirect_uri: REDIRECT,
                })
                .await
        }
    };

    // A wrong secret is refused, and doesn't spend the code.
    let code = authorization_code(&app, "web-app", REDIRECT).await;
    let refused = exchange(code.clone(), basic("web-app", "not-the-secret")).await;
    assert!(
        refused.status_code().is_client_error(),
        "wrong secret was accepted: {}",
        refused.text()
    );

    let accepted = exchange(code, basic("web-app", &secret)).await;
    assert_eq!(
        accepted.status_code(),
        StatusCode::OK,
        "{}",
        accepted.text()
    );
    let body: Value = accepted.json();
    assert!(body["access_token"].is_string());

    // With no credentials at all there's no client to authenticate.
    let code = authorization_code(&app, "web-app", REDIRECT).await;
    let anonymous = app
        .server
        .post("/api/oauth/token")
        .form(&BareCodeBody {
            grant_type: "authorization_code",
            code: &code,
            redirect_uri: REDIRECT,
        })
        .await;
    assert!(
        anonymous.status_code().is_client_error(),
        "{}",
        anonymous.text()
    );
}

fn bearer_status(app: &TestApp, token: &str) -> impl Future<Output = StatusCode> {
    let request = app
        .server
        .get("/api/oauth/userinfo")
        .authorization_bearer(token);
    async move { request.await.status_code() }
}

#[derive(Serialize)]
struct RevokeBody<'a> {
    token: &'a str,
    client_id: &'a str,
}

/// RFC 7009 section 2.1: a client may only revoke tokens issued to it.
#[tokio::test]
async fn a_client_can_only_revoke_its_own_tokens() {
    let (app, secret) = app().await;
    let code = authorization_code(&app, "web-app", REDIRECT).await;
    let tokens: Value = exchange(&app, "web-app", &secret, REDIRECT, &code)
        .await
        .json();
    let access = tokens["access_token"].as_str().unwrap();
    assert_eq!(bearer_status(&app, access).await, StatusCode::OK);

    // The public client needs no secret to authenticate as itself.
    let theirs = app
        .server
        .post("/api/oauth/revoke")
        .form(&RevokeBody {
            token: access,
            client_id: "spa",
        })
        .await;
    assert!(
        theirs.status_code().is_client_error(),
        "{}",
        theirs.status_code()
    );
    assert_eq!(theirs.json::<Value>()["error"], "invalid_grant");
    assert_eq!(
        bearer_status(&app, access).await,
        StatusCode::OK,
        "revoked by another client"
    );

    // Its owner can.
    let ours = app
        .server
        .post("/api/oauth/revoke")
        .add_header(header::AUTHORIZATION, basic("web-app", &secret))
        .form(&RevokeBodyNoClient { token: access })
        .await;
    assert_eq!(ours.status_code(), StatusCode::OK);
    assert_eq!(bearer_status(&app, access).await, StatusCode::UNAUTHORIZED);
}

#[derive(Serialize)]
struct RevokeBodyNoClient<'a> {
    token: &'a str,
}

#[derive(Serialize)]
struct GrantBody<'a> {
    grant_type: &'a str,
}

#[tokio::test]
async fn an_unsupported_grant_type_is_named_as_such() {
    let (app, secret) = app().await;

    for grant_type in ["password", "implicit"] {
        let response = app
            .server
            .post("/api/oauth/token")
            .add_header(header::AUTHORIZATION, basic("web-app", &secret))
            .form(&GrantBody { grant_type })
            .await;
        assert_eq!(
            response.status_code(),
            StatusCode::BAD_REQUEST,
            "{grant_type}"
        );
        assert_eq!(response.json::<Value>()["error"], "unsupported_grant_type");
    }

    // No grant type at all is a malformed request, not an unsupported one.
    let response = app
        .server
        .post("/api/oauth/token")
        .add_header(header::AUTHORIZATION, basic("web-app", &secret))
        .form(&GrantBody { grant_type: "" })
        .await;
    assert_eq!(response.json::<Value>()["error"], "invalid_request");
}

#[derive(Serialize)]
struct CodeBody<'a> {
    grant_type: &'a str,
    code: &'a str,
    redirect_uri: &'a str,
}

#[derive(Serialize)]
struct VerifierBody<'a> {
    grant_type: &'a str,
    code: &'a str,
    redirect_uri: &'a str,
    code_verifier: &'a str,
}

/// RFC 6749 section 4.1.3: the redirect URI in the token request must be identical to the one
/// in the authorization request, so a code redeemed at another URI is an invalid grant.
#[tokio::test]
async fn a_code_redeemed_at_another_redirect_uri_is_an_invalid_grant() {
    let (app, secret) = app().await;

    for other in [
        "https://app.example.com/elsewhere",
        "https://evil.test/callback",
        "http://app.example.com/callback",
        "https://app.example.com:8443/callback",
        "https://app.example.com/callback?tenant=a",
    ] {
        let code = authorization_code(&app, "web-app", REDIRECT).await;
        let response = app
            .server
            .post("/api/oauth/token")
            .add_header(header::AUTHORIZATION, basic("web-app", &secret))
            .form(&CodeBody {
                grant_type: "authorization_code",
                code: &code,
                redirect_uri: other,
            })
            .await;
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST, "{other}");
        assert_eq!(
            response.json::<Value>()["error"],
            "invalid_grant",
            "{other}"
        );
    }
}

/// A client which sends the same redirect URI string in both requests gets its code, whatever
/// the URI holds: a query, no path, or an upper-case host.
#[tokio::test]
async fn a_code_redeemed_at_the_identical_redirect_uri_is_accepted() {
    let (app, secret) = app().await;
    let upper_secret = app
        .register_client("upper", "UPPER.example.com", "Upper", true)
        .await
        .expect("confidential client has a secret");

    for (client_id, client_secret, redirect) in [
        (
            "web-app",
            secret.as_str(),
            "https://app.example.com/callback?tenant=a",
        ),
        ("web-app", secret.as_str(), "https://app.example.com"),
        (
            "upper",
            upper_secret.as_str(),
            "https://UPPER.example.com/callback?tenant=a",
        ),
    ] {
        let code = authorization_code(&app, client_id, redirect).await;
        let response = app
            .server
            .post("/api/oauth/token")
            .add_header(header::AUTHORIZATION, basic(client_id, client_secret))
            .form(&CodeBody {
                grant_type: "authorization_code",
                code: &code,
                redirect_uri: redirect,
            })
            .await;
        assert_eq!(
            response.status_code(),
            StatusCode::OK,
            "{redirect}: {}",
            response.text()
        );
    }
}

/// RFC 9700 section 4.8.2: a verifier for a code which has no challenge is refused, even from
/// a confidential client, as it may mean that the challenge was stripped from the request.
#[tokio::test]
async fn a_stray_code_verifier_is_an_invalid_grant_for_a_confidential_client() {
    let (app, secret) = app().await;
    let verifier = "a-sufficiently-long-pkce-code-verifier-value-123456";

    let code = authorization_code(&app, "web-app", REDIRECT).await;
    let response = app
        .server
        .post("/api/oauth/token")
        .add_header(header::AUTHORIZATION, basic("web-app", &secret))
        .form(&VerifierBody {
            grant_type: "authorization_code",
            code: &code,
            redirect_uri: REDIRECT,
            code_verifier: verifier,
        })
        .await;
    assert_eq!(
        response.status_code(),
        StatusCode::BAD_REQUEST,
        "{}",
        response.text()
    );
    assert_eq!(response.json::<Value>()["error"], "invalid_grant");

    // The same client without a verifier is still accepted.
    let code = authorization_code(&app, "web-app", REDIRECT).await;
    let accepted = exchange(&app, "web-app", &secret, REDIRECT, &code).await;
    assert_eq!(
        accepted.status_code(),
        StatusCode::OK,
        "{}",
        accepted.text()
    );
}

/// A bearer token is what a client holds to act for a user. It is not the user: were it taken
/// for a session, a client could authorize others in the user's name.
#[tokio::test]
async fn a_bearer_token_does_not_sign_anyone_in() {
    let app = TestApp::spawn().await;
    let account = app
        .seed_account("ivy@example.com", "pw-12345678", false)
        .await;
    app.register_client("spa", "spa.example.com", "SPA", false)
        .await;
    let token = app
        .state
        .token_manager
        .generate_token_pair(
            &app.state.db,
            account.id.to_string(),
            "web-app".into(),
            None,
        )
        .await
        .expect("generate tokens")
        .access_token;

    let authorize = app
        .server
        .get("/authorize")
        .add_query_params(query("spa", "https://spa.example.com/callback"))
        .authorization_bearer(token.revealed())
        .await;
    let location = authorize.header(header::LOCATION);
    let location = location.to_str().unwrap();
    assert!(location.starts_with("/login?"), "redirected to {location}");

    // Nor is it taken for one by the pages that only behave differently for a signed-in user.
    let login = app
        .server
        .get("/login")
        .authorization_bearer(token.revealed())
        .await;
    assert_eq!(login.status_code(), StatusCode::OK);
}

/// Consent is to the scopes that were shown, not to the client for whatever it asks later.
#[tokio::test]
async fn asking_for_more_than_was_approved_asks_the_user_again() {
    let (app, _) = app().await;
    let request = |scope: Option<&'static str>| {
        let mut params = vec![
            ("response_type", "code"),
            ("client_id", "web-app"),
            ("redirect_uri", REDIRECT),
        ];
        params.extend(scope.map(|scope| ("scope", scope)));
        params
    };
    let ask = |scope| {
        app.server
            .get("/authorize")
            .add_query_params(request(scope))
    };
    let assert_asked = |response: TestResponse| {
        assert_eq!(response.status_code(), StatusCode::OK, "no consent page");
        assert!(response.maybe_header(header::LOCATION).is_none());
    };
    let assert_not_asked = |response: TestResponse| {
        let location = response.header(header::LOCATION);
        assert!(query_param(location.to_str().unwrap(), "code").is_some());
    };

    consent(&app, &request(Some("openid email"))).await;

    // The same, less, or nothing in particular is already approved.
    for scope in [
        Some("openid email"),
        Some("email openid"),
        Some("openid"),
        None,
    ] {
        assert_not_asked(ask(scope).await);
    }

    // Anything else is not, even beside something that is.
    for scope in ["openid bastion:account", "bastion:account"] {
        assert_asked(ask(Some(scope)).await);
    }

    // Until the user approves it.
    consent(&app, &request(Some("openid email bastion:account"))).await;
    assert_not_asked(ask(Some("openid bastion:account")).await);
}

/// The client gets back the `state` it sent, so the consent form must not make one up.
#[tokio::test]
async fn the_consent_form_carries_state_only_if_the_client_sent_one() {
    let (app, _) = app().await;
    let page = |state: Option<&'static str>| {
        let mut request = vec![
            ("response_type", "code"),
            ("client_id", "web-app"),
            ("redirect_uri", REDIRECT),
        ];
        request.extend(state.map(|state| ("state", state)));
        let response = app.server.get("/authorize").add_query_params(request);
        async move { response.await.text() }
    };

    let without = page(None).await;
    assert!(without.contains(r#"name="client_id""#), "not the form");
    assert!(!without.contains(r#"name="state""#), "{without}");

    // One that was sent is carried even if empty.
    for state in ["state-xyz", ""] {
        let with = page(Some(state)).await;
        let field = format!(r#"name="state" value="{state}""#);
        assert!(with.contains(&field), "{with}");
    }
}

/// Removing an authorization ends what was issued under it.
#[tokio::test]
async fn removing_an_authorization_revokes_its_tokens() {
    let (app, secret) = app().await;
    let code = authorization_code(&app, "web-app", REDIRECT).await;
    let tokens: Value = exchange(&app, "web-app", &secret, REDIRECT, &code)
        .await
        .json();
    let access = tokens["access_token"].as_str().unwrap();
    let refresh = tokens["refresh_token"].as_str().unwrap();
    // Issued before the authorization is removed, redeemed after.
    let pending = authorization_code(&app, "web-app", REDIRECT).await;

    let account = app
        .state
        .db
        .accounts()
        .get_by_email("ivy@example.com")
        .await
        .unwrap()
        .expect("the account");
    assert!(
        app.state
            .db
            .authorizations()
            .revoke(account.id, "web-app")
            .await
            .unwrap()
    );

    assert_eq!(bearer_status(&app, access).await, StatusCode::UNAUTHORIZED);
    let refreshed = refresh_with_scope(&app, &secret, refresh, "openid").await;
    assert_eq!(refreshed.json::<Value>()["error"], "invalid_grant");
    let redeemed = exchange(&app, "web-app", &secret, REDIRECT, &pending).await;
    assert_eq!(redeemed.json::<Value>()["error"], "invalid_grant");
}

/// Sign `ivy` in to `web-app` and return the token response.
async fn issued(app: &TestApp, secret: &str) -> Value {
    let code = authorization_code(app, "web-app", REDIRECT).await;
    exchange(app, "web-app", secret, REDIRECT, &code)
        .await
        .json()
}

/// RFC 9700 section 4.14.2: either the client or a thief holds the spent token, and
/// there is no telling which, so neither keeps anything.
#[tokio::test]
async fn reusing_a_refresh_token_revokes_the_whole_grant() {
    let (app, secret) = app().await;
    let first = issued(&app, &secret).await;
    let unrelated = issued(&app, &secret).await;
    let spent = first["refresh_token"].as_str().unwrap();

    let second: Value = refresh_with_scope(&app, &secret, spent, "openid")
        .await
        .json();
    let access = second["access_token"].as_str().unwrap();
    assert_eq!(bearer_status(&app, access).await, StatusCode::OK);

    let reused = refresh_with_scope(&app, &secret, spent, "openid").await;
    assert_eq!(reused.json::<Value>()["error"], "invalid_grant");

    assert_eq!(bearer_status(&app, access).await, StatusCode::UNAUTHORIZED);
    let latest = second["refresh_token"].as_str().unwrap();
    let refreshed = refresh_with_scope(&app, &secret, latest, "openid").await;
    assert_eq!(refreshed.json::<Value>()["error"], "invalid_grant");

    let other = unrelated["access_token"].as_str().unwrap();
    assert_eq!(bearer_status(&app, other).await, StatusCode::OK);
}

/// Someone who cannot authenticate as the client cannot end its grants.
#[tokio::test]
async fn a_spent_refresh_token_without_the_client_secret_revokes_nothing() {
    let (app, secret) = app().await;
    let first = issued(&app, &secret).await;
    let spent = first["refresh_token"].as_str().unwrap();
    let second: Value = refresh_with_scope(&app, &secret, spent, "openid")
        .await
        .json();

    let refused = refresh_with_scope(&app, "not-the-secret", spent, "openid").await;
    assert_eq!(refused.json::<Value>()["error"], "invalid_client");

    let access = second["access_token"].as_str().unwrap();
    assert_eq!(bearer_status(&app, access).await, StatusCode::OK);
}

/// RFC 7009 section 2.1.
#[tokio::test]
async fn revoking_a_refresh_token_revokes_its_access_token() {
    let (app, secret) = app().await;
    let tokens = issued(&app, &secret).await;

    app.server
        .post("/api/oauth/revoke")
        .add_header(header::AUTHORIZATION, basic("web-app", &secret))
        .form(&RevokeBodyNoClient {
            token: tokens["refresh_token"].as_str().unwrap(),
        })
        .await
        .assert_status_ok();

    let access = tokens["access_token"].as_str().unwrap();
    assert_eq!(bearer_status(&app, access).await, StatusCode::UNAUTHORIZED);
}

/// A client registered again under the same id inherits none of the old one's tokens.
#[tokio::test]
async fn deleting_a_client_revokes_its_tokens() {
    let (app, secret) = app().await;
    let tokens = issued(&app, &secret).await;
    let access = tokens["access_token"].as_str().unwrap();

    assert!(app.state.db.clients().delete("web-app").await.unwrap());

    assert_eq!(bearer_status(&app, access).await, StatusCode::UNAUTHORIZED);
}

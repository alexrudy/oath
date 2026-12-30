//! In-process tests which exercise the low-level oath crate against the bastion server.

use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use bastion::testing::TestApp;
use jaws::Token;
use jaws::key::VerifyJWKSet;
use jaws::token::Unverified;
use oath::grant::{AuthorizationCodeRequest, CallbackError, RefreshRequest};
use oath::identity::OIDCTokenError;
use oath::server::Provider;
use oath::{ClientAuthStyle, OAuth2Client, PkceMethod, PkceVerifier, RefreshStrategy};
use oath_interop::Idp;
use oath_testing::browser::Visit;
use oath_testing::http::{Fixture, RecordedResponse};
use oath_testing::jwt::KeySet;
use oath_types::Nonce;
use oath_types::token::{
    IdentityClaims, OAuthClaims, OAuthErrorCode, TokenClaims, TokenKind, TokenSet,
};
use serde_json::Value;
use uuid::Uuid;

/// The OAuth error code of a failed request, panicking on any other kind of failure.
fn error_code(error: &oath::Error) -> &OAuthErrorCode {
    match error {
        oath::Error::TokenError(response) => &response.code,
        other => panic!("expected an OAuth error response, got: {other}"),
    }
}

/// An authorization URL with the given query parameters removed.
fn without_params(url: &http::Uri, drop: &[&str]) -> http::Uri {
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(
            form_urlencoded::parse(url.query().unwrap().as_bytes())
                .filter(|(k, _)| !drop.contains(&k.as_ref())),
        )
        .finish();
    format!(
        "{}://{}{}?{query}",
        url.scheme_str().unwrap(),
        url.authority().unwrap(),
        url.path()
    )
    .parse()
    .unwrap()
}

#[tokio::test]
#[test_log::test]
async fn discovery() {
    // A provider names its registration endpoint only if it lets someone register.
    let idp = Idp::new(TestApp::builder().configure(|config| {
        config.oauth.registration.token = true;
    }))
    .await;

    let metadata = idp.metadata().await;

    assert_eq!(metadata.issuer, idp.issuer());

    // Oath can consume the document.
    let endpoint = oath::endpoint::TokenEndpoint::builder()
        .client_id(Idp::PUBLIC.client_id)
        .from_metadata(&metadata)
        .expect("endpoint from metadata")
        .build()
        .expect("endpoint builds");

    assert_eq!(endpoint.issuer(), Some(idp.issuer()));

    // Every advertised endpoint is a well-formed URL on the issuer, and is served by a real
    // handler that answers an anonymous request the way the protocol says it should.
    let server = Fixture(idp.app.router.clone());
    let advertised = [
        (
            "authorization_endpoint",
            Method::GET,
            metadata.endpoints.authorization_endpoint.as_deref(),
            &[StatusCode::SEE_OTHER][..],
        ),
        (
            "token_endpoint",
            Method::POST,
            Some(metadata.endpoints.token_endpoint.as_str()),
            &[StatusCode::BAD_REQUEST, StatusCode::UNAUTHORIZED],
        ),
        (
            "userinfo_endpoint",
            Method::GET,
            metadata.endpoints.userinfo_endpoint.as_deref(),
            &[StatusCode::UNAUTHORIZED],
        ),
        (
            "device_authorization_endpoint",
            Method::POST,
            metadata.endpoints.device_authorization_endpoint.as_deref(),
            // No client, no codes.
            &[StatusCode::BAD_REQUEST, StatusCode::UNAUTHORIZED],
        ),
        (
            "introspection_endpoint",
            Method::POST,
            metadata.endpoints.introspection_endpoint.as_deref(),
            // An empty form is rejected by the extractor (422), before OAuth error handling.
            &[StatusCode::UNAUTHORIZED],
        ),
        (
            "revocation_endpoint",
            Method::POST,
            metadata.endpoints.revocation_endpoint.as_deref(),
            // An empty form is rejected by the extractor (422), before OAuth error handling.
            &[
                StatusCode::BAD_REQUEST,
                StatusCode::UNAUTHORIZED,
                StatusCode::UNPROCESSABLE_ENTITY,
            ],
        ),
        (
            "registration_endpoint",
            Method::POST,
            metadata.endpoints.registration_endpoint.as_deref(),
            &[StatusCode::UNAUTHORIZED],
        ),
        (
            "jwks_uri",
            Method::GET,
            metadata.endpoints.jwks_uri.as_deref(),
            &[StatusCode::OK],
        ),
    ];

    for (name, method, url, expected) in advertised {
        let url = url.unwrap_or_else(|| panic!("{name} is not advertised"));
        assert!(
            url.starts_with(&format!("{}/", idp.issuer())),
            "{name} {url} is not on the issuer {}",
            idp.issuer()
        );

        let request = Request::builder()
            .method(method)
            .uri(url)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::empty())
            .unwrap();
        let response = server.send(request).await.unwrap();
        assert!(
            expected.contains(&response.status),
            "{name} {url} answered {}, expected one of {expected:?}",
            response.status
        );
    }
}

#[tokio::test]
#[test_log::test]
async fn jwks() {
    let idp = Idp::new(TestApp::builder()).await;

    let mut transport = idp.transport();

    let wks = oath_jwks::resolve_keys(&mut transport, idp.issuer(), idp.issuer(), None)
        .await
        .expect("failed to fetch jwks");

    let signed = idp
        .app
        .state
        .token_manager
        .sign_token(
            TokenKind::AccessToken,
            OAuthClaims {
                sub: "subject".into(),
                aud: "audience".into(),
                client_id: None,
                resource: None,
                jti: Uuid::new_v4(),
                access_token_identifier: None,
                scope: None,
                token_type: TokenKind::AccessToken,
            },
        )
        .unwrap();

    let token: Token<TokenClaims<OAuthClaims>, Unverified<()>> = signed.parse().expect("valid JWT");
    let token = wks
        .keys
        .verify_token(token)
        .expect("JWT validated by JWKS signatures");

    let claims = token
        .payload()
        .expect("payload is present")
        .clone()
        .into_inner();
    assert_eq!(claims.sub, "subject");
    assert_eq!(claims.aud, "audience");
}

#[tokio::test]
#[test_log::test]
async fn authorize_confidential_client() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let provider = idp.provider(Idp::CONFIDENTIAL.client_id).await;

    // Not logged in: the flow goes through the IdP's login page first.
    let (tokens, nonce) = idp.authorize(&provider, "openid email").await;

    let id_token = tokens.id_token.as_deref().expect("id_token missing");
    let claims = provider
        .validate_id_token(id_token, nonce.as_ref(), Duration::from_mins(1))
        .await
        .unwrap();
    assert_eq!(claims.email.as_deref(), Some(Idp::EMAIL));
}

#[tokio::test]
#[test_log::test]
async fn authorize_public_client() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let provider = idp.provider(Idp::PUBLIC.client_id).await;

    let (tokens, nonce) = idp.authorize(&provider, "openid email").await;

    let id_token = tokens.id_token.as_deref().expect("id_token missing");
    let claims = provider
        .validate_id_token(id_token, nonce.as_ref(), Duration::from_mins(1))
        .await
        .unwrap();
    assert_eq!(claims.email.as_deref(), Some(Idp::EMAIL));
}

/// A public client has no secret, so PKCE is the only proof that the party redeeming the code
/// is the one that started the flow.
#[tokio::test]
#[test_log::test]
async fn public_client_must_prove_the_pkce_verifier() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let provider = idp.provider(Idp::PUBLIC.client_id).await;
    let endpoint = provider.endpoint();

    // A code redeemed with someone else's verifier is refused.
    let (url, _) = idp.begin(&provider, "openid email");
    let visit = idp.consent(&url, "allow").await;
    let code = visit.redirect_param("code").expect("code in redirect");
    let wrong = AuthorizationCodeRequest::new(code)
        .pkce(PkceVerifier::generate())
        .redirect_uri(Idp::PUBLIC.redirect_uri.parse().unwrap());
    let error = endpoint
        .exchange(wrong)
        .await
        .expect_err("wrong verifier accepted");
    assert_eq!(error_code(&error), &OAuthErrorCode::InvalidGrant);

    // A code issued without a challenge can't be redeemed without a verifier either.
    let (url, _) = idp.begin(&provider, "openid email");
    let url = without_params(&url, &["code_challenge", "code_challenge_method"]);
    let visit = idp.consent(&url, "allow").await;
    let Some(code) = visit.redirect_param("code") else {
        // Refusing at the authorization endpoint is also correct.
        assert!(
            visit.redirect_param("error").is_some(),
            "no code and no error"
        );
        return;
    };
    let bare =
        AuthorizationCodeRequest::new(code).redirect_uri(Idp::PUBLIC.redirect_uri.parse().unwrap());
    let error = endpoint
        .exchange(bare)
        .await
        .expect_err("public client redeemed a code without PKCE");
    assert!(matches!(
        error_code(&error),
        OAuthErrorCode::InvalidGrant | OAuthErrorCode::InvalidRequest
    ));
}

#[tokio::test]
#[test_log::test]
async fn state_mismatch_never_reaches_the_token_endpoint() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let provider = idp.provider(Idp::CONFIDENTIAL.client_id).await;

    let (url, pending) = idp.begin(&provider, "openid");
    let visit = idp.consent(&url, "allow").await;
    assert_eq!(
        visit.redirect_param("state").as_deref(),
        Some(pending.state.revealed())
    );

    let error = pending
        .complete(
            provider.endpoint(),
            "not-the-state",
            visit.redirect_param("code").unwrap(),
        )
        .await
        .expect_err("state mismatch accepted");
    assert!(matches!(error, CallbackError::StateMismatch), "{error}");
}

#[tokio::test]
#[test_log::test]
async fn authorization_codes_are_single_use() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let provider = idp.provider(Idp::CONFIDENTIAL.client_id).await;

    let (url, pending) = idp.begin(&provider, "openid");
    let visit = idp.consent(&url, "allow").await;
    let state = visit.redirect_param("state").unwrap();
    let code = visit.redirect_param("code").unwrap();

    pending
        .clone()
        .complete(provider.endpoint(), &state, code.clone())
        .await
        .expect("first redemption");

    let error = pending
        .complete(provider.endpoint(), &state, code)
        .await
        .expect_err("code redeemed twice");
    let CallbackError::Exchange(error) = error else {
        panic!("expected an exchange failure, got: {error}");
    };
    assert_eq!(error_code(&error), &OAuthErrorCode::InvalidGrant);
}

/// RFC 6749 4.1.2.1: the client must be told, by redirect, that the user said no.
#[tokio::test]
#[test_log::test]
async fn denied_consent_reports_access_denied() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let provider = idp.provider(Idp::CONFIDENTIAL.client_id).await;

    let (url, pending) = idp.begin(&provider, "openid");
    let visit = idp.consent(&url, "deny").await;

    assert!(
        visit.response.status.is_redirection(),
        "{}",
        visit.response.status
    );
    assert_eq!(
        visit.redirect_param("error").as_deref(),
        Some("access_denied")
    );
    assert_eq!(
        visit.redirect_param("state").as_deref(),
        Some(pending.state.revealed())
    );
    assert_eq!(visit.redirect_param("code"), None);
}

/// Whether the IdP handed the user's code to `evil.test`.
fn leaked_to_evil(visit: &oath_testing::browser::Visit) -> bool {
    visit
        .redirect
        .as_ref()
        .is_some_and(|r| r.host() == Some("evil.test"))
}

async fn authorize_with_redirect(client_id: &str, redirect: &str) -> oath_testing::browser::Visit {
    let mut idp = Idp::new(TestApp::builder()).await;
    let provider = idp.provider(client_id).await;
    let (url, _) = oath::AuthorizationUrl::new(provider.endpoint())
        .scopes("openid".parse().unwrap())
        .with_redirect(redirect.parse().unwrap())
        .begin()
        .unwrap();
    idp.consent(&url, "allow").await
}

/// Sending the code to an unregistered URI would hand it to an attacker (RFC 6749 10.6), so
/// the IdP must show an error itself instead of redirecting.
#[tokio::test]
#[test_log::test]
async fn public_client_redirects_are_validated() {
    let visit = authorize_with_redirect(Idp::PUBLIC.client_id, "https://evil.test/callback").await;
    assert!(
        !leaked_to_evil(&visit),
        "the code was sent to {:?}",
        visit.redirect
    );
    assert!(
        visit.response.status.is_client_error(),
        "{}",
        visit.response.status
    );
}

#[tokio::test]
#[test_log::test]
async fn confidential_client_redirects_are_validated() {
    let visit =
        authorize_with_redirect(Idp::CONFIDENTIAL.client_id, "https://evil.test/callback").await;
    assert!(
        !leaked_to_evil(&visit),
        "the code was sent to {:?}",
        visit.redirect
    );
    assert!(
        visit.response.status.is_client_error(),
        "{}",
        visit.response.status
    );
}

#[tokio::test]
#[test_log::test]
async fn unknown_client_gets_an_error_page() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let provider = idp.provider("nobody").await;
    idp.browser_login().await;

    let (url, _) = idp.begin(&provider, "openid");
    let visit = idp
        .browser
        .get_until(&url.to_string(), |next| next.host() != Some(Idp::HOST))
        .await
        .unwrap_or_else(|e| panic!("authorizing an unknown client: {e}"));
    assert!(
        visit.redirect.is_none(),
        "redirected to {:?}",
        visit.redirect
    );
    assert!(
        visit.response.status.is_client_error(),
        "{}",
        visit.response.status
    );
}

/// Both ways of presenting client credentials authenticate on the endpoints that take them,
/// and a wrong secret is refused with either.
#[tokio::test]
#[test_log::test]
async fn client_auth_styles() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let provider = idp.provider(Idp::CONFIDENTIAL.client_id).await;
    let (tokens, _) = idp.authorize(&provider, "openid email").await;

    let mut access = tokens.access_token.revealed().to_owned();
    let mut refresh = tokens
        .refresh_token
        .expect("refresh token issued")
        .revealed()
        .to_owned();

    for style in [
        ClientAuthStyle::RequestBody,
        ClientAuthStyle::BasicAuthHeader,
    ] {
        let endpoint = idp
            .endpoint_builder(Idp::CONFIDENTIAL.client_id)
            .await
            .auth_style(style)
            .build()
            .unwrap();
        let impostor = idp
            .endpoint_builder(Idp::CONFIDENTIAL.client_id)
            .await
            .auth_style(style)
            .client_secret("not-the-secret".to_owned())
            .build()
            .unwrap();

        // Introspection is only answered for an authenticated client.
        let info = endpoint
            .introspect_token(&access)
            .await
            .unwrap_or_else(|e| panic!("{style:?}: introspection failed: {e}"));
        assert!(info.active, "{style:?}: a live access token is inactive");
        assert!(
            impostor.introspect_token(&access).await.is_err(),
            "{style:?}: introspection accepted a wrong secret"
        );

        // So is a refresh, and a refused attempt must not spend the token.
        let request = || RefreshRequest::new(refresh.clone().into());
        let error = impostor
            .exchange(request())
            .await
            .expect_err("refresh accepted a wrong secret");
        assert_eq!(
            error_code(&error),
            &OAuthErrorCode::InvalidClient,
            "{style:?}"
        );

        let renewed = endpoint
            .exchange(request())
            .await
            .unwrap_or_else(|e| panic!("{style:?}: refresh failed after a refused attempt: {e}"));
        access = renewed.access_token.revealed().to_owned();
        refresh = renewed
            .refresh_token
            .expect("rotated refresh token")
            .revealed()
            .to_owned();
    }
}

/// RFC 6749 3.2.1: a client that authenticates with HTTP Basic doesn't also repeat its
/// `client_id` in the body, but the token endpoint insists on it for authorization codes.
#[tokio::test]
#[test_log::test]
async fn basic_auth_can_exchange_an_authorization_code() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let endpoint = idp
        .endpoint_builder(Idp::CONFIDENTIAL.client_id)
        .await
        .auth_style(ClientAuthStyle::BasicAuthHeader)
        .build()
        .unwrap();
    let provider = Idp::provider_from(endpoint);

    let (tokens, _) = idp.authorize(&provider, "openid email").await;
    assert!(tokens.id_token.is_some());
}

/// RFC 6749 5.2: a refresh token that is no longer valid is an `invalid_grant`.
#[tokio::test]
#[test_log::test]
async fn spent_refresh_token_is_an_invalid_grant() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let provider = idp.provider(Idp::CONFIDENTIAL.client_id).await;
    let (tokens, _) = idp.authorize(&provider, "openid email").await;
    let token = tokens.refresh_token.expect("refresh token issued");
    let refresh = || RefreshRequest::new(token.revealed().to_owned().into());

    provider
        .endpoint()
        .exchange(refresh())
        .await
        .expect("first refresh");
    let error = provider
        .endpoint()
        .exchange(refresh())
        .await
        .expect_err("spent token accepted");
    assert_eq!(error_code(&error), &OAuthErrorCode::InvalidGrant);
}

/// Refresh tokens are single use: each refresh hands back a new one, and the old one dies.
#[tokio::test]
#[test_log::test]
async fn refresh_tokens_rotate() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let provider = idp.provider(Idp::CONFIDENTIAL.client_id).await;
    let endpoint = provider.endpoint();
    let (tokens, _) = idp.authorize(&provider, "openid email").await;

    let original = tokens.refresh_token.clone().expect("refresh token issued");
    let refresh = |token: &str| RefreshRequest::new(token.to_owned().into());

    let first = endpoint
        .exchange(refresh(original.revealed()))
        .await
        .expect("first refresh");
    let rotated = first
        .refresh_token
        .expect("refresh response carries a new refresh token");
    assert_ne!(
        rotated.revealed(),
        original.revealed(),
        "refresh token was not rotated"
    );
    assert_ne!(
        first.access_token.revealed(),
        tokens.access_token.revealed()
    );

    // Which error code a spent token earns is checked by `spent_refresh_token_is_an_invalid_grant`.
    endpoint
        .exchange(refresh(original.revealed()))
        .await
        .expect_err("a spent refresh token was accepted");
}

#[tokio::test]
#[test_log::test]
async fn refresh() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let provider = idp.provider(Idp::CONFIDENTIAL.client_id).await;
    idp.browser_login().await;
    let (tokens, _) = idp
        .authorize(&provider, "openid email bastion:account")
        .await;

    let client_for = |tokens: &oath_types::token::TokenSet| {
        let (auth, strategy) = RefreshStrategy::from_token_set(tokens.clone()).unwrap();
        OAuth2Client::new(
            provider.endpoint().clone(),
            api_client::ApiClient::new_with_inner_service(
                "https://idp.test/".parse().unwrap(),
                auth,
                idp.transport(),
            ),
            strategy,
        )
    };
    let status = |client: &OAuth2Client| {
        let request = client
            .get("/api/account/@me/info")
            .body(Body::empty())
            .send();
        async move { request.await.unwrap().into_parts().1.status }
    };

    let client = client_for(&tokens);
    assert_eq!(status(&client).await, StatusCode::OK);

    client.refresh().await.unwrap();
    assert_eq!(status(&client).await, StatusCode::OK);

    // The client absorbed the rotated refresh token, so it can refresh again.
    client
        .refresh()
        .await
        .expect("second refresh uses the rotated token");
    assert_eq!(status(&client).await, StatusCode::OK);

    // A refresh revokes the access token it replaces, and the spent refresh token is dead.
    let stale = client_for(&tokens);
    assert_eq!(status(&stale).await, StatusCode::UNAUTHORIZED);
    assert!(stale.refresh().await.is_err(), "refresh with a spent token");
}

#[tokio::test]
#[test_log::test]
async fn userinfo() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let provider = idp.provider(Idp::CONFIDENTIAL.client_id).await;
    idp.browser_login().await;
    let (tokens, nonce) = idp.authorize(&provider, "openid email").await;

    let id_claims = provider
        .validate_id_token(
            tokens.id_token.as_deref().expect("id_token missing"),
            nonce.as_ref(),
            Duration::from_mins(1),
        )
        .await
        .unwrap();

    let (auth, strategy) = RefreshStrategy::from_token_set(tokens.clone()).unwrap();
    let client = OAuth2Client::new(
        provider.endpoint().clone(),
        api_client::ApiClient::new_with_inner_service(
            "https://idp.test/".parse().unwrap(),
            auth,
            idp.transport(),
        ),
        strategy,
    );

    let info = client.userinfo().await.unwrap();

    let pretty = serde_json::to_string_pretty(&info).unwrap();

    // UserInfo describes the same subject the ID token was issued for (OIDC Core 5.3.2).
    assert_eq!(
        info.sub,
        id_claims.sub.as_str(),
        "sub differs from the ID token: {pretty}"
    );
    assert_eq!(
        info.email.as_deref(),
        Some(Idp::EMAIL),
        "expected 'email': {pretty}"
    );
    assert_eq!(
        info.email_verified,
        Some(true),
        "expected 'email_verified': {pretty}"
    );
}

// ---------------------------------------------------------------------------------------------
// Shared helpers for the negative tests below.
// ---------------------------------------------------------------------------------------------

const CLIENT: &str = Idp::CONFIDENTIAL.client_id;

fn json(response: &RecordedResponse) -> Value {
    serde_json::from_slice(&response.body)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {}", response.body_as_str()))
}

/// The `error` code of an OAuth error body, or a description of what came back instead.
fn error_of(response: &RecordedResponse) -> String {
    match serde_json::from_slice::<Value>(&response.body) {
        Ok(body) => body["error"]
            .as_str()
            .unwrap_or("<no error field>")
            .to_owned(),
        Err(_) => format!("<not JSON: {}>", response.status),
    }
}

fn leaves_idp(target: &http::Uri) -> bool {
    target.host() != Some(Idp::HOST)
}

/// `url` with query parameter `key` set to `value`.
fn with_param(url: &http::Uri, key: &str, value: &str) -> http::Uri {
    let mut pairs: Vec<(String, String)> = form_urlencoded::parse(url.query().unwrap().as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .filter(|(k, _)| k != key)
        .collect();
    pairs.push((key.to_owned(), value.to_owned()));
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    format!(
        "{}://{}{}?{query}",
        url.scheme_str().unwrap(),
        url.authority().unwrap(),
        url.path()
    )
    .parse()
    .unwrap()
}

/// Run the consent step for a fresh authorization and return the code and its pending state.
async fn fresh_code(idp: &mut Idp, provider: &Provider) -> (String, oath::PendingAuthorization) {
    let (url, pending) = idp.begin(provider, "openid email");
    let visit = idp.consent(&url, "allow").await;
    let code = visit
        .redirect_param("code")
        .unwrap_or_else(|| panic!("no code: {} {:?}", visit.response.status, visit.redirect));
    (code, pending)
}

/// A refused authorization hands nothing to anyone.
fn assert_nothing_issued(visit: &Visit) {
    for secret in ["code", "access_token", "id_token", "token"] {
        assert_eq!(visit.redirect_param(secret), None, "{secret} was issued");
    }
}

/// Problems found by a table-driven test, reported together.
#[derive(Default)]
struct Findings(Vec<String>);

impl Findings {
    fn check(&mut self, ok: bool, what: impl FnOnce() -> String) {
        if !ok {
            self.0.push(what());
        }
    }

    fn assert_none(self) {
        assert!(self.0.is_empty(), "\n  {}", self.0.join("\n  "));
    }
}

async fn userinfo_status(idp: &Idp, bearer: &str) -> StatusCode {
    idp.get("/api/oauth/userinfo", Some(bearer)).await.status
}

async fn introspect(idp: &Idp, token: &str) -> Value {
    let response = idp
        .post_form(
            "/api/oauth/introspect",
            &[("token", token)],
            Some((CLIENT, idp.client_secret(CLIENT))),
        )
        .await;
    assert_eq!(
        response.status,
        StatusCode::OK,
        "{}",
        response.body_as_str()
    );
    json(&response)
}

async fn confidential_tokens(idp: &mut Idp, scopes: &str) -> (Provider, TokenSet) {
    let provider = idp.provider(CLIENT).await;
    let (tokens, _) = idp.authorize(&provider, scopes).await;
    (provider, tokens)
}

// ---------------------------------------------------------------------------------------------
// 1. Oath's validation of ID tokens.
// ---------------------------------------------------------------------------------------------

fn id_claims(client_id: &str, nonce: &str) -> IdentityClaims {
    IdentityClaims {
        sub: Uuid::new_v4().to_string(),
        aud: client_id.to_owned().into(),
        nonce: Some(nonce.to_owned()),
        email: Some(Idp::EMAIL.into()),
        email_verified: Some(true),
        ..Default::default()
    }
}

/// An ID token signed with Bastion's real key, after `edit` has had its way with the claims.
fn mint(
    idp: &Idp,
    claims: IdentityClaims,
    edit: impl FnOnce(&mut TokenClaims<IdentityClaims>),
) -> String {
    let manager = &idp.app.state.token_manager;
    let mut claims = manager.prepare_claims(TokenKind::IdToken, claims);
    edit(&mut claims);
    manager
        .sign_claims(TokenKind::IdToken, claims)
        .expect("sign")
}

/// `token` with its payload edited and its signature left as it was.
fn tamper(token: &str, edit: impl FnOnce(&mut Value)) -> String {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;

    let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
    let mut payload: Value = serde_json::from_slice(&B64.decode(&parts[1]).unwrap()).unwrap();
    edit(&mut payload);
    parts[1] = B64.encode(serde_json::to_vec(&payload).unwrap());
    parts.join(".")
}

#[tokio::test]
#[test_log::test]
async fn oath_rejects_id_tokens_that_are_not_for_this_login() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let provider = idp.provider(CLIENT).await;
    let (tokens, nonce) = idp.authorize(&provider, "openid email").await;
    let nonce: Nonce = nonce.expect("a nonce was sent");
    let real = tokens.id_token.expect("id_token issued");
    let skew = Duration::from_mins(1);
    let validate = async |token: &str| provider.validate_id_token(token, Some(&nonce), skew).await;

    // The minted baseline is accepted, so each rejection below is down to its one defect.
    let good = mint(&idp, id_claims(CLIENT, nonce.revealed()), |_| {});
    validate(&good).await.expect("baseline token");

    let wrong_nonce = mint(&idp, id_claims(CLIENT, "someone-elses-nonce"), |_| {});
    assert!(matches!(
        validate(&wrong_nonce).await,
        Err(OIDCTokenError::NonceMismatch { .. })
    ));

    let mut no_nonce = id_claims(CLIENT, nonce.revealed());
    no_nonce.nonce = None;
    assert!(
        validate(&mint(&idp, no_nonce, |_| {})).await.is_err(),
        "replayable token"
    );

    let wrong_audience = mint(
        &idp,
        id_claims("some-other-client", nonce.revealed()),
        |_| {},
    );
    assert!(matches!(
        validate(&wrong_audience).await,
        Err(OIDCTokenError::AudienceMismatch { .. })
    ));

    let mut wrong_party = id_claims(CLIENT, nonce.revealed());
    wrong_party.azp = Some("some-other-client".into());
    assert!(matches!(
        validate(&mint(&idp, wrong_party, |_| {})).await,
        Err(OIDCTokenError::AuthorizedPartyMismatch { .. })
    ));

    let wrong_issuer = mint(&idp, id_claims(CLIENT, nonce.revealed()), |c| {
        c.iss = "https://evil.test".into();
    });
    assert!(matches!(
        validate(&wrong_issuer).await,
        Err(OIDCTokenError::IssuerMismatch { .. })
    ));

    let two_hours = jiff::SignedDuration::from_hours(2);
    let expired = mint(&idp, id_claims(CLIENT, nonce.revealed()), |c| {
        c.iat -= two_hours;
        c.exp -= two_hours;
    });
    assert!(matches!(
        validate(&expired).await,
        Err(OIDCTokenError::TokenExpired)
    ));

    // Edited after signing.
    let forged = tamper(&real, |claims| claims["email"] = "mallory@evil.test".into());
    assert!(matches!(
        validate(&forged).await,
        Err(OIDCTokenError::VerificationError { .. })
    ));

    // Signed by someone other than Bastion.
    let foreign_claims = idp
        .app
        .state
        .token_manager
        .prepare_claims(TokenKind::IdToken, id_claims(CLIENT, nonce.revealed()));
    let foreign = KeySet::generate().sign(foreign_claims);
    assert!(
        validate(&foreign).await.is_err(),
        "accepted a token signed by a stranger"
    );

    // Claims with the signature stripped and the algorithm set to `none`.
    {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
        let header = B64.encode(r#"{"alg":"none","typ":"JWT"}"#);
        let unsigned = format!("{header}.{}.", good.split('.').nth(1).unwrap());
        assert!(
            validate(&unsigned).await.is_err(),
            "accepted an unsigned token"
        );
    }

    // The real one still works after all that.
    validate(&real).await.expect("the genuine ID token");
}

// ---------------------------------------------------------------------------------------------
// 2. The consent form and the login in front of it.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
#[test_log::test]
async fn consent_without_a_valid_csrf_token_issues_no_code() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let provider = idp.provider(CLIENT).await;
    idp.browser_login().await;
    let (url, _) = idp.begin(&provider, "openid");

    for csrf in ["not-a-token", ""] {
        let visit = idp.consent_with(&url, "allow", Some(csrf)).await;
        assert_nothing_issued(&visit);
        assert!(
            visit.response.status.is_client_error(),
            "csrf {csrf:?}: {}",
            visit.response.status
        );
    }

    // A refused form doesn't count as consent, and the real one still works.
    let visit = idp.consent(&url, "allow").await;
    assert!(visit.redirect_param("code").is_some());
}

#[tokio::test]
#[test_log::test]
async fn consent_without_a_session_issues_no_code() {
    let mut idp = Idp::new(TestApp::builder()).await;
    // Never logged in.
    let fields = [
        ("csrf", ""),
        ("client_id", CLIENT),
        ("redirect_uri", Idp::CONFIDENTIAL.redirect_uri),
        ("scope", "openid"),
        ("state", "s"),
        ("action", "allow"),
    ];
    let visit = idp
        .browser
        .post_form_until(
            "https://idp.test/authorize".parse::<http::Uri>().unwrap(),
            &fields,
            leaves_idp,
        )
        .await
        .unwrap();

    assert_nothing_issued(&visit);
    assert_eq!(visit.url.path(), "/login", "sent to {}", visit.url);
}

#[tokio::test]
#[test_log::test]
async fn a_wrong_password_does_not_open_the_authorization_endpoint() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let provider = idp.provider(CLIENT).await;

    let attempt = idp
        .browser
        .post_form(
            "https://idp.test/login".parse::<http::Uri>().unwrap(),
            &[
                ("email", Idp::EMAIL),
                ("password", "not-the-password"),
                ("via", "password"),
                ("csrf", ""),
            ],
        )
        .await
        .unwrap();
    assert_eq!(attempt.response.status, StatusCode::UNAUTHORIZED);

    let (url, _) = idp.begin(&provider, "openid");
    let visit = idp
        .browser
        .get_until(&url.to_string(), leaves_idp)
        .await
        .unwrap();
    assert_nothing_issued(&visit);
    assert_eq!(visit.url.path(), "/login", "still logged out");
}

// ---------------------------------------------------------------------------------------------
// 3. What a code and a client's credentials are bound to.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
#[test_log::test]
async fn a_code_is_only_redeemable_at_the_redirect_uri_it_was_issued_for() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let provider = idp.provider(CLIENT).await;

    // Each attempt needs its own code: a refused one is spent.
    for other in [
        "https://idp.confidential.test/elsewhere",
        "https://evil.test/redirect",
    ] {
        let (code, pending) = fresh_code(&mut idp, &provider).await;
        let request = AuthorizationCodeRequest::new(code)
            .pkce(pending.verifier.clone())
            .redirect_uri(other.parse().unwrap());
        let error = provider
            .endpoint()
            .exchange(request)
            .await
            .expect_err(other);
        assert_eq!(error_code(&error), &OAuthErrorCode::InvalidGrant, "{other}");
    }
}

#[tokio::test]
#[test_log::test]
async fn a_code_is_only_redeemable_by_the_client_it_was_issued_to() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let owner = idp.provider(CLIENT).await;
    let thief = idp.provider(Idp::PUBLIC.client_id).await;

    let (code, pending) = fresh_code(&mut idp, &owner).await;
    let request = AuthorizationCodeRequest::new(code)
        .pkce(pending.verifier.clone())
        .redirect_uri(Idp::CONFIDENTIAL.redirect_uri.parse().unwrap());
    let error = thief
        .endpoint()
        .exchange(request)
        .await
        .expect_err("another client redeemed the code");
    assert_eq!(error_code(&error), &OAuthErrorCode::InvalidGrant);
}

#[tokio::test]
#[test_log::test]
async fn a_confidential_client_must_present_its_secret() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let provider = idp.provider(CLIENT).await;
    let (url, pending) = idp.begin(&provider, "openid email");
    let visit = idp.consent(&url, "allow").await;
    let code = visit.redirect_param("code").unwrap();
    let state = visit.redirect_param("state").unwrap();

    // Code exchange with the client's id but no secret.
    let anonymous = idp
        .post_form(
            "/api/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", Idp::CONFIDENTIAL.redirect_uri),
                ("client_id", CLIENT),
                ("code_verifier", pending.verifier.revealed()),
            ],
            None,
        )
        .await;
    assert_eq!(
        anonymous.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        anonymous.body_as_str()
    );
    assert_eq!(error_of(&anonymous), "invalid_client");

    // The refusal didn't spend the code: the real client can still redeem it.
    pending
        .complete(provider.endpoint(), &state, code)
        .await
        .expect("the code survived a request without credentials");
}

#[tokio::test]
#[test_log::test]
async fn refresh_and_introspection_need_the_clients_secret() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let (_, tokens) = confidential_tokens(&mut idp, "openid").await;
    let refresh = tokens.refresh_token.clone().unwrap();
    let access = tokens.access_token.revealed().to_owned();

    let no_secret = idp
        .post_form(
            "/api/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh.revealed()),
                ("client_id", CLIENT),
            ],
            None,
        )
        .await;
    assert_eq!(
        no_secret.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        no_secret.body_as_str()
    );
    assert_eq!(error_of(&no_secret), "invalid_client");

    let no_credentials = idp
        .post_form("/api/oauth/introspect", &[("token", &access)], None)
        .await;
    assert_eq!(no_credentials.status, StatusCode::UNAUTHORIZED);

    // The refused refresh didn't spend the token.
    let again = idp
        .post_form(
            "/api/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh.revealed()),
            ],
            Some((CLIENT, idp.client_secret(CLIENT))),
        )
        .await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.body_as_str());
}

// ---------------------------------------------------------------------------------------------
// 4. Bearer tokens, revocation and scope.
// ---------------------------------------------------------------------------------------------

async fn revoke(idp: &Idp, token: &str, as_client: &str, secret: Option<&str>) -> RecordedResponse {
    match secret {
        Some(secret) => {
            idp.post_form(
                "/api/oauth/revoke",
                &[("token", token)],
                Some((as_client, secret)),
            )
            .await
        }
        None => {
            idp.post_form(
                "/api/oauth/revoke",
                &[("token", token), ("client_id", as_client)],
                None,
            )
            .await
        }
    }
}

#[tokio::test]
#[test_log::test]
async fn userinfo_refuses_what_is_not_a_user_access_token() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let (_, tokens) = confidential_tokens(&mut idp, "openid email").await;
    let access = tokens.access_token.revealed().to_owned();
    let refresh = tokens.refresh_token.as_ref().unwrap().revealed().to_owned();
    assert_eq!(userinfo_status(&idp, &access).await, StatusCode::OK);

    let anonymous = idp.get("/api/oauth/userinfo", None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    let challenge = anonymous
        .headers
        .get(header::WWW_AUTHENTICATE)
        .expect("a challenge");
    assert!(challenge.to_str().unwrap().contains("Bearer"));

    let mut flipped = access.clone();
    let last = flipped.pop().unwrap();
    flipped.push(if last == 'A' { 'B' } else { 'A' });

    let mut findings = Findings::default();
    for (what, token) in [
        ("garbage", "not.a.token".to_owned()),
        ("a refresh token", refresh),
        ("an access token with a damaged signature", flipped),
    ] {
        let status = userinfo_status(&idp, &token).await;
        findings.check(status == StatusCode::UNAUTHORIZED, || {
            format!("{what} as a bearer gave {status}")
        });
    }
    findings.assert_none();
}

#[tokio::test]
#[test_log::test]
async fn userinfo_needs_the_openid_scope() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let (_, tokens) = confidential_tokens(&mut idp, "email").await;
    assert_eq!(
        userinfo_status(&idp, tokens.access_token.revealed()).await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
#[test_log::test]
async fn userinfo_only_reveals_what_was_consented_to() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let (_, tokens) = confidential_tokens(&mut idp, "openid").await;

    let response = idp
        .get("/api/oauth/userinfo", Some(tokens.access_token.revealed()))
        .await;
    assert_eq!(response.status, StatusCode::OK);
    let info = json(&response);
    assert!(info["sub"].is_string());
    assert!(
        info.get("email").is_none_or(Value::is_null),
        "email without the scope: {info}"
    );
    assert!(
        info.get("email_verified").is_none_or(Value::is_null),
        "email_verified without the scope: {info}"
    );
}

#[tokio::test]
#[test_log::test]
async fn a_revoked_access_token_stops_working() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let (_, tokens) = confidential_tokens(&mut idp, "openid").await;
    let access = tokens.access_token.revealed().to_owned();

    assert_eq!(userinfo_status(&idp, &access).await, StatusCode::OK);
    assert_eq!(introspect(&idp, &access).await["active"], true);

    let response = revoke(&idp, &access, CLIENT, Some(idp.client_secret(CLIENT))).await;
    assert_eq!(response.status, StatusCode::OK);

    assert_eq!(
        userinfo_status(&idp, &access).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(introspect(&idp, &access).await["active"], false);
}

#[tokio::test]
#[test_log::test]
async fn a_revoked_refresh_token_cannot_refresh() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let (provider, tokens) = confidential_tokens(&mut idp, "openid").await;
    let refresh = tokens.refresh_token.clone().unwrap();

    let response = revoke(
        &idp,
        refresh.revealed(),
        CLIENT,
        Some(idp.client_secret(CLIENT)),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK);

    let error = provider
        .endpoint()
        .exchange(RefreshRequest::new(refresh.revealed().to_owned().into()))
        .await
        .expect_err("refreshed with a revoked token");
    assert_eq!(error_code(&error), &OAuthErrorCode::InvalidGrant);
}

#[tokio::test]
#[test_log::test]
async fn revocation_needs_client_authentication() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let (_, tokens) = confidential_tokens(&mut idp, "openid").await;
    let access = tokens.access_token.revealed().to_owned();

    let response = revoke(&idp, &access, CLIENT, Some("not-the-secret")).await;
    assert!(response.status.is_client_error(), "{}", response.status);
    assert_eq!(
        userinfo_status(&idp, &access).await,
        StatusCode::OK,
        "revoked anyway"
    );
}

/// RFC 7009 section 2.1: the server verifies that the token was issued to the client making
/// the request.
#[tokio::test]
#[test_log::test]
async fn a_client_cannot_revoke_another_clients_token() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let (_, tokens) = confidential_tokens(&mut idp, "openid").await;
    let access = tokens.access_token.revealed().to_owned();

    // The public client needs no secret, so it can authenticate as itself.
    let response = revoke(&idp, &access, Idp::PUBLIC.client_id, None).await;
    println!("revoke as another client: {}", response.status);
    assert_eq!(
        userinfo_status(&idp, &access).await,
        StatusCode::OK,
        "another client revoked the token"
    );
}

#[tokio::test]
#[test_log::test]
async fn custom_scopes_pass_through_without_granting_anything_more() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let (_, tokens) = confidential_tokens(&mut idp, "reports:read").await;

    let granted = tokens
        .scope
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_default();
    assert_eq!(granted, "reports:read", "scope was added or dropped");
    assert!(
        tokens.id_token.is_none(),
        "an ID token without the openid scope"
    );
    assert_eq!(
        userinfo_status(&idp, tokens.access_token.revealed()).await,
        StatusCode::FORBIDDEN,
        "an unrelated scope opened userinfo"
    );
}

#[tokio::test]
#[test_log::test]
async fn refreshing_cannot_widen_the_scope() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let (provider, tokens) = confidential_tokens(&mut idp, "openid").await;

    let mut request =
        RefreshRequest::new(tokens.refresh_token.unwrap().revealed().to_owned().into());
    request.scope = Some("openid email admin".parse().unwrap());

    // Refusing outright is fine too; what can't happen is a wider token.
    if let Ok(response) = provider.endpoint().exchange(request).await {
        let granted = response
            .scope
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        for widened in ["email", "admin"] {
            assert!(
                !granted.split_whitespace().any(|s| s == widened),
                "refresh granted {widened}: {granted:?}"
            );
        }
        let userinfo = idp
            .get(
                "/api/oauth/userinfo",
                Some(response.access_token.revealed()),
            )
            .await;
        assert!(
            json(&userinfo).get("email").is_none_or(Value::is_null),
            "email leaked"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// 5. Requests the server doesn't support.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
#[test_log::test]
async fn other_response_types_issue_nothing() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let provider = idp.provider(Idp::PUBLIC.client_id).await;
    let (url, _) = idp.begin(&provider, "openid");

    let mut findings = Findings::default();
    for response_type in ["token", "id_token", "code token"] {
        let visit = idp
            .consent(&with_param(&url, "response_type", response_type), "allow")
            .await;
        findings.check(
            visit.redirect_param("code").is_none()
                && visit.redirect_param("access_token").is_none(),
            || format!("response_type={response_type} issued something"),
        );
        findings.check(
            visit.response.status.is_client_error() || visit.redirect_param("error").is_some(),
            || {
                format!(
                    "response_type={response_type} was not refused ({})",
                    visit.response.status
                )
            },
        );
    }
    findings.assert_none();
}

/// Discovery says which PKCE methods work. Each must behave as advertised.
#[tokio::test]
#[test_log::test]
async fn pkce_methods_behave_as_advertised() {
    let mut idp = Idp::new(TestApp::builder()).await;
    let metadata = idp.metadata().await;
    let provider = idp.provider(Idp::PUBLIC.client_id).await;

    let mut findings = Findings::default();
    for method in [PkceMethod::S256, PkceMethod::Plain] {
        let advertised = metadata
            .code_challenge_methods_supported
            .iter()
            .any(|m| m == method.as_str());

        let (url, pending) = oath::AuthorizationUrl::new(provider.endpoint())
            .scopes("openid".parse().unwrap())
            .pkce_method(method.clone())
            .begin()
            .unwrap();
        let visit = idp.consent(&url, "allow").await;

        let outcome = match visit.redirect_param("code") {
            Some(code) => {
                let state = visit.redirect_param("state").unwrap();
                pending
                    .complete(provider.endpoint(), &state, code)
                    .await
                    .map_err(|e| e.to_string())
            }
            None => Err(format!(
                "refused at the authorization endpoint ({})",
                visit.response.status
            )),
        };
        findings.check(outcome.is_ok() == advertised, || {
            format!(
                "{}: advertised={advertised} but the flow gave {:?}",
                method.as_str(),
                outcome.map(|_| "tokens")
            )
        });
    }
    findings.assert_none();
}

#[tokio::test]
#[test_log::test]
async fn the_token_endpoint_refuses_grants_it_does_not_offer() {
    let idp = Idp::new(TestApp::builder()).await;
    let secret = idp.client_secret(CLIENT);

    let mut findings = Findings::default();
    for grant in ["password", "implicit"] {
        let response = idp
            .post_form(
                "/api/oauth/token",
                &[
                    ("grant_type", grant),
                    ("username", Idp::EMAIL),
                    ("password", Idp::PASSWORD),
                ],
                Some((CLIENT, secret)),
            )
            .await;
        findings.check(
            response.status == StatusCode::BAD_REQUEST
                && error_of(&response) == "unsupported_grant_type",
            || format!("{grant}: {} {}", response.status, error_of(&response)),
        );
    }
    findings.assert_none();
}

#[tokio::test]
#[test_log::test]
async fn token_requests_missing_parameters_are_invalid_requests() {
    let idp = Idp::new(TestApp::builder()).await;
    let secret = idp.client_secret(CLIENT);

    let requests: [(&str, &[(&str, &str)]); 5] = [
        ("no grant_type", &[]),
        (
            "no code",
            &[
                ("grant_type", "authorization_code"),
                ("redirect_uri", Idp::CONFIDENTIAL.redirect_uri),
            ],
        ),
        (
            "no redirect_uri",
            &[("grant_type", "authorization_code"), ("code", "abc")],
        ),
        (
            "empty code",
            &[
                ("grant_type", "authorization_code"),
                ("code", ""),
                ("redirect_uri", Idp::CONFIDENTIAL.redirect_uri),
            ],
        ),
        ("no refresh_token", &[("grant_type", "refresh_token")]),
    ];

    let mut findings = Findings::default();
    for (what, fields) in requests {
        let response = idp
            .post_form("/api/oauth/token", fields, Some((CLIENT, secret)))
            .await;
        findings.check(
            response.status == StatusCode::BAD_REQUEST && error_of(&response) == "invalid_request",
            || format!("{what}: {} {}", response.status, error_of(&response)),
        );
    }
    findings.assert_none();
}

// ---------------------------------------------------------------------------------------------
// 6. Expiry. Lifetimes are wall-clock, so these wait out a short TTL.
// ---------------------------------------------------------------------------------------------

const TTL: Duration = Duration::from_secs(2);
const PAST_TTL: Duration = Duration::from_millis(3200);

#[tokio::test]
#[test_log::test]
async fn an_expired_authorization_code_is_an_invalid_grant() {
    let mut idp =
        Idp::new(TestApp::builder().configure(|c| c.oauth.authorization_code_ttl = TTL)).await;
    let provider = idp.provider(CLIENT).await;
    let (code, pending) = fresh_code(&mut idp, &provider).await;

    tokio::time::sleep(PAST_TTL).await;

    let request = AuthorizationCodeRequest::new(code)
        .pkce(pending.verifier.clone())
        .redirect_uri(Idp::CONFIDENTIAL.redirect_uri.parse().unwrap());
    let error = provider
        .endpoint()
        .exchange(request)
        .await
        .expect_err("expired code redeemed");
    assert_eq!(error_code(&error), &OAuthErrorCode::InvalidGrant);
}

#[tokio::test]
#[test_log::test]
async fn an_expired_access_token_is_refused_but_a_refresh_replaces_it() {
    let mut idp = Idp::new(TestApp::builder().configure(|c| c.oauth.access_token_ttl = TTL)).await;
    let (provider, tokens) = confidential_tokens(&mut idp, "openid").await;
    let access = tokens.access_token.revealed().to_owned();
    assert_eq!(userinfo_status(&idp, &access).await, StatusCode::OK);

    tokio::time::sleep(PAST_TTL).await;

    assert_eq!(
        userinfo_status(&idp, &access).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(introspect(&idp, &access).await["active"], false);

    let renewed = provider
        .endpoint()
        .exchange(RefreshRequest::new(
            tokens.refresh_token.unwrap().revealed().to_owned().into(),
        ))
        .await
        .expect("refresh after the access token expired");
    assert_eq!(
        userinfo_status(&idp, renewed.access_token.revealed()).await,
        StatusCode::OK
    );
}

#[tokio::test]
#[test_log::test]
async fn an_expired_refresh_token_is_an_invalid_grant() {
    let mut idp = Idp::new(TestApp::builder().configure(|c| c.oauth.refresh_token_ttl = TTL)).await;
    let (provider, tokens) = confidential_tokens(&mut idp, "openid").await;

    tokio::time::sleep(PAST_TTL).await;

    let error = provider
        .endpoint()
        .exchange(RefreshRequest::new(
            tokens.refresh_token.unwrap().revealed().to_owned().into(),
        ))
        .await
        .expect_err("refreshed with an expired token");
    assert_eq!(error_code(&error), &OAuthErrorCode::InvalidGrant);
}

//! In-process tests which exercise the low-level oath crate against the bastion server.

use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use bastion::testing::TestApp;
use http_body_util::BodyExt as _;
use jaws::Token;
use jaws::key::VerifyJWKSet;
use jaws::token::Unverified;
use oath::grant::{AuthorizationCodeRequest, CallbackError, RefreshRequest};
use oath::{ClientAuthStyle, OAuth2Client, PkceVerifier, RefreshStrategy};
use oath_interop::Idp;
use oath_testing::http::Fixture;
use oath_types::token::{OAuthClaims, OAuthErrorCode, TokenClaims, TokenKind};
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
    let idp = Idp::new(TestApp::builder()).await;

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
            metadata.authorization_endpoint.as_deref(),
            &[StatusCode::SEE_OTHER][..],
        ),
        (
            "token_endpoint",
            Method::POST,
            Some(metadata.token_endpoint.as_str()),
            &[StatusCode::BAD_REQUEST, StatusCode::UNAUTHORIZED],
        ),
        (
            "userinfo_endpoint",
            Method::GET,
            metadata.userinfo_endpoint.as_deref(),
            &[StatusCode::UNAUTHORIZED],
        ),
        (
            "introspection_endpoint",
            Method::POST,
            metadata.introspection_endpoint.as_deref(),
            // An empty form is rejected by the extractor (422), before OAuth error handling.
            &[StatusCode::UNAUTHORIZED],
        ),
        (
            "revocation_endpoint",
            Method::POST,
            metadata.revocation_endpoint.as_deref(),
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
            metadata.registration_endpoint.as_deref(),
            &[StatusCode::UNAUTHORIZED],
        ),
        (
            "jwks_uri",
            Method::GET,
            metadata.jwks_uri.as_deref(),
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
#[ignore = "bastion bug: denying consent redirects to `/` and never tells the client"]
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
#[ignore = "bastion bug: redirect hosts are only validated for public clients"]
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
#[ignore = "bastion bug: an unknown client_id redirects /authorize and /login to each other forever"]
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
#[ignore = "bug: TokenRequest::validate requires client_id in the body, so Basic auth can't exchange a code"]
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
#[ignore = "bastion bug: a spent refresh token is refused with `jwt_error`, not `invalid_grant`"]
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
    let (tokens, _) = idp.authorize(&provider, "openid email").await;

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

    let response = client
        .get("/api/oauth/userinfo")
        .body(Body::empty())
        .send()
        .await
        .unwrap();
    let (_, res, body) = response.into_parts();
    assert_eq!(res.status, StatusCode::OK);

    let bytes = body.collect().await.unwrap().to_bytes();
    let info: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let pretty = serde_json::to_string_pretty(&info).unwrap();

    // UserInfo describes the same subject the ID token was issued for (OIDC Core 5.3.2).
    assert_eq!(
        info["sub"],
        id_claims.sub.as_str(),
        "sub differs from the ID token: {pretty}"
    );
    assert_eq!(info["email"], Idp::EMAIL, "expected 'email': {pretty}");
    assert_eq!(
        info["email_verified"].as_bool(),
        Some(true),
        "expected 'email_verified': {pretty}"
    );
}

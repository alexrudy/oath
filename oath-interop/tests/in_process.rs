//! In-process tests which exercise the low-level oath crate against the bastion server.

use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use bastion::testing::TestApp;
use http_body_util::BodyExt as _;
use jaws::Token;
use jaws::key::VerifyJWKSet;
use jaws::token::Unverified;
use oath::server::{Provider, ProviderId};
use oath::{AuthorizationUrl, ClientAuthStyle, OAuth2Client, RefreshStrategy, TokenEndpoint};
use oath_interop::Idp;
use oath_testing::http::{Fixture, Form};
use oath_types::token::{OAuthClaims, TokenClaims, TokenKind};
use uuid::Uuid;

async fn get_metadata(idp: &Idp) -> Result<oath::discovery::ProviderMetadata, oath::Error> {
    let url = format!("{}/.well-known/openid-configuration", idp.origin()).parse()?;
    oath::discovery::fetch_with_transport(url, idp.transport()).await
}

#[tokio::test]
#[test_log::test]
async fn discovery() {
    let idp: Idp = Idp::new(TestApp::builder()).await;

    let metadata = get_metadata(&idp)
        .await
        .expect("invalid provider metadata returned");

    assert_eq!(metadata.issuer, idp.issuer());

    // Oath can consume the document.
    let endpoint = oath::endpoint::TokenEndpoint::builder()
        .client_id(Idp::PUBLIC_CLIENT_ID)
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
    let idp: Idp = Idp::new(TestApp::builder()).await;

    let mut transport = idp.transport();

    let wks = oath_jwks::resolve_keys(&mut transport, &idp.issuer(), &idp.issuer(), None)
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
    let mut idp: Idp = Idp::new(TestApp::builder()).await;
    let metadata = get_metadata(&idp)
        .await
        .expect("invalid provider metadata returned");

    let wks = oath_jwks::fetch_keys(&mut idp.transport(), metadata.jwks_uri.as_deref().unwrap())
        .await
        .expect("failed to fetch jwks");

    let endpoint = TokenEndpoint::builder()
        .transport(idp.transport())
        .client_id(Idp::CONFIDENTIAL_CLIENT_ID)
        .client_secret(
            idp.app
                .client_secret(Idp::CONFIDENTIAL_CLIENT_ID)
                .map(|s| s.to_owned())
                .expect("secret missing for confidential client"),
        )
        .redirect_uri("https://idp.confidential.test/redirect".parse().unwrap())
        .keys(wks)
        .from_metadata(&metadata)
        .unwrap()
        .build()
        .unwrap();

    let id = ProviderId::new("bastion").unwrap();
    let provder = Provider::new(id.clone(), endpoint);

    let (url, pending) = AuthorizationUrl::new(provder.endpoint())
        .scopes("openid email".parse().unwrap())
        .begin()
        .unwrap();
    let visit = idp
        .browser
        .get(&url.to_string())
        .await
        .expect("visit the login page");
    assert_eq!(visit.response.status, StatusCode::OK);
    assert_eq!(visit.url.path(), "/login");

    let return_to = visit
        .response
        .headers
        .get("x-return-to")
        .and_then(|h| h.to_str().ok())
        .unwrap();

    // Login -> Consent Page
    let visit = idp
        .browser
        .post_form(
            &visit.url,
            &[
                ("email", Idp::EMAIL),
                ("password", Idp::PASSWORD),
                ("via", "password"),
                ("csrf", &idp.app.csrf()),
                ("returnTo", return_to),
            ],
        )
        .await
        .expect("login");

    assert_eq!(visit.response.status, StatusCode::OK);
    assert_eq!(visit.url.path(), "/authorize");
    let params = Form::from(visit.url.clone());

    let csrf = idp.app.csrf();
    let mut fields = vec![("csrf", csrf.as_str()), ("action", "allow")];
    fields.extend(params.iter());

    // Authorize -> Redirect to oath
    let visit = idp
        .browser
        .post_form_until(visit.url, &fields, |target| {
            target.host() != Some("idp.test")
        })
        .await
        .unwrap();
    assert!(
        visit.response.status.is_redirection(),
        "{} after authorize",
        visit.response.status
    );

    let nonce = pending.nonce.clone();
    let tokens = pending
        .complete(
            provder.endpoint(),
            &visit
                .redirect_param("state")
                .expect("state missing from redirect"),
            visit
                .redirect_param("code")
                .expect("code missing from redirect"),
        )
        .await
        .unwrap();

    let claims = tokens.id_token.as_deref().expect("id_token missing");
    let token = provder
        .validate_id_token(claims, nonce.as_ref(), Duration::from_mins(1))
        .unwrap();

    assert_eq!(token.email.as_deref(), Some(Idp::EMAIL));
}

#[tokio::test]
#[test_log::test]
async fn authorize_public_client() {
    let mut idp: Idp = Idp::new(TestApp::builder()).await;

    let metadata = get_metadata(&idp)
        .await
        .expect("invalid provider metadata returned");

    let wks = oath_jwks::fetch_keys(&mut idp.transport(), metadata.jwks_uri.as_deref().unwrap())
        .await
        .expect("failed to fetch jwks");

    let endpoint = TokenEndpoint::builder()
        .transport(idp.transport())
        .client_id(Idp::PUBLIC_CLIENT_ID)
        .redirect_uri("https://idp.public.test/redirect".parse().unwrap())
        .keys(wks)
        .from_metadata(&metadata)
        .unwrap()
        .build()
        .unwrap();

    let id = ProviderId::new("bastion").unwrap();
    let provder = Provider::new(id.clone(), endpoint);

    let (url, pending) = AuthorizationUrl::new(provder.endpoint())
        .scopes("openid email".parse().unwrap())
        .begin()
        .unwrap();
    let visit = idp
        .browser
        .get(&url.to_string())
        .await
        .expect("visit the login page");
    assert_eq!(visit.response.status, StatusCode::OK);
    assert_eq!(visit.url.path(), "/login");

    let return_to = visit
        .response
        .headers
        .get("x-return-to")
        .and_then(|h| h.to_str().ok())
        .unwrap();

    // Login -> Consent Page
    let visit = idp
        .browser
        .post_form(
            &visit.url,
            &[
                ("email", Idp::EMAIL),
                ("password", Idp::PASSWORD),
                ("via", "password"),
                ("csrf", &idp.app.csrf()),
                ("returnTo", return_to),
            ],
        )
        .await
        .expect("login");

    assert_eq!(visit.response.status, StatusCode::OK);
    assert_eq!(visit.url.path(), "/authorize");
    let params = Form::from(visit.url.clone());

    let csrf = idp.app.csrf();
    let mut fields = vec![("csrf", csrf.as_str()), ("action", "allow")];
    fields.extend(params.iter());

    // Authorize -> Redirect to oath
    let visit = idp
        .browser
        .post_form_until(visit.url, &fields, |target| {
            target.host() != Some("idp.test")
        })
        .await
        .unwrap();
    assert!(
        visit.response.status.is_redirection(),
        "{} after authorize",
        visit.response.status
    );

    let nonce = pending.nonce.clone();
    let tokens = pending
        .complete(
            provder.endpoint(),
            &visit
                .redirect_param("state")
                .expect("state missing from redirect"),
            visit
                .redirect_param("code")
                .expect("code missing from redirect"),
        )
        .await
        .unwrap();

    let claims = tokens.id_token.as_deref().expect("id_token missing");
    let token = provder
        .validate_id_token(claims, nonce.as_ref(), Duration::from_mins(1))
        .unwrap();

    assert_eq!(token.email.as_deref(), Some(Idp::EMAIL));
}

#[tokio::test]
#[test_log::test]
async fn client_auth_styles() {
    let idp: Idp = Idp::new(TestApp::builder()).await;

    let metadata = get_metadata(&idp)
        .await
        .expect("invalid provider metadata returned");

    let wks = oath_jwks::fetch_keys(&mut idp.transport(), metadata.jwks_uri.as_deref().unwrap())
        .await
        .expect("failed to fetch jwks");

    for auth_style in [
        ClientAuthStyle::RequestBody,
        ClientAuthStyle::BasicAuthHeader,
    ] {
        let endpoint = TokenEndpoint::builder()
            .transport(idp.transport())
            .client_id(Idp::CONFIDENTIAL_CLIENT_ID)
            .client_secret(
                idp.app
                    .client_secret(Idp::CONFIDENTIAL_CLIENT_ID)
                    .map(|s| s.to_owned())
                    .expect("secret missing for confidential client"),
            )
            .redirect_uri("https://idp.confidential.test/redirect".parse().unwrap())
            .keys(wks.clone())
            .auth_style(auth_style)
            .from_metadata(&metadata)
            .unwrap()
            .build()
            .unwrap();

        let id = ProviderId::new("bastion").unwrap();
        let provider = Provider::new(id.clone(), endpoint);
        let info = provider
            .endpoint()
            .introspect_token("not.a.real-token")
            .await
            .unwrap();
        assert!(!info.active);
    }
}

#[tokio::test]
#[test_log::test]
async fn refresh() {
    let mut idp: Idp = Idp::new(TestApp::builder()).await;
    let metadata = get_metadata(&idp)
        .await
        .expect("invalid provider metadata returned");
    let wks = oath_jwks::fetch_keys(&mut idp.transport(), metadata.jwks_uri.as_deref().unwrap())
        .await
        .expect("failed to fetch jwks");

    let endpoint = TokenEndpoint::builder()
        .transport(idp.transport())
        .client_id(Idp::CONFIDENTIAL_CLIENT_ID)
        .client_secret(
            idp.app
                .client_secret(Idp::CONFIDENTIAL_CLIENT_ID)
                .map(|s| s.to_owned())
                .expect("secret missing for confidential client"),
        )
        .redirect_uri("https://idp.confidential.test/redirect".parse().unwrap())
        .keys(wks)
        .from_metadata(&metadata)
        .unwrap()
        .build()
        .unwrap();
    let id = ProviderId::new("bastion").unwrap();
    let provder = Provider::new(id.clone(), endpoint);

    idp.browser_login(None::<http::Uri>).await;
    let (url, pending) = AuthorizationUrl::new(provder.endpoint())
        .scopes("openid email".parse().unwrap())
        .begin()
        .unwrap();
    let visit = idp
        .browser
        .get(&url.to_string())
        .await
        .expect("visit the authorize page");
    assert_eq!(visit.response.status, StatusCode::OK);
    assert_eq!(visit.url.path(), "/authorize");
    let params = Form::from(visit.url.clone());

    let csrf = idp.app.csrf();
    let mut fields = vec![("csrf", csrf.as_str()), ("action", "allow")];
    fields.extend(params.iter());

    // Authorize -> Redirect to oath
    let visit = idp
        .browser
        .post_form_until(visit.url, &fields, |target| {
            target.host() != Some("idp.test")
        })
        .await
        .unwrap();
    assert!(
        visit.response.status.is_redirection(),
        "{} after authorize",
        visit.response.status
    );

    let tokens = pending
        .complete(
            provder.endpoint(),
            &visit
                .redirect_param("state")
                .expect("state missing from redirect"),
            visit
                .redirect_param("code")
                .expect("code missing from redirect"),
        )
        .await
        .unwrap();

    let (auth, strategy) = RefreshStrategy::from_token_set(tokens.clone()).unwrap();

    let client = OAuth2Client::new(
        provder.endpoint().clone(),
        api_client::ApiClient::new_with_inner_service(
            "https://idp.test/".parse().unwrap(),
            auth,
            idp.transport(),
        ),
        strategy,
    );

    let info = client
        .get("/api/account/@me/info")
        .body(Body::empty())
        .send()
        .await
        .unwrap();

    let (_, res, _) = info.into_parts();
    assert_eq!(res.status, StatusCode::OK);

    client.refresh().await.unwrap();

    let info = client
        .get("/api/account/@me/info")
        .body(Body::empty())
        .send()
        .await
        .unwrap();
    let (_, res, _) = info.into_parts();
    assert_eq!(res.status, StatusCode::OK);

    // Using an old token after refresh should fail.
    let (auth, strategy) = RefreshStrategy::from_token_set(tokens.clone()).unwrap();
    let client = OAuth2Client::new(
        provder.endpoint().clone(),
        api_client::ApiClient::new_with_inner_service(
            "https://idp.test/".parse().unwrap(),
            auth,
            idp.transport(),
        ),
        strategy,
    );
    let info = client
        .get("/api/account/@me/info")
        .body(Body::empty())
        .send()
        .await
        .unwrap();
    let (_, res, _) = info.into_parts();
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);

    assert!(
        client.refresh().await.is_err(),
        "Refresh with revoked token"
    );
}

#[tokio::test]
#[test_log::test]
async fn userinfo() {
    let mut idp: Idp = Idp::new(TestApp::builder()).await;
    let metadata = get_metadata(&idp)
        .await
        .expect("invalid provider metadata returned");
    let wks = oath_jwks::fetch_keys(&mut idp.transport(), metadata.jwks_uri.as_deref().unwrap())
        .await
        .expect("failed to fetch jwks");

    let endpoint = TokenEndpoint::builder()
        .transport(idp.transport())
        .client_id(Idp::CONFIDENTIAL_CLIENT_ID)
        .client_secret(
            idp.app
                .client_secret(Idp::CONFIDENTIAL_CLIENT_ID)
                .map(|s| s.to_owned())
                .expect("secret missing for confidential client"),
        )
        .redirect_uri("https://idp.confidential.test/redirect".parse().unwrap())
        .keys(wks)
        .from_metadata(&metadata)
        .unwrap()
        .build()
        .unwrap();
    let id = ProviderId::new("bastion").unwrap();
    let provider = Provider::new(id.clone(), endpoint);

    idp.browser_login(None::<http::Uri>).await;
    let (url, pending) = AuthorizationUrl::new(provider.endpoint())
        .scopes("openid email".parse().unwrap())
        .begin()
        .unwrap();
    let visit = idp
        .browser
        .get(&url.to_string())
        .await
        .expect("visit the authorize page");
    assert_eq!(visit.response.status, StatusCode::OK);
    assert_eq!(visit.url.path(), "/authorize");
    let params = Form::from(visit.url.clone());

    let csrf = idp.app.csrf();
    let mut fields = vec![("csrf", csrf.as_str()), ("action", "allow")];
    fields.extend(params.iter());

    // Authorize -> Redirect to oath
    let visit = idp
        .browser
        .post_form_until(visit.url, &fields, |target| {
            target.host() != Some("idp.test")
        })
        .await
        .unwrap();
    assert!(
        visit.response.status.is_redirection(),
        "{} after authorize",
        visit.response.status
    );
    let tokens = pending
        .complete(
            provider.endpoint(),
            &visit
                .redirect_param("state")
                .expect("state missing from redirect"),
            visit
                .redirect_param("code")
                .expect("code missing from redirect"),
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

    let response = client
        .get("/api/oauth/userinfo")
        .body(Body::empty())
        .send()
        .await
        .unwrap();

    let (_, res, body) = response.into_parts();
    assert_eq!(res.status, StatusCode::OK);

    // Validated ID Claims in UserInfo
    let bytes = body.collect().await.unwrap().to_bytes();
    let response: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let pretty = serde_json::to_string_pretty(&response).unwrap();

    assert!(response["sub"].is_string(), "expected 'sub': {pretty}");
    assert_eq!(
        response["email"],
        Idp::EMAIL,
        "expected 'email': {}",
        pretty
    );
    assert_eq!(
        response["email_verified"].as_bool(),
        Some(true),
        "expected 'email_verified': {}",
        pretty
    );
}

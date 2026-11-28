//! In-process tests which exercise the low-level oath crate against the bastion server.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use bastion::testing::TestApp;
use jaws::Token;
use jaws::key::VerifyJWKSet;
use jaws::token::Unverified;
use oath_interop::Idp;
use oath_testing::http::Fixture;
use oath_types::token::{OAuthClaims, TokenClaims, TokenKind};
use uuid::Uuid;

#[tokio::test]
#[test_log::test]
async fn discovery() {
    let idp: Idp = Idp::new(TestApp::builder()).await;

    let transport = idp.transport();

    let url = format!("{}/.well-known/openid-configuration", idp.origin())
        .parse()
        .unwrap();
    let metadata = oath::discovery::fetch_with_transport(url, transport)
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

    let url = format!("{}/.well-known/openid-configuration", idp.origin())
        .parse()
        .unwrap();
    let metadata = oath::discovery::fetch_with_transport(url, transport.clone())
        .await
        .expect("invalid provider metadata returned");

    assert_eq!(metadata.issuer, idp.issuer());

    let uri = metadata
        .jwks_uri
        .as_deref()
        .expect("jwks_uri is not advertised")
        .parse()
        .expect("jwks_uri is not a valid Uri");
    let keys = oath_jwks::fetch_keys(&mut transport, &uri)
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
                scope: None,
                token_type: TokenKind::AccessToken,
            },
        )
        .unwrap();

    let token: Token<TokenClaims<OAuthClaims>, Unverified<()>> = signed.parse().expect("valid JWT");
    let token = keys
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

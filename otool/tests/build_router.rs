//! `build_router` + `router_with_chooser` against explicit (non-discovery)
//! provider endpoints.

use axum::Router;
use http::StatusCode;
use oath_testing::http::Fixture;
use oath_testing::jwt::serve_jwks;
use otool::config::{OAuth2RouterConfig, OAuthProviderConfig, ProvidersConfig, SessionsConfig};
use otool::state::AppState;
use otool::{build_router, router_with_chooser};

/// A provider with explicit endpoints, and `jwks_uri` if it has one.
fn explicit(name: &str, jwks_uri: Option<String>) -> OAuthProviderConfig {
    let mut endpoints = serde_json::json!({
        "auth_uri": format!("https://{name}.example.com/authorize"),
        "token_uri": format!("https://{name}.example.com/token"),
    });
    if let Some(jwks_uri) = jwks_uri {
        endpoints["jwks_uri"] = jwks_uri.into();
    }
    serde_json::from_value(serde_json::json!({
        "provider_name": name,
        "client_id": format!("{name}-client"),
        "external_origin": "https://gw.example.com",
        "endpoints": endpoints,
    }))
    .unwrap()
}

async fn provider(name: &str) -> OAuthProviderConfig {
    explicit(name, Some(serve_jwks().await))
}

/// Explicit endpoints with no `jwks_uri`: there are no keys to check ID tokens with.
fn keyless(name: &str) -> OAuthProviderConfig {
    explicit(name, None)
}

fn redirect_uri(location: &str) -> String {
    let form = oath_testing::http::Form::parse_uri(location);
    form.get("redirect_uri").unwrap_or_default().to_string()
}

async fn app(providers: ProvidersConfig) -> Router {
    let state = AppState::new(
        OAuth2RouterConfig::default(),
        providers,
        SessionsConfig::default(),
    )
    .await
    .unwrap();
    router_with_chooser(build_router(&state).await.unwrap())
}

async fn multi() -> ProvidersConfig {
    let mut providers = ProvidersConfig::default();
    providers
        .providers
        .insert("google".parse().unwrap(), provider("google").await);
    providers
        .providers
        .insert("okta".parse().unwrap(), provider("okta").await);
    providers
}

#[tokio::test]
async fn multiple_providers_without_default_get_a_chooser() {
    let router = Fixture(app(multi().await).await);

    // The destination moves from the URL into a cookie.
    let resp = router.get("/auth/login?return_to=L2FwcA").await.unwrap();
    assert!(resp.status.is_redirection());
    assert_eq!(resp.location(), Some("/auth/login"));
    let set_cookie = resp.headers[http::header::SET_COOKIE].to_str().unwrap();
    assert!(
        set_cookie.starts_with("otool-return-to=L2FwcA"),
        "{set_cookie}"
    );

    let request = http::Request::builder()
        .uri("/auth/login")
        .header(http::header::COOKIE, "otool-return-to=L2FwcA")
        .body(axum::body::Body::empty())
        .unwrap();
    let resp = router.send(request).await.unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    assert!(
        resp.body_as_str()
            .contains(r#"href="/auth/google/login?return_to=L2FwcA""#),
        "{}",
        resp.body_as_str()
    );
    assert!(
        resp.body_as_str()
            .contains(r#"href="/auth/okta/login?return_to=L2FwcA""#),
        "{}",
        resp.body_as_str()
    );

    let resp = router.get("/auth/okta/login").await.unwrap();
    assert!(resp.status.is_redirection());
    let location = resp.location().unwrap();
    assert!(location.starts_with("https://okta.example.com/authorize?"));
    assert_eq!(
        redirect_uri(location),
        "https://gw.example.com/auth/okta/callback"
    );
}

#[tokio::test]
async fn default_provider_serves_login() {
    let mut providers = multi().await;
    providers.default_provider = Some("google".parse().unwrap());
    let router = Fixture(app(providers).await);

    let resp = router.get("/auth/login").await.unwrap();
    assert!(resp.status.is_redirection());
    assert!(
        resp.location()
            .unwrap()
            .starts_with("https://google.example.com/authorize?")
    );
}

#[tokio::test]
async fn legacy_provider_keeps_root_callback() {
    let mut providers = multi().await;
    providers.provider = Some(provider("bastion").await);
    let router = Fixture(app(providers).await);

    let resp = router.get("/auth/login").await.unwrap();
    assert!(resp.status.is_redirection());
    let location = resp.location().unwrap();
    assert!(location.starts_with("https://bastion.example.com/authorize?"));
    assert_eq!(
        redirect_uri(location),
        "https://gw.example.com/auth/callback"
    );

    let resp = router.get("/auth/google/login").await.unwrap();
    assert_eq!(
        redirect_uri(resp.location().unwrap()),
        "https://gw.example.com/auth/google/callback"
    );
}

/// A discovery-configured provider whose issuer refuses connections.
fn unreachable(name: &str) -> OAuthProviderConfig {
    serde_json::from_value(serde_json::json!({
        "provider_name": name,
        "client_id": format!("{name}-client"),
        "external_origin": "https://gw.example.com",
        "endpoints": { "issuer": "http://127.0.0.1:1" },
    }))
    .unwrap()
}

#[tokio::test]
async fn unavailable_default_provider_falls_back() {
    let mut providers = ProvidersConfig::default();
    providers
        .providers
        .insert("down".parse().unwrap(), unreachable("down"));
    providers
        .providers
        .insert("okta".parse().unwrap(), provider("okta").await);
    providers.default_provider = Some("down".parse().unwrap());
    let router = Fixture(app(providers).await);

    // `okta` is the only provider left, so it serves /auth/login.
    let resp = router.get("/auth/login").await.unwrap();
    assert!(
        resp.status.is_redirection(),
        "{status}",
        status = resp.status
    );
    assert!(
        resp.location()
            .unwrap()
            .starts_with("https://okta.example.com/authorize?")
    );
    let resp = router.get("/auth/down/login").await.unwrap();
    assert_eq!(resp.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn unavailable_root_provider_leaves_the_others() {
    let mut providers = multi().await;
    providers.provider = Some(unreachable("bastion"));
    let router = Fixture(app(providers).await);

    // Two providers left and no default: the chooser.
    let resp = router.get("/auth/login").await.unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    assert!(
        resp.body_as_str().contains("/auth/google/login"),
        "{body}",
        body = resp.body_as_str()
    );
    assert!(
        !resp.body_as_str().contains("bastion"),
        "{body}",
        body = resp.body_as_str()
    );
}

#[tokio::test]
async fn every_provider_unavailable_is_an_error() {
    let mut providers = ProvidersConfig {
        provider: Some(unreachable("bastion")),
        ..Default::default()
    };
    providers
        .providers
        .insert("down".parse().unwrap(), unreachable("down"));
    let state = AppState::new(
        OAuth2RouterConfig::default(),
        providers,
        SessionsConfig::default(),
    )
    .await
    .unwrap();

    let err = build_router(&state).await.unwrap_err();
    let message = err.to_string();
    assert!(matches!(err, otool::BuildError::NoProviders(ref f) if f.len() == 2));
    assert!(
        message.contains("default") && message.contains("down"),
        "{message}"
    );
}

#[tokio::test]
async fn invalid_config_is_an_error() {
    let state = AppState::new(
        OAuth2RouterConfig::default(),
        ProvidersConfig::default(),
        SessionsConfig::default(),
    )
    .await
    .unwrap();
    assert!(build_router(&state).await.is_err());
}

#[tokio::test]
async fn explicit_endpoints_without_a_jwks_uri_are_no_provider() {
    let mut providers = ProvidersConfig::default();
    providers
        .providers
        .insert("keyless".parse().unwrap(), keyless("keyless"));
    let state = AppState::new(
        OAuth2RouterConfig::default(),
        providers,
        SessionsConfig::default(),
    )
    .await
    .unwrap();

    let err = build_router(&state).await.unwrap_err();
    assert!(matches!(err, otool::BuildError::NoProviders(ref f) if f.len() == 1));
    assert!(err.to_string().contains("jwks_uri"), "{err}");
}

#[tokio::test]
async fn a_provider_without_keys_is_skipped_and_the_others_work() {
    let mut providers = ProvidersConfig::default();
    providers
        .providers
        .insert("keyless".parse().unwrap(), keyless("keyless"));
    providers
        .providers
        .insert("okta".parse().unwrap(), provider("okta").await);
    let router = Fixture(app(providers).await);

    let resp = router.get("/auth/keyless/login").await.unwrap();
    assert_eq!(resp.status, StatusCode::NOT_FOUND);

    let resp = router.get("/auth/okta/login").await.unwrap();
    assert!(resp.status.is_redirection());
    assert!(
        resp.location()
            .unwrap()
            .starts_with("https://okta.example.com/authorize?")
    );
}

#[tokio::test]
async fn discovery_without_a_jwks_uri_is_refused() {
    // A discovery document which names the endpoints, but no keys.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let metadata = serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
    });
    let discovery = Router::new().route(
        "/.well-known/openid-configuration",
        axum::routing::get(async move || axum::Json(metadata)),
    );
    tokio::spawn(async move { axum::serve(listener, discovery).await.unwrap() });

    let mut providers = ProvidersConfig::default();
    providers.providers.insert(
        "discovered".parse().unwrap(),
        serde_json::from_value(serde_json::json!({
            "provider_name": "Discovered",
            "client_id": "discovered-client",
            "external_origin": "https://gw.example.com",
            "endpoints": { "issuer": issuer },
        }))
        .unwrap(),
    );
    let state = AppState::new(
        OAuth2RouterConfig::default(),
        providers,
        SessionsConfig::default(),
    )
    .await
    .unwrap();

    let err = build_router(&state).await.unwrap_err();
    assert!(matches!(err, otool::BuildError::NoProviders(ref f) if f.len() == 1));
    assert!(err.to_string().contains("jwks_uri"), "{err}");
}

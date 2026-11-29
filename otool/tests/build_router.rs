//! `build_router` + `router_with_chooser` against explicit (non-discovery)
//! provider endpoints.

use axum::Router;
use http::StatusCode;
use oath_testing::http::Fixture;
use otool::config::{OAuth2RouterConfig, OAuthProviderConfig, ProvidersConfig, SessionsConfig};
use otool::state::AppState;
use otool::{build_router, router_with_chooser};

fn provider(name: &str) -> OAuthProviderConfig {
    serde_json::from_value(serde_json::json!({
        "provider_name": name,
        "client_id": format!("{name}-client"),
        "external_origin": "https://gw.example.com",
        "endpoints": {
            "auth_uri": format!("https://{name}.example.com/authorize"),
            "token_uri": format!("https://{name}.example.com/token"),
        },
    }))
    .unwrap()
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

fn multi() -> ProvidersConfig {
    let mut providers = ProvidersConfig::default();
    providers
        .providers
        .insert("google".parse().unwrap(), provider("google"));
    providers
        .providers
        .insert("okta".parse().unwrap(), provider("okta"));
    providers
}

#[tokio::test]
async fn multiple_providers_without_default_get_a_chooser() {
    let router = Fixture(app(multi()).await);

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
    let mut providers = multi();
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
    let mut providers = multi();
    providers.provider = Some(provider("bastion"));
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
        .insert("okta".parse().unwrap(), provider("okta"));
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
    let mut providers = multi();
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

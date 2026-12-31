//! End-to-end tests of the proxy: authentication, redirects, forwarding,
//! header handling, upstream failures, and connection upgrades.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use cookie::Cookie;
use http::{Request, StatusCode, Uri, header};
use oath::provider::ProviderEndpoints;
use oath::server::{ProviderId, SessionData, SessionStore as _, UserStore as _};
use oath_testing::bastion::{CLIENT_ID, CLIENT_SECRET, bastion, bastion_with_role};
use oath_testing::http::Fixture;
use oath_testing::upstream::upstream;
use otool::user::UserProfile;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use crate::config::Config;
use crate::state::AppState;

const SESSION_KEY: &str =
    "TEhlfrAGb3U1RoQ2zL8xaFOnHJ/Eg4Uf8ASXCUNi50tYW2nXG2Ud3cR+L7XQSwPkgn4Or1nYtwccNSYFwZubfQ";

async fn config() -> Config {
    let jwks_uri = oath_testing::jwt::serve_jwks().await;
    config::Config::builder()
        .add_source(config::File::from_str(
            &format!(
                r#"
            [oath]
            secure_cookies = false

            [provider]
            client_id = "otunnel"
            provider_name = "Bastion"
            external_origin = "https://tunnel.example.com"
            [provider.endpoints]
            auth_uri = "https://idp.example.com/authorize"
            token_uri = "https://idp.example.com/token"
            jwks_uri = "{jwks_uri}"

            [sessions]
            key = "{SESSION_KEY}"
            "#
            ),
            config::FileFormat::Toml,
        ))
        .build()
        .unwrap()
        .try_deserialize()
        .unwrap()
}

async fn otunnel(upstream: Uri) -> (Fixture<Router>, AppState) {
    otunnel_with(config().await, upstream).await
}

async fn otunnel_with(config: Config, upstream: Uri) -> (Fixture<Router>, AppState) {
    let state = AppState::new(config.clone()).await.unwrap();
    let router = crate::app::build(&state, &config, upstream).await.unwrap();
    (Fixture(router), state)
}

/// A `Cookie` header value for a fresh signed-in session.
async fn session_cookie(state: &AppState) -> String {
    session_cookie_for(state, "alice").await
}

async fn session_cookie_for(state: &AppState, username: &str) -> String {
    let id = state
        .inner
        .sessions_store
        .create(SessionData::Authenticated {
            provider: ProviderId::default(),
            username: username.into(),
        })
        .await
        .unwrap();
    let key = state.inner.cookie_key.clone();
    let name = state.inner.oauth_router.cookies.session.clone();
    let mut jar = cookie::CookieJar::new();
    jar.signed_mut(&key)
        .add(Cookie::new(name.clone(), id.as_str().to_owned()));
    let cookie = jar.get(&name).unwrap();
    format!("{}={}", cookie.name(), cookie.value())
}

#[tokio::test]
async fn unauthenticated_requests_redirect_to_login() {
    let (authority, upstream) = upstream().await;
    let (router, _) = otunnel(authority).await;

    let resp = router.get("/app/page?x=1&y=2").await.unwrap();

    assert!(resp.status.is_redirection(), "{}", resp.status);
    assert_eq!(
        resp.location().unwrap(),
        "/auth/login?return_to=L2FwcC9wYWdlP3g9MSZ5PTI"
    );
    assert!(upstream.requests().is_empty());
}

#[tokio::test]
async fn forged_session_cookie_is_not_trusted() {
    let (authority, upstream) = upstream().await;
    let (router, state) = otunnel(authority).await;

    let name = &state.inner.oauth_router.cookies.session;

    let resp = router
        .send(
            Request::get("/app")
                .header(header::COOKIE, format!("{name}=not-a-signed-session"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert!(resp.status.is_redirection(), "{}", resp.status);
    assert!(upstream.requests().is_empty());
}

#[tokio::test]
async fn signed_in_requests_are_forwarded() {
    let (authority, upstream) = upstream().await;
    let (router, state) = otunnel(authority).await;
    let cookie = session_cookie(&state).await;

    let resp = router
        .send(
            Request::get("/app/page?x=1&y=2")
                .header(header::COOKIE, cookie)
                .header("x-app-header", "kept")
                .header(header::TE, "trailers")
                .header(header::PROXY_AUTHORIZATION, "Basic c2VjcmV0")
                .header(header::CONNECTION, "x-hop")
                .header("x-hop", "this hop only")
                .header("keep-alive", "timeout=5")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.body_as_str(), "upstream ok");

    let seen = upstream.requests();
    assert_eq!(seen.len(), 1);
    let request = &seen[0];
    assert!(
        request.uri.ends_with("/app/page?x=1&y=2"),
        "{}",
        request.uri
    );

    // End-to-end headers pass through; hop-by-hop ones (including the
    // proxy credential) don't.
    assert_eq!(request.headers["x-app-header"], "kept");
    for hop_by_hop in ["te", "proxy-authorization", "x-hop", "keep-alive"] {
        assert!(
            !request.headers.contains_key(hop_by_hop),
            "{hop_by_hop} was forwarded"
        );
    }
    // The client's `Connection: x-hop` is gone; hyper may add its own.
    if let Some(connection) = request.headers.get(header::CONNECTION) {
        assert!(!connection.to_str().unwrap().contains("x-hop"));
    }

    // otunnel identifies itself, and tags the request.
    let via = request.headers[header::VIA].to_str().unwrap();
    assert!(via.contains("otunnel"), "{via}");
    let request_id = request.headers["x-proxy-request-id"].to_str().unwrap();
    assert!(uuid::Uuid::parse_str(request_id).is_ok(), "{request_id}");
}

#[tokio::test]
async fn auth_routes_are_served_locally() {
    let (authority, upstream) = upstream().await;
    let (router, _) = otunnel(authority).await;

    let resp = router
        .send(Request::get("/auth/login").body(Body::empty()).unwrap())
        .await
        .unwrap();

    assert!(resp.status.is_redirection(), "{}", resp.status);
    let location = resp.location().unwrap();
    assert!(
        location.starts_with("https://idp.example.com/authorize?"),
        "{location}"
    );
    assert!(upstream.requests().is_empty());
}

#[tokio::test]
async fn upstream_failure_is_a_500() {
    // Bind and drop a listener to get a port nothing is listening on.
    let closed: Uri = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap()
    };
    let (router, state) = otunnel(closed).await;
    let cookie = session_cookie(&state).await;

    let resp = router
        .send(
            Request::get("/app")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        !resp.body_as_str().contains("127.0.0.1"),
        "error details leaked: {}",
        resp.body_as_str(),
    );
}

/// A raw TCP upstream that answers one upgrade request with `101` and
/// then echoes whatever it receives.
async fn echo_upgrade_upstream() -> Uri {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let authority = format!("http://{}", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_head(&mut stream).await;
        stream
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\n\
                  Connection: Upgrade\r\n\
                  Upgrade: echo\r\n\r\n",
            )
            .await
            .unwrap();
        let mut buf = [0u8; 1024];
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n]).await.unwrap();
        }
    });
    authority
}

/// Read an HTTP message head (through the blank line).
async fn read_head(stream: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
    String::from_utf8(head).unwrap()
}

/// Open an upgraded connection through otunnel, sending `connection` as
/// the `Connection` header, and check bytes are relayed both ways.
async fn upgrade_round_trip(connection: &str) {
    let upstream = echo_upgrade_upstream().await;
    let (router, state) = otunnel(upstream).await;
    let cookie = session_cookie(&state).await;

    // Upgrades need a real connection, so serve otunnel over TCP.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router.0).await.unwrap() });

    tokio::time::timeout(Duration::from_secs(5), async move {
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(
                format!(
                    "GET /socket HTTP/1.1\r\n\
                     Host: {addr}\r\n\
                     Cookie: {cookie}\r\n\
                     Connection: {connection}\r\n\
                     Upgrade: echo\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();

        let head = read_head(&mut client).await;
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");

        client.write_all(b"ping").await.unwrap();
        let mut echoed = [0u8; 4];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping");
    })
    .await
    .expect("upgrade round-trip timed out");
}

#[tokio::test]
async fn connection_upgrades_are_proxied() {
    // As browsers send it.
    upgrade_round_trip("Upgrade").await;
}

#[tokio::test]
async fn connection_upgrades_with_other_connection_options() {
    upgrade_round_trip("keep-alive, upgrade").await;
}

/// Sends the identity in `X-User`, `X-User-Provider` and `X-User-Name`.
async fn config_with_identity() -> Config {
    let mut config = config().await;
    config.proxy.identity_header = Some("X-User".into());
    config.proxy.provider_header = Some("X-User-Provider".into());
    config.proxy.name_header = Some("X-User-Name".into());
    config
}

#[tokio::test]
async fn the_upstream_is_told_who_is_signed_in() {
    let (authority, upstream) = upstream().await;
    let (router, state) = otunnel_with(config_with_identity().await, authority).await;
    let cookie = session_cookie(&state).await;
    let send = async || {
        let request = Request::get("/app")
            .header(header::COOKIE, cookie.clone())
            // Neither forging the headers nor asking for their removal works.
            .header(header::CONNECTION, "x-user, x-user-provider, x-user-name")
            .header("x-user", "mallory")
            .header("x-user", "mallory again")
            .header("x_user", "mallory")
            .header("x-user-provider", "other")
            .header("x-user-name", "Mallory");
        let resp = router
            .send(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::OK);
        upstream.requests().pop().unwrap().headers
    };
    let values = |headers: &http::HeaderMap, name: &str| -> Vec<String> {
        let values = headers.get_all(name).iter();
        values.map(|v| v.to_str().unwrap().to_owned()).collect()
    };

    // The client's name isn't used when there is none to replace it.
    let headers = send().await;
    assert_eq!(values(&headers, "x-user"), ["alice"]);
    assert_eq!(values(&headers, "x-user-provider"), ["default"]);
    assert!(!headers.contains_key("x_user"));
    assert!(!headers.contains_key("x-user-name"));

    let profile = UserProfile {
        display_name: Some("Zoë Smith".into()),
    };
    let users = &state.inner.users_store;
    users
        .put(&ProviderId::default(), "alice", &profile)
        .await
        .unwrap();
    assert_eq!(values(&send().await, "x-user-name"), ["Zo%C3%AB Smith"]);
}

#[tokio::test]
async fn upgrade_requests_carry_the_identity() {
    let (authority, upstream) = upstream().await;
    let (router, state) = otunnel_with(config_with_identity().await, authority).await;
    let cookie = session_cookie(&state).await;

    for (protocol, kept) in [("websocket", true), ("h2c", false)] {
        let request = Request::get("/socket")
            .header(header::COOKIE, cookie.clone())
            .header(header::CONNECTION, "upgrade, x-user")
            .header(header::UPGRADE, protocol)
            .header("x-user", "mallory");
        router
            .send(request.body(Body::empty()).unwrap())
            .await
            .unwrap();

        let headers = upstream.requests().pop().unwrap().headers;
        let sent: Vec<_> = headers.get_all("x-user").iter().collect();
        assert_eq!(sent, ["alice"], "{protocol}");
        assert_eq!(headers.contains_key(header::UPGRADE), kept, "{protocol}");
    }
}

#[tokio::test]
async fn upgrades_are_forwarded_only_when_allowed() {
    let (authority, recorder) = upstream().await;
    let mut config = config().await;
    config.proxy.allow_upgrades = false;
    let (router, state) = otunnel_with(config, authority).await;
    let cookie = session_cookie(&state).await;
    let request = Request::get("/socket")
        .header(header::COOKIE, cookie)
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, "websocket");
    router
        .send(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let headers = recorder.requests().pop().unwrap().headers;
    assert!(!headers.contains_key(header::UPGRADE), "{headers:?}");

    let (authority, recorder) = upstream().await;
    let (router, state) = otunnel(authority).await;
    let cookie = session_cookie(&state).await;
    let request = Request::get("/socket")
        .header(header::COOKIE, cookie)
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, "websocket");
    router
        .send(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let headers = recorder.requests().pop().unwrap().headers;
    assert!(headers.contains_key(header::UPGRADE), "{headers:?}");
}

#[tokio::test]
async fn unusable_identity_headers_stop_startup() {
    for (identity, name, expected) in [
        ("not a name", "X-Name", "identity_header is not a valid"),
        // What an environment variable set to nothing gives.
        ("X-User", "", "name_header is not a valid"),
        ("X-User", "x-user", "same header"),
        ("X-User", "X_User", "same header"),
        ("Content-Length", "X-Name", "identity_header can't be"),
    ] {
        let mut config = config().await;
        config.proxy.identity_header = Some(identity.into());
        config.proxy.name_header = Some(name.into());
        let state = AppState::new(config.clone()).await.unwrap();
        let upstream = Uri::from_static("http://127.0.0.1:1");
        let error = crate::app::build(&state, &config, upstream)
            .await
            .unwrap_err();
        assert!(error.to_string().contains(expected), "{error}");
    }
}

/// Requires `role` of accounts in the Bastion at `issuer`.
async fn config_requiring(role: &str, issuer: &str) -> Config {
    let mut config = config().await;
    config.proxy.required_role = Some(role.to_owned());
    let provider = config.providers.provider.as_mut().unwrap();
    provider.client_id = CLIENT_ID.into();
    provider.client_secret = Some(CLIENT_SECRET.to_owned().into());
    provider.endpoints = ProviderEndpoints::Discover {
        issuer: issuer.parse().unwrap(),
    };
    config
}

#[tokio::test]
async fn a_required_role_is_checked_with_bastion() {
    oath_tls::install_default_provider();
    let (authority, upstream) = upstream().await;
    let account = uuid::Uuid::now_v7().to_string();
    let other = uuid::Uuid::now_v7().to_string();
    let issuer = bastion(&account, "reader").await;

    for (role, username, expected) in [
        ("reader", &account, StatusCode::OK),
        ("admin", &account, StatusCode::FORBIDDEN),
        ("reader", &other, StatusCode::FORBIDDEN),
    ] {
        let config = config_requiring(role, &issuer).await;
        let (router, state) = otunnel_with(config, authority.clone()).await;
        let cookie = session_cookie_for(&state, username).await;
        let before = upstream.requests().len();

        let request = Request::get("/app").header(header::COOKIE, cookie);
        let resp = router
            .send(request.body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(resp.status, expected, "{role} {username}");
        let forwarded = upstream.requests().len() - before;
        assert_eq!(forwarded, usize::from(expected == StatusCode::OK));

        // Someone who is signed out is still sent to sign in.
        let resp = router.get("/app").await.unwrap();
        assert!(resp.status.is_redirection(), "{}", resp.status);
    }
}

#[tokio::test]
async fn a_removed_role_works_until_the_kept_answer_runs_out() {
    oath_tls::install_default_provider();
    let (authority, _upstream) = upstream().await;
    let account = uuid::Uuid::now_v7().to_string();

    for (role_cache, expected) in [
        (Duration::from_secs(60), StatusCode::OK),
        // Nothing is kept for any time.
        (Duration::ZERO, StatusCode::FORBIDDEN),
    ] {
        let role = Arc::new(Mutex::new("reader".to_owned()));
        let issuer = bastion_with_role(&account, role.clone()).await;
        let mut config = config_requiring("reader", &issuer).await;
        config.proxy.role_cache = Some(role_cache);
        let (router, state) = otunnel_with(config, authority.clone()).await;
        let cookie = session_cookie_for(&state, &account).await;
        let status = async || {
            let request = Request::get("/app").header(header::COOKIE, cookie.clone());
            let request = request.body(Body::empty()).unwrap();
            router.send(request).await.unwrap().status
        };

        assert_eq!(status().await, StatusCode::OK);
        role.lock().unwrap().clear();
        assert_eq!(status().await, expected, "{role_cache:?}");
    }
}

#[tokio::test]
async fn nobody_gets_in_when_the_role_cannot_be_checked() {
    oath_tls::install_default_provider();
    let (authority, upstream) = upstream().await;
    let account = uuid::Uuid::now_v7().to_string();
    let mut config = config_requiring("reader", &bastion(&account, "reader").await).await;
    // Bastion refuses to answer a client with the wrong secret.
    config.providers.provider.as_mut().unwrap().client_secret = Some("wrong".to_owned().into());
    let (router, state) = otunnel_with(config, authority).await;
    let cookie = session_cookie_for(&state, &account).await;

    let request = Request::get("/app").header(header::COOKIE, cookie);
    let resp = router
        .send(request.body(Body::empty()).unwrap())
        .await
        .unwrap();

    assert_eq!(resp.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(upstream.requests().is_empty());
}

#[tokio::test]
async fn a_role_which_cannot_be_enforced_stops_startup() {
    oath_tls::install_default_provider();
    // The provider has neither an issuer nor a secret.
    let mut uncheckable = config().await;
    uncheckable.proxy.required_role = Some("reader".into());
    // What an environment variable set to nothing gives.
    let empty = config_requiring("", "https://bastion.example.com").await;

    for (config, expected) in [(uncheckable, "issuer"), (empty, "empty")] {
        let state = AppState::new(config.clone()).await.unwrap();
        let upstream = Uri::from_static("http://127.0.0.1:1");
        let error = crate::app::build(&state, &config, upstream)
            .await
            .unwrap_err();
        assert!(error.to_string().contains(expected), "{error}");
    }
}

//! End-to-end tests of the application served on a real TCP port.

use axum::body::Bytes;
use http_body_util::{BodyExt as _, Empty};
use hyperdriver::client::conn::{Connection, Protocol};
use serde_json::Value;
use tokio::net::TcpStream;

use crate::testing::TestApp;

/// Minimal HTTP/1.1 GET returning the status line's code and the JSON body.
async fn get_json(addr: std::net::SocketAddr, path: &str) -> (http::StatusCode, Value) {
    let stream = TcpStream::connect(addr).await.expect("connect");

    let request = http::Request::get(path)
        .header(http::header::HOST, addr.to_string())
        .header(http::header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .unwrap();

    let mut h1 = hyperdriver::client::conn::protocol::Http1Builder::new();
    let mut conn = h1
        .connect(hyperdriver::stream::tcp::TcpStream::client(stream))
        .await
        .expect("connection error");

    let response = conn.send_request(request).await.expect("request error");

    let (parts, body) = response.into_parts();
    let body = body.collect().await.unwrap().to_bytes();

    (
        parts.status,
        serde_json::from_slice(&body).expect("json body"),
    )
}

#[tokio::test]
async fn discovery_over_the_real_port_reports_the_bound_issuer() {
    let (app, server) = TestApp::builder().serve().await;
    let issuer = format!("http://{}", server.addr);
    assert_eq!(app.state.config.oauth.issuer, issuer);

    let (status, doc) = get_json(server.addr, "/.well-known/openid-configuration").await;
    assert_eq!(status, 200);
    assert_eq!(doc["issuer"], issuer.as_str());
    assert_eq!(doc["authorization_endpoint"], format!("{issuer}/authorize"));
    assert_eq!(doc["token_endpoint"], format!("{issuer}/api/oauth/token"));
    assert_eq!(doc["jwks_uri"], format!("{issuer}/.well-known/jwks.json"));

    // The advertised JWKS location is actually served there.
    let (status, jwks) = get_json(server.addr, "/.well-known/jwks.json").await;
    assert_eq!(status, 200);
    assert_eq!(jwks["keys"][0]["kty"], "RSA");
}

#[tokio::test]
async fn each_served_app_gets_its_own_issuer() {
    let (_a, first) = TestApp::builder().serve().await;
    let (_b, second) = TestApp::builder().serve().await;
    assert_ne!(first.addr, second.addr);

    let (_, doc) = get_json(second.addr, "/.well-known/openid-configuration").await;
    assert_eq!(doc["issuer"], format!("http://{}", second.addr).as_str());
}

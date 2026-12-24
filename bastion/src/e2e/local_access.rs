//! Where the local-access token may be used from, through the router.

use std::time::Duration;

use axum::extract::ConnectInfo;
use http::{HeaderName, header};
use tower::ServiceExt as _;

use crate::listen::Peer;
use crate::testing::TestApp;

const LOOPBACK: Option<&str> = Some("127.0.0.1:5000");
const REMOTE: Option<&str> = Some("203.0.113.5:5000");

/// The status of `GET /api/clients`, with a local token or an administrator's
/// session, from `peer`.
async fn status(app: &TestApp, peer: Option<&str>, credential: (HeaderName, &str)) -> u16 {
    let mut request = http::Request::get("/api/clients")
        .header(credential.0, credential.1)
        .body(axum::body::Body::empty())
        .unwrap();
    if let Some(peer) = peer {
        request
            .extensions_mut()
            .insert(ConnectInfo(Peer::Tcp(peer.parse().unwrap())));
    }
    let response = app.router.clone().oneshot(request).await.unwrap();
    response.status().as_u16()
}

#[tokio::test]
async fn only_the_local_token_is_held_to_this_machine() {
    let app = TestApp::builder()
        .configure(|config| config.bootstrap.require_local = Some(true))
        .account("admin@example.com", "correct-horse", true)
        .build()
        .await;
    let scopes = app.state.config.bootstrap.scopes.clone();
    let (token, _) = crate::bootstrap::mint(
        &app.state.token_manager,
        &app.state.db,
        &scopes,
        Duration::from_secs(600),
    )
    .await
    .unwrap();
    let bearer = format!("Bearer {}", token.revealed());
    let bearer = (header::AUTHORIZATION, bearer.as_str());
    let session = app.login("admin@example.com", "correct-horse").await;
    let session = format!("{}={}", session.name(), session.value());

    assert_eq!(status(&app, LOOPBACK, bearer.clone()).await, 200);
    assert_eq!(status(&app, REMOTE, bearer.clone()).await, 401);
    assert_eq!(status(&app, None, bearer).await, 401);
    assert_eq!(
        status(&app, REMOTE, (header::COOKIE, session.as_str())).await,
        200
    );
}

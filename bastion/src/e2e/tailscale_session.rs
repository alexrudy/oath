//! What a session that signed in with Tailscale may do: see `reference/TAILSCALE.md`.
//!
//! It is the person's own account, and no more. The same account with a standard session
//! is the control in each test.

use axum_extra::extract::PrivateCookieJar;
use axum_extra::extract::cookie::Cookie;
use axum_test::{TestResponse, TestServer};
use http::{StatusCode, header};
use serde_json::json;

use crate::auth::middleware::{COOKIE_NAME, cookie, tailscale_cookie};
use crate::models::Account;
use crate::testing::TestApp;
use jiff::Timestamp;

struct Fixture {
    app: TestApp,
    server: TestServer,
    admin: Account,
}

impl Fixture {
    async fn new() -> Self {
        let app = TestApp::builder().build().await;
        let admin = app
            .seed_account("admin@example.com", "pw-12345678", true)
            .await;
        let server = TestServer::new(app.router.clone()).expect("test server");
        Self { app, server, admin }
    }

    /// The cookie the server would have set.
    fn encrypted(&self, cookie: Cookie<'static>) -> Cookie<'static> {
        use axum::response::IntoResponse as _;

        let jar = PrivateCookieJar::new(self.app.state.cookie_key.clone()).add(cookie);
        let response = jar.into_response();
        let set = response.headers()[header::SET_COOKIE]
            .to_str()
            .expect("ascii");
        let cookie = Cookie::parse(set.to_owned()).expect("a cookie");
        assert_eq!(cookie.name(), COOKIE_NAME);
        cookie
    }

    fn standard(&self) -> Cookie<'static> {
        self.encrypted(cookie(self.admin.id, Timestamp::now(), false))
    }

    fn tailscale(&self) -> Cookie<'static> {
        self.encrypted(tailscale_cookie(self.admin.id, Timestamp::now(), false))
    }

    async fn get(&self, cookie: Cookie<'static>, path: &str) -> TestResponse {
        self.server.get(path).add_cookie(cookie).await
    }
}

#[track_caller]
fn assert_status(response: &TestResponse, status: StatusCode) {
    assert_eq!(response.status_code(), status, "{}", response.text());
}

#[tokio::test]
async fn a_tailscale_session_is_a_person_with_their_own_account() {
    let fx = Fixture::new().await;

    for path in [
        "/api/account/authorizations",
        "/api/account/passkeys",
        "/api/account/@me/info",
    ] {
        assert_status(&fx.get(fx.tailscale(), path).await, StatusCode::OK);
    }
}

#[tokio::test]
async fn a_tailscale_session_does_not_administer_though_the_account_does() {
    let fx = Fixture::new().await;

    assert_status(
        &fx.get(fx.standard(), "/api/accounts").await,
        StatusCode::OK,
    );
    assert_status(
        &fx.get(fx.tailscale(), "/api/accounts").await,
        StatusCode::FORBIDDEN,
    );
    assert_status(&fx.get(fx.standard(), "/accounts").await, StatusCode::OK);
    assert_status(
        &fx.get(fx.tailscale(), "/accounts").await,
        StatusCode::FORBIDDEN,
    );
}

#[tokio::test]
async fn only_a_tailscale_session_is_marked_in_the_navbar() {
    let fx = Fixture::new().await;

    let limited = fx.get(fx.tailscale(), "/account/@me").await.text();
    assert!(
        limited.contains(r#"title="Signed in with Tailscale""#),
        "{limited}"
    );

    let full = fx.get(fx.standard(), "/account/@me").await.text();
    assert!(
        !full.contains(r#"title="Signed in with Tailscale""#),
        "{full}"
    );
}

#[tokio::test]
async fn a_tailscale_session_does_not_create_an_api_token() {
    let fx = Fixture::new().await;
    let body = json!({ "name": "deploy", "scope": "bastion:admin:clients" });

    let response = fx
        .server
        .post("/api/api-tokens")
        .add_cookie(fx.tailscale())
        .json(&body)
        .await;

    assert_status(&response, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_tailscale_session_does_not_change_how_the_account_signs_in() {
    let fx = Fixture::new().await;

    for path in ["/new-passkey", "/set-password"] {
        assert_status(&fx.get(fx.standard(), path).await, StatusCode::OK);
        assert_status(&fx.get(fx.tailscale(), path).await, StatusCode::FORBIDDEN);
    }
}

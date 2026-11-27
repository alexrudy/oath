//! Shared scaffolding for the end-to-end tests.
//!
//! The application itself comes from [`crate::testing::TestApp`]; this wrapper adds an
//! `axum_test::TestServer` over its router, which persists cookies between requests (so a
//! login in one request authenticates the next).

use std::ops::Deref;

use axum_test::{TestResponse, TestServer};
use oath_testing::jwt::KeySet;
use serde::Serialize;

use crate::testing::{TestApp as App, TestAppBuilder};

/// A fully wired Bastion application under test.
///
/// Dereferences to [`crate::testing::TestApp`], so `state`, `csrf`, `seed_account` and
/// `register_client` are available directly.
pub struct TestApp {
    /// The HTTP test client (cookies persist across requests).
    pub server: TestServer,
    app: App,
}

impl Deref for TestApp {
    type Target = App;

    fn deref(&self) -> &App {
        &self.app
    }
}

impl TestApp {
    /// Build a fresh application instance with the default configuration.
    pub async fn spawn() -> Self {
        Self::from_builder(App::builder()).await
    }

    /// As [`TestApp::spawn`], also trusting `issuer` for trusted publishing.
    pub async fn spawn_trusting(issuer: Option<&KeySet>) -> Self {
        let builder = match issuer {
            Some(issuer) => App::builder().trust(issuer.jwks()),
            None => App::builder(),
        };
        Self::from_builder(builder).await
    }

    /// Build from a customized [`TestAppBuilder`].
    pub async fn from_builder(builder: TestAppBuilder) -> Self {
        let app = builder.build().await;
        let mut server = TestServer::new(app.router.clone()).expect("failed to build TestServer");
        // Persist Set-Cookie responses (e.g. the session cookie) onto later requests.
        server.save_cookies();
        Self { server, app }
    }

    /// Perform a password login. The session cookie (on success) is retained for later
    /// requests because the test server persists cookies.
    pub async fn login(&self, email: &str, password: &str) -> TestResponse {
        #[derive(Serialize)]
        struct LoginBody<'a> {
            email: &'a str,
            password: &'a str,
            via: &'a str,
            csrf: &'a str,
        }

        let csrf = self.csrf();
        self.server
            .post("/login")
            .form(&LoginBody {
                email,
                password,
                via: "password",
                csrf: &csrf,
            })
            .await
    }
}

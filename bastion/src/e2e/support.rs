//! Shared scaffolding for the end-to-end tests.
//!
//! The application itself comes from [`crate::testing::TestApp`]; this wrapper adds an
//! `axum_test::TestServer` over its router, which persists cookies between requests (so a
//! login in one request authenticates the next).

use std::ops::Deref;
use std::sync::Mutex;

use axum_test::{TestResponse, TestServer};
use oath_testing::jwt::KeySet;
use serde::Serialize;

use crate::auth::middleware::COOKIE_NAME;

use crate::testing::{TestApp as App, TestAppBuilder};

/// A fully wired Bastion application under test.
///
/// Dereferences to [`crate::testing::TestApp`], so `state`, `csrf`, `seed_account` and
/// `register_client` are available directly.
pub struct TestApp {
    /// The HTTP test client (cookies persist across requests).
    pub server: TestServer,
    app: App,
    /// The CSRF token of the session which [`TestApp::login`] started.
    csrf: Mutex<String>,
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
        // As a browser says where the requests it makes come from.
        server.add_header(http::header::ORIGIN, app.state.config.server.origin.clone());
        Self {
            server,
            app,
            csrf: Mutex::default(),
        }
    }

    /// The CSRF token of the last session started by [`TestApp::login`], or an empty
    /// string, which is what a page has for a visitor without a session.
    pub fn csrf(&self) -> String {
        self.csrf.lock().unwrap().clone()
    }

    /// Forget every cookie, and the session with them: a browser which was never here.
    pub fn become_stranger(&mut self) {
        self.server.clear_cookies();
        self.csrf.get_mut().unwrap().clear();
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
        let response = self
            .server
            .post("/login")
            .form(&LoginBody {
                email,
                password,
                via: "password",
                csrf: &csrf,
            })
            .await;
        if let Some(session) = response.maybe_cookie(COOKIE_NAME) {
            *self.csrf.lock().unwrap() = self.csrf_for(&session);
        }
        response
    }
}

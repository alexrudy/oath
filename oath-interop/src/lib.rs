//! Interoperability tests between `oath` and `bastion`.

use axum::Router;
use http::Uri;
use oath_testing::{browser::TestBrowser, service::AxumService};

/// Represents an identity provider (IdP) that uses `bastion` for authentication.
#[derive(Debug)]
pub struct Idp {
    /// The `bastion` test app instance used for authentication.
    pub app: bastion::testing::TestApp,

    /// The browser used for testing.
    pub browser: TestBrowser,
}

impl Idp {
    /// The email address of the test user.
    pub const EMAIL: &str = "alice@example.com";

    /// The password of the test user.
    pub const PASSWORD: &str = "hunter2";

    /// Whether the test user is an admin.
    pub const ADMIN: bool = false;

    /// The client ID for the public client.
    pub const PUBLIC_CLIENT_ID: &str = "public";

    /// The client ID for the confidential client.
    pub const CONFIDENTIAL_CLIENT_ID: &str = "confidential";

    /// The hostname the IdP is mounted at, and the authority of its origin and issuer.
    pub const HOST: &str = "idp.test";

    /// Returns the origin of the IdP, including the scheme (e.g. `https://idp.test`).
    pub fn origin(&self) -> &str {
        &self.app.state.config.server.origin
    }

    /// Returns the issuer of the IdP.
    pub fn issuer(&self) -> &str {
        &self.app.state.config.oauth.issuer
    }

    /// Creates a new `Idp` instance, seeding an account and registering public/confidential clients.
    pub async fn new(builder: bastion::testing::TestAppBuilder) -> Self {
        let origin = format!("https://{}", Self::HOST);
        let app = builder
            .origin(&origin)
            .issuer(&origin)
            .account(Self::EMAIL, Self::PASSWORD, Self::ADMIN)
            .client(
                Self::PUBLIC_CLIENT_ID,
                "idp.public.test",
                "public client",
                false,
            )
            .client(
                Self::CONFIDENTIAL_CLIENT_ID,
                "idp.confidential.test",
                "confidential client",
                true,
            )
            .build()
            .await;

        let mut browser = TestBrowser::new();
        browser.mount(Self::HOST, app.router.clone());

        Self { app, browser }
    }

    /// Logs in the browser using the credentials of the IDP.
    pub async fn browser_login<T>(&mut self, url: Option<T>)
    where
        T: TryInto<Uri> + std::fmt::Display,
    {
        let uri = url
            .map(|u| {
                let raw = u.to_string();
                u.try_into()
                    .unwrap_or_else(|_| -> Uri { panic!("invalid url: {raw}") })
            })
            .unwrap_or_else(|| self.app.url("/login").parse().unwrap());

        let token = self.app.csrf();
        self.browser
            .post_form(
                &uri,
                &[
                    ("email", Self::EMAIL),
                    ("password", Self::PASSWORD),
                    ("via", "password"),
                    ("csrf", &token),
                ],
            )
            .await
            .expect("login success");
    }

    /// Returns the transport layer for the IDP.
    pub fn transport(&self) -> AxumService<Router> {
        AxumService::new(self.app.router.clone())
    }
}

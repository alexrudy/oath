//! Interoperability tests between `oath` and `bastion`.

use axum::Router;
use axum::body::Body;
use base64::Engine as _;
use http::{Method, Request, StatusCode, Uri, header};
use oath::discovery::ProviderMetadata;
use oath::endpoint::TokenEndpointBuilder;
use oath::server::{Provider, ProviderId};
use oath::{AuthorizationUrl, PendingAuthorization, TokenEndpoint};
use oath_testing::browser::{TestBrowser, Visit};
use oath_testing::http::{Fixture, Form, RecordedResponse};
use oath_testing::service::AxumService;
use oath_types::Nonce;
use oath_types::token::TokenSet;

/// Information about a registered client.
#[derive(Debug, Clone, Copy)]
pub struct ClientInfo {
    /// The client ID used to identify the client.
    pub client_id: &'static str,

    /// Whether the client is confidential (i.e. has a client secret).
    pub confidential: bool,

    /// The redirect URI used to redirect the user after authentication.
    pub redirect_uri: &'static str,
}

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

    /// Information about the public client
    pub const PUBLIC: ClientInfo = ClientInfo {
        client_id: "public",
        confidential: false,
        redirect_uri: "https://idp.public.test/redirect",
    };

    /// Information about the confidential client
    pub const CONFIDENTIAL: ClientInfo = ClientInfo {
        client_id: "confidential",
        confidential: true,
        redirect_uri: "https://idp.confidential.test/redirect",
    };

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
                Self::PUBLIC.client_id,
                "idp.public.test",
                "public client",
                false,
            )
            .client(
                Self::CONFIDENTIAL.client_id,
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

    /// Logs the browser in at the IdP's own login page.
    pub async fn browser_login(&mut self) {
        let url = self.app.url("/login");
        self.login_at(&url).await;
    }

    async fn login_at(&mut self, url: &str) -> Visit {
        self.browser
            .post_form(
                &url.parse::<Uri>().expect("login url"),
                &[
                    ("email", Self::EMAIL),
                    ("password", Self::PASSWORD),
                    ("via", "password"),
                    ("csrf", ""),
                ],
            )
            .await
            .expect("login success")
    }

    /// Fetches the IdP's discovery document through the in-process transport.
    pub async fn metadata(&self) -> ProviderMetadata {
        let url = format!("{}/.well-known/openid-configuration", self.origin())
            .parse()
            .expect("discovery url");
        oath::discovery::fetch_with_transport(url, self.transport())
            .await
            .expect("valid provider metadata")
    }

    /// A [`TokenEndpoint`] builder for `client_id`, configured from discovery.
    ///
    /// It has the IdP's keys and transport, the client's registered redirect URI, and the
    /// client's secret if it is a confidential client. Override anything before building.
    pub async fn endpoint_builder(&self, client_id: &str) -> TokenEndpointBuilder {
        let metadata = self.metadata().await;
        let keys = oath_jwks::fetch_keys(
            &mut self.transport(),
            metadata
                .endpoints
                .jwks_uri
                .as_deref()
                .expect("jwks_uri advertised"),
        )
        .await
        .expect("fetch jwks");

        let redirect = if client_id == Self::CONFIDENTIAL.client_id {
            Self::CONFIDENTIAL.redirect_uri
        } else {
            Self::PUBLIC.redirect_uri
        };

        let mut builder = TokenEndpoint::builder()
            .transport(self.transport())
            .client_id(client_id)
            .redirect_uri(redirect.parse().expect("redirect uri"))
            .keys(keys)
            .from_metadata(&metadata)
            .expect("endpoint from metadata");
        if let Some(secret) = self.app.client_secret(client_id) {
            builder = builder.client_secret(secret.to_owned());
        }
        builder
    }

    /// A [`Provider`] for `client_id`, with the default endpoint configuration.
    pub async fn provider(&self, client_id: &str) -> Provider {
        let endpoint = self
            .endpoint_builder(client_id)
            .await
            .build()
            .expect("endpoint builds");
        Self::provider_from(endpoint)
    }

    /// Wrap an endpoint in a [`Provider`].
    pub fn provider_from(endpoint: TokenEndpoint) -> Provider {
        Provider::new(ProviderId::new("bastion").expect("provider id"), endpoint)
    }

    /// Start an authorization-code flow for `provider`, returning the URL to visit.
    pub fn begin(&self, provider: &Provider, scopes: &str) -> (Uri, PendingAuthorization) {
        AuthorizationUrl::new(provider.endpoint())
            .scopes(scopes.parse().expect("scopes"))
            // Oath sends no nonce unless asked, which would leave ID token replay protection
            // untested.
            .with_nonce()
            .begin()
            .expect("authorization url")
    }

    /// Visit an authorization URL as the user, answering the consent prompt with `action`
    /// (`"allow"` or `"deny"`).
    ///
    /// Logs in first if the IdP asks for it. Returns the visit that stopped at the redirect
    /// back to the client, which carries the `code` and `state` (or an `error`). If the IdP
    /// refuses to redirect or to prompt, returns whatever page it showed instead.
    ///
    /// Bastion remembers consent per client, so on a repeat authorization there is no prompt
    /// and `action` is moot: the first redirect to the client is returned.
    pub async fn consent(&mut self, url: &Uri, action: &str) -> Visit {
        self.consent_with(url, action, None).await
    }

    /// As [`consent`](Self::consent), but submitting `csrf` in the consent form instead of a
    /// valid token, when given.
    pub async fn consent_with(&mut self, url: &Uri, action: &str, csrf: Option<&str>) -> Visit {
        let leaves_idp = |target: &Uri| target.host() != Some(Self::HOST);

        let mut visit = self
            .browser
            .get_until(&url.to_string(), leaves_idp)
            .await
            .expect("visit the authorization endpoint");

        if visit.url.path() == "/login" && visit.redirect.is_none() {
            let return_to = visit
                .response
                .headers
                .get("x-return-to")
                .and_then(|h| h.to_str().ok())
                .expect("the login page says where to return to")
                .to_owned();
            visit = self
                .browser
                .post_form_until(
                    &visit.url,
                    &[
                        ("email", Self::EMAIL),
                        ("password", Self::PASSWORD),
                        ("via", "password"),
                        ("csrf", ""),
                        ("return_to", &return_to),
                    ],
                    leaves_idp,
                )
                .await
                .expect("login");
        }

        // Either the IdP redirected already, or it refused to show a consent prompt.
        if visit.redirect.is_some()
            || visit.url.path() != "/authorize"
            || visit.response.status != StatusCode::OK
        {
            return visit;
        }

        let params = Form::from(visit.url.clone());
        let csrf = csrf.map_or_else(
            || csrf_field(&visit).expect("a token in the consent form"),
            str::to_owned,
        );
        let mut fields = vec![("csrf", csrf.as_str()), ("action", action)];
        fields.extend(params.iter());

        self.browser
            .post_form_until(visit.url, &fields, leaves_idp)
            .await
            .expect("answer the consent prompt")
    }

    /// Run the whole authorization-code flow, allowing consent, and return the tokens and the
    /// nonce that was sent.
    pub async fn authorize(
        &mut self,
        provider: &Provider,
        scopes: &str,
    ) -> (TokenSet, Option<Nonce>) {
        let (url, pending) = self.begin(provider, scopes);
        let visit = self.consent(&url, "allow").await;
        assert!(
            visit.response.status.is_redirection(),
            "{} after consent",
            visit.response.status
        );

        let nonce = pending.nonce.clone();
        let tokens = pending
            .complete(
                provider.endpoint(),
                &visit.redirect_param("state").expect("state in redirect"),
                visit.redirect_param("code").expect("code in redirect"),
            )
            .await
            .expect("code exchange");
        (tokens, nonce)
    }

    /// The secret of a confidential client registered by [`Idp::new`].
    pub fn client_secret(&self, client_id: &str) -> &str {
        self.app
            .client_secret(client_id)
            .unwrap_or_else(|| panic!("{client_id} has no secret"))
    }

    /// POST a form straight to the IdP, bypassing oath, optionally with HTTP Basic credentials.
    pub async fn post_form(
        &self,
        path: &str,
        fields: &[(&str, &str)],
        basic: Option<(&str, &str)>,
    ) -> RecordedResponse {
        let body = Form(
            fields
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        )
        .to_string();
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some((id, secret)) = basic {
            let credentials =
                base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}"));
            request = request.header(header::AUTHORIZATION, format!("Basic {credentials}"));
        }
        self.send(request.body(Body::from(body)).expect("request"))
            .await
    }

    /// GET a path straight from the IdP, optionally with a bearer token.
    pub async fn get(&self, path: &str, bearer: Option<&str>) -> RecordedResponse {
        let mut request = Request::builder().uri(path);
        if let Some(token) = bearer {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        self.send(request.body(Body::empty()).expect("request"))
            .await
    }

    async fn send(&self, request: Request<Body>) -> RecordedResponse {
        Fixture(self.app.router.clone())
            .send(request)
            .await
            .expect("the router is infallible")
    }

    /// Returns the transport layer for the IDP.
    pub fn transport(&self) -> AxumService<Router> {
        AxumService::new(self.app.router.clone())
    }
}

/// The CSRF token in the form of the page which `visit` ended at.
pub fn csrf_field(visit: &Visit) -> Option<String> {
    let marker = "name=\"csrf\" value=\"";
    let html = visit.response.body_as_str();
    let start = html.find(marker)? + marker.len();
    let len = html[start..].find('"')?;
    Some(html[start..start + len].to_owned())
}

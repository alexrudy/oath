//! End-to-end tests of how an app asks for a sign-in or a consent (OpenID Connect Core section
//! 3.1.2.1): `prompt`, `max_age`, and the `auth_time` that says when the person signed in.

use std::time::Duration;

use axum::http::{StatusCode, header};
use axum::response::IntoResponse as _;
use axum_extra::extract::PrivateCookieJar;
use axum_extra::extract::cookie::Cookie;
use axum_test::{TestResponse, TestServer};
use jiff::Timestamp;
use serde_json::Value;

use oath_testing::http::query_param;
use oath_testing::jwt::decode_jwt_payload;

use super::oidc::{consent, exchange};
use super::support::TestApp;
use super::tailscale::serve_tailscaled;
use crate::auth::middleware::{cookie_signed_in_at, tailscale_cookie};
use crate::db::repos::{ApproveResult, Device};
use crate::models::Account;

const REDIRECT: &str = "https://app.example.com/callback";
const EMAIL: &str = "ivy@example.com";
const PASSWORD: &str = "pw-12345678";

const REQUEST: [(&str, &str); 5] = [
    ("response_type", "code"),
    ("client_id", "web-app"),
    ("redirect_uri", REDIRECT),
    ("scope", "openid"),
    ("state", "state-xyz"),
];

struct Fixture {
    app: TestApp,
    account: Account,
    secret: String,
}

impl Fixture {
    /// Nobody is signed in.
    async fn new() -> Self {
        Self::in_app(TestApp::spawn().await).await
    }

    async fn in_app(app: TestApp) -> Self {
        let account = app.seed_account(EMAIL, PASSWORD, false).await;
        let secret = app
            .register_client("web-app", "app.example.com", "Web App", true)
            .await
            .expect("confidential client has a secret");
        Self {
            app,
            account,
            secret,
        }
    }

    /// Someone is signed in, and has approved the app.
    async fn approved() -> Self {
        let fx = Self::new().await;
        fx.sign_in().await;
        code(&consent(&fx.app, &REQUEST).await);
        fx
    }

    async fn sign_in(&self) -> TestResponse {
        self.app.login(EMAIL, PASSWORD).await
    }

    fn advance(&self, by: Duration) {
        self.app.state.db.clock().advance(by);
    }

    fn now(&self) -> Timestamp {
        self.app.state.db.clock().now()
    }

    async fn authorize(&self, extra: &[(&str, &str)]) -> TestResponse {
        let mut query = REQUEST.to_vec();
        query.extend(extra);
        self.app
            .server
            .get("/authorize")
            .add_query_params(query)
            .await
    }

    /// The same request from another browser, which holds only `session`.
    async fn authorize_with(
        &self,
        session: Cookie<'static>,
        extra: &[(&str, &str)],
    ) -> TestResponse {
        let mut query = REQUEST.to_vec();
        query.extend(extra);
        self.other_browser()
            .get("/authorize")
            .add_query_params(query)
            .add_cookie(session)
            .await
    }

    fn other_browser(&self) -> TestServer {
        let mut browser = TestServer::new(self.app.router.clone()).unwrap();
        browser.add_header(header::ORIGIN, self.app.state.config.server.origin.clone());
        browser
    }

    /// A session cookie, encrypted as the server would have set it.
    fn encrypted(&self, cookie: Cookie<'static>) -> Cookie<'static> {
        let jar = PrivateCookieJar::new(self.app.state.cookie_key.clone()).add(cookie);
        let response = jar.into_response();
        let set = response.headers()[header::SET_COOKIE].to_str().unwrap();
        Cookie::parse(set.to_owned()).unwrap()
    }

    /// The claims of the ID token which `code` is exchanged for.
    async fn id_token(&self, code: &str) -> Value {
        let response = exchange(&self.app, "web-app", &self.secret, REDIRECT, code).await;
        assert_eq!(
            response.status_code(),
            StatusCode::OK,
            "{}",
            response.text()
        );
        let body: Value = response.json();
        decode_jwt_payload(body["id_token"].as_str().expect("an ID token"))
    }
}

#[track_caller]
fn location(response: &TestResponse) -> String {
    assert!(
        response.status_code().is_redirection(),
        "{} {}",
        response.status_code(),
        response.text()
    );
    let location = response.header(header::LOCATION);
    location.to_str().unwrap().to_owned()
}

/// The code the app was sent.
#[track_caller]
fn code(response: &TestResponse) -> String {
    let location = location(response);
    assert!(location.starts_with(REDIRECT), "{location}");
    query_param(&location, "code").unwrap_or_else(|| panic!("no code in {location}"))
}

/// The error the app was sent.
#[track_caller]
fn error(response: &TestResponse) -> String {
    let location = location(response);
    assert!(location.starts_with(REDIRECT), "{location}");
    assert_eq!(
        query_param(&location, "state").as_deref(),
        Some("state-xyz")
    );
    query_param(&location, "error").unwrap_or_else(|| panic!("no error in {location}"))
}

/// Follow the redirect to the login page, which must be shown.
async fn login_page(fx: &Fixture, response: &TestResponse) -> String {
    let to_login = location(response);
    assert!(to_login.starts_with("/login"), "{to_login}");
    // The login page moves the destination into a cookie, and reloads.
    let reload = location(&fx.app.server.get(&to_login).await);
    assert_eq!(reload, "/login");
    let page = fx.app.server.get(&reload).await;
    assert_eq!(page.status_code(), StatusCode::OK, "{}", page.text());
    page.text()
}

#[tokio::test]
async fn prompt_none_answers_the_app_and_never_shows_a_page() {
    let fx = Fixture::new().await;
    let none = [("prompt", "none")];

    assert_eq!(error(&fx.authorize(&none).await), "login_required");

    fx.sign_in().await;
    assert_eq!(error(&fx.authorize(&none).await), "consent_required");

    consent(&fx.app, &REQUEST).await;
    code(&fx.authorize(&none).await);

    fx.advance(Duration::from_secs(120));
    let stale = fx.authorize(&[("prompt", "none"), ("max_age", "60")]).await;
    assert_eq!(error(&stale), "login_required");
}

#[tokio::test]
async fn a_prompt_bastion_cannot_honour_is_an_invalid_request() {
    let fx = Fixture::approved().await;
    for prompt in ["none login", "consent none", "create"] {
        let response = fx.authorize(&[("prompt", prompt)]).await;
        assert_eq!(error(&response), "invalid_request", "{prompt}");
    }
}

#[tokio::test]
async fn prompt_login_asks_a_signed_in_person_to_sign_in_again_once() {
    for prompt in ["login", "select_account"] {
        let fx = Fixture::approved().await;
        let asked = [("prompt", prompt)];
        fx.advance(Duration::from_secs(5));

        login_page(&fx, &fx.authorize(&asked).await).await;
        // Coming back without signing in is not enough.
        login_page(&fx, &fx.authorize(&asked).await).await;

        fx.advance(Duration::from_secs(5));
        let back = location(&fx.sign_in().await);
        assert!(back.starts_with("/authorize?"), "{back}");
        code(&fx.app.server.get(&back).await);

        // That sign-in answered that request. The next is asked again.
        fx.advance(Duration::from_secs(5));
        login_page(&fx, &fx.authorize(&asked).await).await;
    }
}

#[tokio::test]
async fn a_signed_out_person_signs_in_only_once_for_prompt_login() {
    let fx = Fixture::new().await;
    let request = [("prompt", "login"), ("max_age", "0")];

    login_page(&fx, &fx.authorize(&request).await).await;
    fx.advance(Duration::from_secs(5));
    let back = location(&fx.sign_in().await);
    fx.advance(Duration::from_secs(5));
    let page = fx.app.server.get(&back).await;
    assert_eq!(page.status_code(), StatusCode::OK, "{}", page.text());
    assert!(page.text().contains("Authorization Request"));
}

#[tokio::test]
async fn a_sign_in_for_one_request_does_not_answer_another() {
    let fx = Fixture::approved().await;
    fx.advance(Duration::from_secs(5));
    login_page(&fx, &fx.authorize(&[("prompt", "login")]).await).await;
    fx.advance(Duration::from_secs(5));
    fx.sign_in().await;
    fx.advance(Duration::from_secs(5));

    let other = [("prompt", "login"), ("nonce", "another")];
    login_page(&fx, &fx.authorize(&other).await).await;
}

/// Where an app asked for a new sign-in, Tailscale is offered as on any other login page.
#[tokio::test]
async fn the_page_for_prompt_login_offers_tailscale() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("tailscaled.sock");
    serve_tailscaled(&socket).await;
    let app = TestApp::from_builder(crate::testing::TestApp::builder().configure(|config| {
        config.tailscale.enabled = true;
        config.tailscale.socket = socket.clone();
        config.tailscale.allowed_tailnets = vec!["example.ts.net".into()];
    }))
    .await;
    let fx = Fixture::in_app(app).await;
    fx.sign_in().await;
    code(&consent(&fx.app, &REQUEST).await);

    fx.advance(Duration::from_secs(5));
    let page = login_page(&fx, &fx.authorize(&[("prompt", "login")]).await).await;
    assert!(page.contains("data-tailscale-sign-in"), "{page}");

    // And still is after a wrong password.
    let csrf = fx.app.csrf();
    let wrong = [
        ("email", EMAIL),
        ("password", "not-the-password"),
        ("via", "password"),
        ("csrf", csrf.as_str()),
    ];
    let page = fx.app.server.post("/login").form(&wrong).await;
    assert_eq!(
        page.status_code(),
        StatusCode::UNAUTHORIZED,
        "{}",
        page.text()
    );
    assert!(
        page.text().contains("confirm that it's you"),
        "{}",
        page.text()
    );
    assert!(
        page.text().contains("data-tailscale-sign-in"),
        "{}",
        page.text()
    );
}

#[tokio::test]
async fn max_age_asks_again_only_after_an_old_sign_in() {
    let fx = Fixture::approved().await;
    fx.advance(Duration::from_secs(3600));

    code(&fx.authorize(&[("max_age", "7200")]).await);
    login_page(&fx, &fx.authorize(&[("max_age", "600")]).await).await;

    let back = location(&fx.sign_in().await);
    code(&fx.app.server.get(&back).await);
}

#[tokio::test]
async fn prompt_consent_asks_again_though_the_app_is_approved() {
    let fx = Fixture::approved().await;
    code(&fx.authorize(&[]).await);

    let page = fx.authorize(&[("prompt", "consent")]).await;
    assert_eq!(page.status_code(), StatusCode::OK, "{}", page.text());
    assert!(page.text().contains("Authorization Request"));
}

#[tokio::test]
async fn the_id_token_says_when_the_person_signed_in() {
    let fx = Fixture::approved().await;
    let signed_in = fx.now().as_second();
    fx.advance(Duration::from_secs(1000));

    let skipped = code(&fx.authorize(&[]).await);
    let allowed = code(&consent(&fx.app, &REQUEST).await);
    for code in [skipped, allowed] {
        let claims = fx.id_token(&code).await;
        let auth_time = claims["auth_time"].as_i64().expect("auth_time");
        assert!(
            (signed_in - auth_time).abs() < 60,
            "{auth_time} {signed_in}"
        );
    }
}

/// Signing in with Tailscale from an approved machine is as good as any other sign-in.
#[tokio::test]
async fn a_tailscale_sign_in_is_a_fresh_one() {
    let fx = Fixture::approved().await;
    let device = Device {
        tailnet: "example.ts.net",
        user: 42,
        login_name: EMAIL,
        node: "nLaptop",
        node_name: "laptop",
    };
    let approved = fx
        .app
        .state
        .db
        .tailscale()
        .approve(fx.account.id, device)
        .await;
    let ApproveResult::Approved(link) = approved.unwrap() else {
        panic!("not approved");
    };
    let machine = link.machines[0].id;
    let signed_in = fx.now();
    let session = || fx.encrypted(tailscale_cookie(fx.account.id, machine, signed_in, false));

    let code = code(&fx.authorize_with(session(), &[("max_age", "3600")]).await);
    let claims = fx.id_token(&code).await;
    assert_eq!(claims["auth_time"], signed_in.as_second());

    // And goes stale like any other.
    fx.advance(Duration::from_secs(3601));
    let to_login = location(&fx.authorize_with(session(), &[("max_age", "3600")]).await);
    assert!(to_login.starts_with("/login"), "{to_login}");
}

#[tokio::test]
async fn a_consent_given_from_an_older_sign_in_is_refused() {
    let fx = Fixture::approved().await;
    let page = fx
        .authorize(&[("prompt", "consent"), ("max_age", "600")])
        .await
        .text();
    let since = page
        .split(r#"name="signed_in_since" value=""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("the form says which sign-in it needs");

    let mut form = REQUEST.to_vec();
    form.push(("signed_in_since", since));
    code(&consent(&fx.app, &form).await);

    // An older session of the same account, say from another tab.
    let since: i64 = since.parse().unwrap();
    let older = fx.encrypted(cookie_signed_in_at(
        fx.account.id,
        Timestamp::from_second(since - 60).unwrap(),
        false,
    ));
    let csrf = fx.app.csrf_for(&older);
    let since = since.to_string();
    let mut form = REQUEST.to_vec();
    form.extend([
        ("signed_in_since", since.as_str()),
        ("action", "allow"),
        ("csrf", csrf.as_str()),
    ]);
    let refused = fx
        .other_browser()
        .post("/authorize")
        .add_cookie(older)
        .form(&form)
        .await;
    assert_eq!(error(&refused), "login_required");
}

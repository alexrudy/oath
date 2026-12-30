//! `bastion_api`'s client, against the server's own router, so that the two cannot disagree.

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use bastion_api::client::{Client, Error, ErrorBody, PeopleClient, PutClient, TokenSource};
use bastion_api::{
    AccountAccess, AccountGrants, AccountId, AccountStatus, CreateAccountRequest, Password,
    PutClientRequest, RegistrationRequest,
};
use http::StatusCode;
use hyperdriver::Body;
use oath_types::token::OAuthErrorCode;
use oath_types::{Scope, ScopeSet};
use secret::Secret;
use tower::ServiceExt as _;

use crate::bootstrap;
use crate::testing::TestApp;

const EMAIL: &str = "someone@example.com";
const PASSWORD: &str = "pw-123456789";
const CLIENTS: Scope = Scope::from_static("bastion:admin:clients");
const ACCOUNTS: Scope = Scope::from_static("bastion:admin:accounts");

/// A local access token with these scopes, as `bastion token` would make.
async fn token(app: &TestApp, scopes: impl IntoIterator<Item = Scope>) -> Secret {
    let scopes: ScopeSet = scopes.into_iter().collect();
    let ttl = Duration::from_mins(5);
    let (token, _) = bootstrap::mint(&app.state.token_manager, &app.state.db, &scopes, ttl)
        .await
        .expect("mint a token");
    token
}

fn client(app: &TestApp, token: TokenSource) -> Client<Router> {
    Client::new(
        app.router.clone(),
        "http://localhost".parse().expect("base URL"),
        token,
    )
}

async fn admin(app: &TestApp) -> Client<Router> {
    let token = token(app, [CLIENTS, ACCOUNTS]).await;
    client(app, TokenSource::Fixed(token))
}

fn web_app(domain: &str) -> PutClientRequest {
    PutClientRequest {
        client_id: None,
        domains: vec![domain.into()],
        name: "Web App".into(),
        confidential: true,
        service_scopes: Default::default(),
        resources: Default::default(),
        capabilities: Default::default(),
        redirect_uris: Default::default(),
    }
}

fn new_account() -> CreateAccountRequest {
    CreateAccountRequest {
        email: EMAIL.into(),
        admin: false,
        notify: false,
        grants: Default::default(),
    }
}

/// The status and JSON error of a refused request.
fn refusal(error: Error) -> (StatusCode, OAuthErrorCode) {
    match error {
        Error::Api {
            status,
            body: ErrorBody::OAuth(body),
        } => (status, body.code),
        other => panic!("not a refusal with a JSON error: {other:?}"),
    }
}

#[tokio::test]
async fn putting_a_client_says_whether_it_was_there() {
    let app = TestApp::spawn().await;
    let client = admin(&app).await;

    let first = client
        .put_client("web-app", &web_app("app.example.com"))
        .await
        .expect("register");
    assert!(
        matches!(first, PutClient::Created { secret: Some(_) }),
        "{first:?}"
    );

    let again = client
        .put_client("web-app", &web_app("app.example.com"))
        .await
        .expect("register again");
    assert!(matches!(again, PutClient::Existed), "{again:?}");

    let conflict = client
        .put_client("web-app", &web_app("other.example.com"))
        .await
        .expect_err("a different domain");
    let (status, code) = refusal(conflict);
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(code.to_string(), "conflict");
}

#[tokio::test]
async fn a_client_id_is_one_path_segment() {
    let app = TestApp::spawn().await;
    // The server does not accept every id, but what it is sent must be the id.
    let id = "a b?c#d";

    admin(&app)
        .await
        .put_client(id, &web_app("app.example.com"))
        .await
        .expect("register");

    let stored = app.state.db.clients().list().await.expect("list clients");
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].client_id, id);
}

#[tokio::test]
async fn an_account_is_created_and_its_registration_completed() {
    let app = TestApp::spawn().await;

    let link = admin(&app)
        .await
        .create_account(&new_account())
        .await
        .expect("create account");
    assert_eq!(link.link.email, EMAIL);
    assert!(link.url.ends_with(&link.link.token.reveal().to_string()));

    // The link is the credential: a token which cannot be read does not matter.
    let anonymous = client(&app, TokenSource::file("/nonexistent/token"));
    let registered = anonymous
        .complete_registration(
            link.link.token,
            &RegistrationRequest {
                email: EMAIL.into(),
                code: link.link.code,
                password: Password::from(PASSWORD.to_string()),
            },
        )
        .await
        .expect("complete registration");

    assert_eq!(registered.account, link.link.account);
    app.login(EMAIL, PASSWORD).await;
}

#[tokio::test]
async fn a_registration_code_is_accepted_as_it_was_sent() {
    let app = TestApp::builder()
        .configure(|config| config.registration.allow_insecure = false)
        .build()
        .await;

    let link = admin(&app)
        .await
        .create_account(&new_account())
        .await
        .expect("create account");
    assert!(link.link.code.is_some(), "this link needs a code");

    admin(&app)
        .await
        .complete_registration(
            link.link.token,
            &RegistrationRequest {
                email: EMAIL.into(),
                code: link.link.code,
                password: Password::from(PASSWORD.to_string()),
            },
        )
        .await
        .expect("complete registration");
}

#[tokio::test]
async fn a_token_without_the_scope_is_refused() {
    let app = TestApp::spawn().await;
    let client = client(&app, TokenSource::Fixed(token(&app, [ACCOUNTS]).await));

    let error = client
        .put_client("web-app", &web_app("app.example.com"))
        .await
        .expect_err("no clients scope");

    assert_eq!(error.status(), Some(StatusCode::FORBIDDEN));
}

#[tokio::test]
async fn the_token_file_is_read_for_every_request() {
    let app = TestApp::spawn().await;
    let directory = tempfile::tempdir().expect("temporary directory");
    let path = directory.path().join("token");
    let client = client(&app, TokenSource::file(&path));
    let request = web_app("app.example.com");

    let missing = client.put_client("web-app", &request).await;
    assert!(
        matches!(missing, Err(Error::TokenFile { .. })),
        "{missing:?}"
    );

    std::fs::write(&path, "not-a-token\n").expect("write token");
    let rejected = client
        .put_client("web-app", &request)
        .await
        .expect_err("a bad token");
    assert_eq!(rejected.status(), Some(StatusCode::UNAUTHORIZED));

    let token = token(&app, [CLIENTS]).await;
    std::fs::write(&path, format!("{}\n", token.revealed())).expect("replace token");
    client
        .put_client("web-app", &request)
        .await
        .expect("the new token");
}

/// `422` answers are plain text, not the JSON of other errors.
#[tokio::test]
async fn an_error_which_is_not_json_keeps_its_text() {
    let router = Router::new()
        .fallback(|| async { (StatusCode::UNPROCESSABLE_ENTITY, "missing field `email`") });
    let client = Client::new(
        router,
        "http://localhost/".parse().expect("base URL"),
        TokenSource::Fixed(Secret::from("token")),
    );

    let error = client
        .create_account(&new_account())
        .await
        .expect_err("refused");

    match error {
        Error::Api {
            status,
            body: ErrorBody::Text(text),
        } => {
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(text, "missing field `email`");
        }
        other => panic!("not a refusal with text: {other:?}"),
    }
}

fn people(app: &TestApp, client_id: &str, secret: &str) -> PeopleClient<Router> {
    PeopleClient::new(
        app.router.clone(),
        "http://localhost/".parse().expect("base URL"),
        client_id,
        Secret::from(secret.to_owned()),
    )
}

#[tokio::test]
async fn a_service_asks_what_an_account_may_do() {
    let app = TestApp::spawn().await;
    // A `:` separates the id from the secret, so this one has to be encoded.
    let id = "web:app";
    let secret = app
        .register_client(id, "app.example.com", "Web App", true)
        .await
        .expect("a secret");
    let account = app.seed_account(EMAIL, PASSWORD, false).await.id;
    app.state
        .db
        .account_grants()
        .set(
            account,
            id,
            &AccountGrants {
                grants: Vec::new(),
                roles: vec!["admin".into()],
            },
            "test",
        )
        .await
        .expect("grant the role");
    let people = people(&app, id, &secret);

    let access = people.account_access(account).await.expect("ask");
    assert!(access.active);
    assert_eq!(access.roles, ["admin"]);

    let unknown = people
        .account_access(AccountId::generate())
        .await
        .expect("ask about nobody");
    assert_eq!(unknown, AccountAccess::inactive());
}

/// A service in front of the app's router which counts the requests sent through it.
fn counted(
    app: &TestApp,
) -> (
    Arc<AtomicUsize>,
    impl tower::Service<
        http::Request<Body>,
        Response = http::Response<axum::body::Body>,
        Error = Infallible,
    > + Clone,
) {
    let asked = Arc::new(AtomicUsize::new(0));
    let (router, count) = (app.router.clone(), asked.clone());
    let service = tower::service_fn(move |request: http::Request<Body>| {
        count.fetch_add(1, Ordering::SeqCst);
        router.clone().oneshot(request.map(axum::body::Body::new))
    });
    (asked, service)
}

async fn disable(app: &TestApp, account: AccountId) {
    app.state
        .db
        .accounts()
        .administer(account, |account| account.status = AccountStatus::Disabled)
        .await
        .expect("disable the account");
}

#[tokio::test]
async fn a_caching_service_asks_once_about_each_account() {
    let app = TestApp::spawn().await;
    let secret = app
        .register_client("web-app", "app.example.com", "Web App", true)
        .await
        .expect("a secret");
    let account = app.seed_account(EMAIL, PASSWORD, false).await.id;
    let (asked, service) = counted(&app);
    let base = "http://localhost/".parse().expect("base URL");
    let direct = PeopleClient::new(service, base, "web-app", Secret::from(secret));
    let people = direct.clone().caching(Duration::from_hours(1));
    let clone = people.clone();

    let (first, second) = tokio::join!(
        people.account_access(account),
        clone.account_access(account)
    );
    assert!(first.expect("ask").active);
    assert!(second.expect("ask").active);
    assert_eq!(asked.load(Ordering::SeqCst), 1);

    disable(&app, account).await;
    assert!(people.account_access(account).await.expect("kept").active);
    assert_eq!(asked.load(Ordering::SeqCst), 1);

    // Another account has its own answer, and the client without a cache still asks.
    let other = people.account_access(AccountId::generate()).await;
    assert_eq!(other.expect("ask"), AccountAccess::inactive());
    assert!(!direct.account_access(account).await.expect("ask").active);
    assert_eq!(asked.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn a_refresh_asks_again_and_replaces_the_kept_answer() {
    let app = TestApp::spawn().await;
    let secret = app
        .register_client("web-app", "app.example.com", "Web App", true)
        .await
        .expect("a secret");
    let account = app.seed_account(EMAIL, PASSWORD, false).await.id;
    let (asked, service) = counted(&app);
    let base = "http://localhost/".parse().expect("base URL");
    let people = PeopleClient::new(service, base, "web-app", Secret::from(secret))
        .caching(Duration::from_hours(1));
    assert!(people.account_access(account).await.expect("ask").active);
    disable(&app, account).await;

    let refreshed = people.refresh_account_access(account).await.expect("ask");
    assert!(!refreshed.active);
    assert_eq!(asked.load(Ordering::SeqCst), 2);

    assert!(!people.account_access(account).await.expect("kept").active);
    assert_eq!(asked.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_kept_answer_runs_out() {
    let app = TestApp::spawn().await;
    let secret = app
        .register_client("web-app", "app.example.com", "Web App", true)
        .await
        .expect("a secret");
    let account = app.seed_account(EMAIL, PASSWORD, false).await.id;
    let max_age = Duration::from_millis(20);
    let people = people(&app, "web-app", &secret).caching(max_age);

    assert!(people.account_access(account).await.expect("ask").active);
    disable(&app, account).await;
    tokio::time::sleep(max_age * 2).await;

    assert!(!people.account_access(account).await.expect("ask").active);
}

#[tokio::test]
async fn a_caching_service_shares_an_error_but_does_not_keep_it() {
    let app = TestApp::spawn().await;
    app.register_client("web-app", "app.example.com", "Web App", true)
        .await;
    let (asked, service) = counted(&app);
    let base = "http://localhost/".parse().expect("base URL");
    let people = PeopleClient::new(service, base, "web-app", Secret::from("wrong".to_owned()))
        .caching(Duration::from_hours(1));
    let account = AccountId::generate();

    let (first, second) = tokio::join!(
        people.account_access(account),
        people.account_access(account)
    );
    for result in [first, second] {
        let error = result.expect_err("refused");
        assert_eq!(error.status(), Some(StatusCode::UNAUTHORIZED));
    }
    assert_eq!(asked.load(Ordering::SeqCst), 1);

    people.account_access(account).await.expect_err("refused");
    assert_eq!(asked.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_service_with_the_wrong_secret_is_refused_and_told_nothing() {
    let app = TestApp::spawn().await;
    app.register_client("web-app", "app.example.com", "Web App", true)
        .await;

    let error = people(&app, "web-app", "wrong")
        .account_access(AccountId::generate())
        .await
        .expect_err("refused");

    assert_eq!(error.status(), Some(StatusCode::UNAUTHORIZED));
}

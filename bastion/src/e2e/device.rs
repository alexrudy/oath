//! End-to-end tests of the device authorization grant (RFC 8628): a device asks for codes,
//! a person signs in on another screen and answers, and the device collects its tokens by
//! polling.

use std::time::Duration;

use axum::http::{StatusCode, header};
use axum_test::TestResponse;
use base64::Engine as _;
use serde::Serialize;
use serde_json::{Value, json};

use oath_testing::jwt::decode_jwt_payload;

use super::support::TestApp;
use crate::testing::TestApp as App;

const GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const EMAIL: &str = "ivy@example.com";
const PASSWORD: &str = "pw-12345678";

fn basic(client_id: &str, secret: &str) -> String {
    let credentials =
        base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"));
    format!("Basic {credentials}")
}

/// An app whose devices may poll as fast as they like, with an account, a public client
/// `cli` and a confidential client `tv`. Returns the secret of `tv`. Nobody is signed in.
async fn app() -> (TestApp, String) {
    app_with(|config| config.oauth.device_poll_interval = Duration::ZERO).await
}

async fn app_with(configure: impl FnOnce(&mut crate::Config)) -> (TestApp, String) {
    let app = TestApp::from_builder(App::builder().configure(configure)).await;
    app.seed_account(EMAIL, PASSWORD, false).await;
    app.register_client("cli", "cli.example.com", "Command Line", false)
        .await;
    let secret = app
        .register_client("tv", "tv.example.com", "Television", true)
        .await
        .expect("confidential client has a secret");
    // Registering a client gives it no right to issue device codes.
    app.allow_device_flow("cli").await;
    app.allow_device_flow("tv").await;
    (app, secret)
}

/// What a device sends to ask for its codes.
async fn start(app: &TestApp, client_id: &str, scope: Option<&str>) -> TestResponse {
    #[derive(Serialize)]
    struct Body<'a> {
        client_id: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        scope: Option<&'a str>,
    }
    app.server
        .post("/api/oauth/device_authorization")
        .form(&Body { client_id, scope })
        .await
}

/// The codes of a request which went well.
async fn started(app: &TestApp, client_id: &str, scope: Option<&str>) -> Value {
    let response = start(app, client_id, scope).await;
    assert_eq!(
        response.status_code(),
        StatusCode::OK,
        "{}",
        response.text()
    );
    response.json()
}

/// What a device sends to poll.
async fn poll(app: &TestApp, client_id: &str, device_code: &str) -> (StatusCode, Value) {
    #[derive(Serialize)]
    struct Body<'a> {
        grant_type: &'a str,
        device_code: &'a str,
        client_id: &'a str,
    }
    let response = app
        .server
        .post("/api/oauth/token")
        .form(&Body {
            grant_type: GRANT,
            device_code,
            client_id,
        })
        .await;
    (response.status_code(), response.json())
}

async fn poll_as_confidential(
    app: &TestApp,
    client_id: &str,
    secret: &str,
    device_code: &str,
) -> (StatusCode, Value) {
    let response = app
        .server
        .post("/api/oauth/token")
        .add_header(header::AUTHORIZATION, basic(client_id, secret))
        .form(&[("grant_type", GRANT), ("device_code", device_code)])
        .await;
    (response.status_code(), response.json())
}

async fn answer(app: &TestApp, user_code: &str, action: &str) -> TestResponse {
    let csrf = app.csrf();
    app.server
        .post("/device")
        .form(&[
            ("user_code", user_code),
            ("action", action),
            ("csrf", csrf.as_str()),
        ])
        .await
}

fn error_of(body: &Value) -> &str {
    body["error"].as_str().unwrap_or_default()
}

#[tokio::test]
async fn discovery_names_the_endpoint_and_the_grant() {
    let (app, _) = app().await;
    let doc: Value = app
        .server
        .get("/.well-known/openid-configuration")
        .await
        .json();

    assert_eq!(
        doc["device_authorization_endpoint"],
        "http://localhost/api/oauth/device_authorization"
    );
    assert!(
        doc["grant_types_supported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|grant| grant == GRANT),
        "{doc}"
    );
}

#[tokio::test]
async fn a_device_asks_for_codes() {
    let (app, _) = app().await;
    let codes = started(&app, "cli", Some("openid")).await;

    assert_eq!(codes["verification_uri"], "http://localhost/device");
    assert_eq!(codes["expires_in"], 900);
    assert_eq!(codes["interval"], 0);

    // A code for people: two halves of letters, which the page is told in full.
    let user_code = codes["user_code"].as_str().unwrap();
    assert_eq!(user_code.len(), 9, "{user_code}");
    assert_eq!(user_code.as_bytes()[4], b'-');
    assert_eq!(
        codes["verification_uri_complete"],
        format!("http://localhost/device?user_code={user_code}")
    );

    // A code for the device, which is not the person's.
    let device_code = codes["device_code"].as_str().unwrap();
    assert!(device_code.len() >= 32);
    assert!(!device_code.contains(&user_code.replace('-', "")));

    // Two devices do not share codes.
    let other = started(&app, "cli", None).await;
    assert_ne!(other["device_code"], codes["device_code"]);
    assert_ne!(other["user_code"], codes["user_code"]);
}

#[tokio::test]
async fn a_person_allows_a_device_and_it_gets_tokens() {
    let (app, _) = app().await;
    let account = app
        .state
        .db
        .accounts()
        .get_by_email(EMAIL)
        .await
        .unwrap()
        .expect("seeded account");

    let codes = started(&app, "cli", Some("openid email")).await;
    let device_code = codes["device_code"].as_str().unwrap();
    let user_code = codes["user_code"].as_str().unwrap();

    // Nobody has answered.
    let (status, body) = poll(&app, "cli", device_code).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(error_of(&body), "authorization_pending");

    // The person signs in on another screen, and is asked to confirm who is asking.
    app.login(EMAIL, PASSWORD).await;
    let page = app
        .server
        .get("/device")
        .add_query_param("user_code", user_code)
        .await;
    assert_eq!(page.status_code(), StatusCode::OK);
    let html = page.text();
    assert!(html.contains("Command Line"), "{html}");
    assert!(html.contains(user_code), "{html}");
    assert!(html.contains("Allow"), "{html}");

    // Seeing the page granted nothing.
    let (_, body) = poll(&app, "cli", device_code).await;
    assert_eq!(error_of(&body), "authorization_pending");

    let allowed = answer(&app, user_code, "allow").await;
    assert_eq!(allowed.status_code(), StatusCode::OK, "{}", allowed.text());
    assert!(allowed.text().contains("Device connected"));

    // The device collects its tokens.
    let (status, body) = poll(&app, "cli", device_code).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["scope"], "openid email");
    assert!(body["refresh_token"].is_string());

    let claims = decode_jwt_payload(body["id_token"].as_str().expect("an ID token"));
    assert_eq!(claims["sub"], account.id.to_string());
    assert_eq!(claims["aud"], "cli");
    assert_eq!(claims["email"], EMAIL);
    assert!(claims.get("nonce").is_none_or(Value::is_null), "{claims}");

    // The access token is the person's.
    let info: Value = app
        .server
        .get("/api/oauth/userinfo")
        .authorization_bearer(body["access_token"].as_str().unwrap())
        .await
        .json();
    assert_eq!(info["sub"], account.id.to_string());
    assert_eq!(info["email"], EMAIL);

    // The refresh token works as any other.
    let refreshed = app
        .server
        .post("/api/oauth/token")
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", body["refresh_token"].as_str().unwrap()),
            ("client_id", "cli"),
        ])
        .await;
    assert_eq!(
        refreshed.status_code(),
        StatusCode::OK,
        "{}",
        refreshed.text()
    );
}

#[tokio::test]
async fn a_device_without_a_scope_gets_no_id_token() {
    let (app, _) = app().await;
    app.login(EMAIL, PASSWORD).await;
    let codes = started(&app, "cli", None).await;
    answer(&app, codes["user_code"].as_str().unwrap(), "allow").await;

    let (status, body) = poll(&app, "cli", codes["device_code"].as_str().unwrap()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["id_token"].is_null(), "{body}");
    assert!(body["access_token"].is_string());
}

#[tokio::test]
async fn an_approval_is_listed_among_the_authorized_applications() {
    let (app, _) = app().await;
    app.login(EMAIL, PASSWORD).await;
    let codes = started(&app, "cli", Some("openid")).await;
    answer(&app, codes["user_code"].as_str().unwrap(), "allow").await;

    let listed: Value = app.server.get("/api/account/authorizations").await.json();
    let authorizations = listed["authorizations"].as_array().unwrap();
    assert_eq!(authorizations.len(), 1, "{listed}");
    assert_eq!(authorizations[0]["client_id"], "cli");

    // Revoking it stops what the device was given from being refreshed.
    let (_, tokens) = poll(&app, "cli", codes["device_code"].as_str().unwrap()).await;
    let id = authorizations[0]["id"].as_str().unwrap();
    let revoked = app
        .server
        .post("/api/account/@me/authorizations/revoke")
        .json(&json!({ "authorization_id": id }))
        .await;
    assert_eq!(revoked.status_code(), StatusCode::OK, "{}", revoked.text());

    let refreshed = app
        .server
        .post("/api/oauth/token")
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
            ("client_id", "cli"),
        ])
        .await;
    assert!(
        refreshed.status_code().is_client_error(),
        "{}",
        refreshed.text()
    );
}

#[tokio::test]
async fn a_person_refuses_a_device() {
    let (app, _) = app().await;
    app.login(EMAIL, PASSWORD).await;
    let codes = started(&app, "cli", Some("openid")).await;
    let device_code = codes["device_code"].as_str().unwrap();

    let refused = answer(&app, codes["user_code"].as_str().unwrap(), "deny").await;
    assert_eq!(refused.status_code(), StatusCode::OK);
    assert!(refused.text().contains("Device refused"));

    let (status, body) = poll(&app, "cli", device_code).await;
    // RFC 8628 section 3.5: 400, though access_denied is usually 403.
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(error_of(&body), "access_denied");

    // It is told once. Then the request is gone.
    let (status, body) = poll(&app, "cli", device_code).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(error_of(&body), "invalid_grant");

    // And nothing was authorized.
    let listed: Value = app.server.get("/api/account/authorizations").await.json();
    assert!(listed["authorizations"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn a_device_code_works_once() {
    let (app, _) = app().await;
    app.login(EMAIL, PASSWORD).await;
    let codes = started(&app, "cli", Some("openid")).await;
    let device_code = codes["device_code"].as_str().unwrap();
    answer(&app, codes["user_code"].as_str().unwrap(), "allow").await;

    let (status, _) = poll(&app, "cli", device_code).await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = poll(&app, "cli", device_code).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(error_of(&body), "invalid_grant");
}

#[tokio::test]
async fn polling_too_fast_is_told_to_slow_down() {
    // The default: a poll every 5 seconds.
    let (app, _) = app_with(|_| {}).await;
    app.login(EMAIL, PASSWORD).await;
    let codes = started(&app, "cli", None).await;
    assert_eq!(codes["interval"], 5);
    let device_code = codes["device_code"].as_str().unwrap();

    let (status, body) = poll(&app, "cli", device_code).await;
    assert_eq!(error_of(&body), "authorization_pending", "{status} {body}");

    let (status, body) = poll(&app, "cli", device_code).await;
    assert_eq!(error_of(&body), "slow_down", "{status} {body}");
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Being told to slow down is not the end of the request: the answer still arrives, for
    // a device which waits.
    answer(&app, codes["user_code"].as_str().unwrap(), "allow").await;
    let (_, body) = poll(&app, "cli", device_code).await;
    assert_eq!(error_of(&body), "slow_down", "{body}");
}

#[tokio::test]
async fn an_expired_request_is_expired() {
    let (app, _) = app_with(|config| {
        config.oauth.device_poll_interval = Duration::ZERO;
        config.oauth.device_code_ttl = Duration::from_secs(60);
    })
    .await;
    app.login(EMAIL, PASSWORD).await;
    let codes = started(&app, "cli", None).await;
    let user_code = codes["user_code"].as_str().unwrap();
    app.state.db.clock().advance(Duration::from_secs(61));

    // The device is told as often as it asks.
    for _ in 0..2 {
        let (status, body) = poll(&app, "cli", codes["device_code"].as_str().unwrap()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(error_of(&body), "expired_token");
    }

    // The person cannot answer it either, and nothing is authorized.
    let page = app
        .server
        .get("/device")
        .add_query_param("user_code", user_code)
        .await;
    assert_eq!(page.status_code(), StatusCode::BAD_REQUEST);
    let late = answer(&app, user_code, "allow").await;
    assert_eq!(late.status_code(), StatusCode::BAD_REQUEST);
    let listed: Value = app.server.get("/api/account/authorizations").await.json();
    assert!(listed["authorizations"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn nobody_can_answer_without_signing_in() {
    let (app, _) = app().await;
    let codes = started(&app, "cli", None).await;
    let user_code = codes["user_code"].as_str().unwrap();

    // The page sends a person to sign in, and back.
    let page = app
        .server
        .get("/device")
        .add_query_param("user_code", user_code)
        .await;
    assert!(
        page.status_code().is_redirection(),
        "{}",
        page.status_code()
    );
    let location = page.header(header::LOCATION);
    let location = location.to_str().unwrap();
    assert!(location.starts_with("/login"), "{location}");

    // An answer posted without signing in grants nothing.
    let posted = answer(&app, user_code, "allow").await;
    assert!(
        !posted.status_code().is_success(),
        "{} {}",
        posted.status_code(),
        posted.text()
    );
    let (_, body) = poll(&app, "cli", codes["device_code"].as_str().unwrap()).await;
    assert_eq!(error_of(&body), "authorization_pending");
}

#[tokio::test]
async fn an_answer_needs_the_csrf_token() {
    let (app, _) = app().await;
    app.login(EMAIL, PASSWORD).await;
    let codes = started(&app, "cli", None).await;
    let user_code = codes["user_code"].as_str().unwrap();

    for csrf in ["", "not-a-token"] {
        let response = app
            .server
            .post("/device")
            .form(&[
                ("user_code", user_code),
                ("action", "allow"),
                ("csrf", csrf),
            ])
            .await;
        assert!(
            response.status_code().is_client_error(),
            "{}",
            response.status_code()
        );
    }
    let (_, body) = poll(&app, "cli", codes["device_code"].as_str().unwrap()).await;
    assert_eq!(error_of(&body), "authorization_pending");
}

#[tokio::test]
async fn a_person_may_type_the_code_loosely() {
    let (app, _) = app().await;
    app.login(EMAIL, PASSWORD).await;
    let codes = started(&app, "cli", None).await;
    let typed = codes["user_code"]
        .as_str()
        .unwrap()
        .replace('-', " ")
        .to_lowercase();

    let page = app
        .server
        .get("/device")
        .add_query_param("user_code", &typed)
        .await;
    assert_eq!(page.status_code(), StatusCode::OK);
    assert!(page.text().contains("Command Line"));

    let allowed = answer(&app, &typed, "allow").await;
    assert_eq!(allowed.status_code(), StatusCode::OK, "{}", allowed.text());
    let (status, _) = poll(&app, "cli", codes["device_code"].as_str().unwrap()).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn the_device_page_asks_for_a_code() {
    let (app, _) = app().await;
    app.login(EMAIL, PASSWORD).await;

    let page = app.server.get("/device").await;
    assert_eq!(page.status_code(), StatusCode::OK);
    assert!(page.text().contains("user_code"));

    // A blank code is no code.
    let blank = app
        .server
        .get("/device")
        .add_query_param("user_code", "  ")
        .await;
    assert_eq!(blank.status_code(), StatusCode::OK);
}

#[tokio::test]
async fn a_code_nobody_was_given_is_refused() {
    // The limit on guesses has its own test.
    let (app, _) = app_with(|config| {
        config.oauth.device_poll_interval = Duration::ZERO;
        config.oauth.device_guess_limit = 0;
    })
    .await;
    app.login(EMAIL, PASSWORD).await;

    for typed in ["BCDF-GHJK", "nonsense", "1234-5678", "<script>"] {
        let page = app
            .server
            .get("/device")
            .add_query_param("user_code", typed)
            .await;
        assert_eq!(page.status_code(), StatusCode::BAD_REQUEST, "{typed}");
        // Escaped if echoed at all. The layout has its own `<script>`, so look for the raw
        // code where the page puts it.
        let body = page.text();
        assert!(
            !body.contains(&format!("value=\"{typed}\"")),
            "{typed} was echoed"
        );
        assert!(!body.contains(&format!(">{typed}<")), "{typed} was echoed");

        let posted = answer(&app, typed, "allow").await;
        assert_eq!(posted.status_code(), StatusCode::BAD_REQUEST, "{typed}");
    }
}

#[tokio::test]
async fn a_request_is_answered_once() {
    let (app, _) = app().await;
    app.login(EMAIL, PASSWORD).await;
    let codes = started(&app, "cli", None).await;
    let user_code = codes["user_code"].as_str().unwrap();

    assert_eq!(
        answer(&app, user_code, "deny").await.status_code(),
        StatusCode::OK
    );

    // A second answer, the other way, changes nothing.
    let again = answer(&app, user_code, "allow").await;
    assert_eq!(again.status_code(), StatusCode::BAD_REQUEST);
    let page = app
        .server
        .get("/device")
        .add_query_param("user_code", user_code)
        .await;
    assert_eq!(page.status_code(), StatusCode::BAD_REQUEST);

    let (_, body) = poll(&app, "cli", codes["device_code"].as_str().unwrap()).await;
    assert_eq!(error_of(&body), "access_denied");
}

#[tokio::test]
async fn a_confidential_client_proves_who_it_is() {
    let (app, secret) = app().await;
    app.login(EMAIL, PASSWORD).await;

    // Asking for codes needs the secret.
    let anonymous = start(&app, "tv", None).await;
    assert_eq!(anonymous.status_code(), StatusCode::UNAUTHORIZED);
    assert_eq!(error_of(&anonymous.json()), "invalid_client");

    let wrong = app
        .server
        .post("/api/oauth/device_authorization")
        .add_header(header::AUTHORIZATION, basic("tv", "not-the-secret"))
        .await;
    assert_eq!(wrong.status_code(), StatusCode::UNAUTHORIZED);

    // Basic or the form: either does.
    let by_form = app
        .server
        .post("/api/oauth/device_authorization")
        .form(&[("client_id", "tv"), ("client_secret", secret.as_str())])
        .await;
    assert_eq!(by_form.status_code(), StatusCode::OK, "{}", by_form.text());
    let by_header = app
        .server
        .post("/api/oauth/device_authorization")
        .add_header(header::AUTHORIZATION, basic("tv", &secret))
        .await;
    assert_eq!(
        by_header.status_code(),
        StatusCode::OK,
        "{}",
        by_header.text()
    );
    let codes: Value = by_header.json();
    let device_code = codes["device_code"].as_str().unwrap();
    answer(&app, codes["user_code"].as_str().unwrap(), "allow").await;

    // Polling needs it too, and a poll without it does not spend the approval.
    let (status, body) = poll(&app, "tv", device_code).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(error_of(&body), "invalid_client");
    let (status, body) = poll_as_confidential(&app, "tv", "not-the-secret", device_code).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    let (status, body) = poll_as_confidential(&app, "tv", &secret, device_code).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["access_token"].is_string());
}

#[tokio::test]
async fn a_device_code_is_for_the_client_it_was_issued_to() {
    let (app, secret) = app().await;
    app.login(EMAIL, PASSWORD).await;
    let codes = started(&app, "cli", Some("openid")).await;
    let device_code = codes["device_code"].as_str().unwrap();
    answer(&app, codes["user_code"].as_str().unwrap(), "allow").await;

    // Another client which knows the code cannot collect it...
    let (status, body) = poll_as_confidential(&app, "tv", &secret, device_code).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(error_of(&body), "invalid_grant");

    // ...and its trying spends the request, as for an authorization code.
    let (status, body) = poll(&app, "cli", device_code).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(error_of(&body), "invalid_grant");
}

#[tokio::test]
async fn what_cannot_start_a_request_is_refused() {
    let (app, _) = app().await;

    let unknown = start(&app, "nobody", None).await;
    assert_eq!(unknown.status_code(), StatusCode::UNAUTHORIZED);
    assert_eq!(error_of(&unknown.json()), "invalid_client");

    let anonymous = app
        .server
        .post("/api/oauth/device_authorization")
        .form(&[("scope", "openid")])
        .await;
    assert_eq!(anonymous.status_code(), StatusCode::BAD_REQUEST);
    assert_eq!(error_of(&anonymous.json()), "invalid_request");

    // A reserved scope is nobody's to ask for.
    let reserved = start(&app, "cli", Some("openid bastion:admin")).await;
    assert_eq!(
        reserved.status_code(),
        StatusCode::BAD_REQUEST,
        "{}",
        reserved.text()
    );
    assert_eq!(error_of(&reserved.json()), "invalid_scope");
}

#[tokio::test]
async fn a_poll_must_say_what_it_polls_for() {
    let (app, _) = app().await;

    // No device code.
    let response = app
        .server
        .post("/api/oauth/token")
        .form(&[("grant_type", GRANT), ("client_id", "cli")])
        .await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    assert_eq!(error_of(&response.json()), "invalid_request");

    // No client.
    let response = app
        .server
        .post("/api/oauth/token")
        .form(&[("grant_type", GRANT), ("device_code", "whatever")])
        .await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    assert_eq!(error_of(&response.json()), "invalid_request");

    // A code nobody was given.
    let (status, body) = poll(&app, "cli", "never-issued").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(error_of(&body), "invalid_grant");

    // A client nobody registered.
    let (status, body) = poll(&app, "nobody", "never-issued").await;
    assert!(status.is_client_error(), "{body}");
    assert_eq!(error_of(&body), "invalid_client");
}

#[tokio::test]
async fn the_grant_is_named_by_its_urn() {
    // RFC 8628 names the grant by its URN. A short name is a name nobody else uses.
    let (app, _) = app().await;
    let codes = started(&app, "cli", None).await;
    let response = app
        .server
        .post("/api/oauth/token")
        .form(&[
            ("grant_type", "device_code"),
            ("device_code", codes["device_code"].as_str().unwrap()),
            ("client_id", "cli"),
        ])
        .await;
    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    assert_eq!(error_of(&response.json()), "unsupported_grant_type");
}

#[tokio::test]
async fn a_disabled_account_gets_nothing() {
    let (app, _) = app().await;
    let account = app
        .state
        .db
        .accounts()
        .get_by_email(EMAIL)
        .await
        .unwrap()
        .unwrap();
    app.login(EMAIL, PASSWORD).await;
    let codes = started(&app, "cli", Some("openid")).await;
    answer(&app, codes["user_code"].as_str().unwrap(), "allow").await;

    app.state
        .account_manager
        .disable_account(&app.state.db, account.id)
        .await
        .unwrap();

    let (status, body) = poll(&app, "cli", codes["device_code"].as_str().unwrap()).await;
    assert!(status.is_client_error(), "{status} {body}");
    assert!(body.get("access_token").is_none(), "{body}");
}

#[tokio::test]
async fn deleting_a_client_ends_its_requests() {
    let (app, _) = app().await;
    app.login(EMAIL, PASSWORD).await;
    let codes = started(&app, "cli", None).await;

    app.state.clients.delete_client("cli").await.unwrap();

    // Nobody is asked to answer for a client which is gone...
    let page = app
        .server
        .get("/device")
        .add_query_param("user_code", codes["user_code"].as_str().unwrap())
        .await;
    assert_eq!(page.status_code(), StatusCode::BAD_REQUEST);

    // ...and the device is turned away.
    let (status, body) = poll(&app, "cli", codes["device_code"].as_str().unwrap()).await;
    assert!(status.is_client_error(), "{body}");
    assert!(body.get("access_token").is_none());
}

#[tokio::test]
async fn expired_requests_are_purged() {
    let (app, _) = app_with(|config| {
        config.oauth.device_poll_interval = Duration::ZERO;
        config.oauth.device_code_ttl = Duration::from_secs(60);
    })
    .await;
    let codes = started(&app, "cli", None).await;
    app.state.db.clock().advance(Duration::from_secs(61));

    app.state.db.purge_expired().await.unwrap();

    // Gone, not merely expired.
    let (_, body) = poll(&app, "cli", codes["device_code"].as_str().unwrap()).await;
    assert_eq!(error_of(&body), "invalid_grant");
}

#[tokio::test]
async fn too_many_wrong_codes_lock_the_account_out() {
    let (app, _) = app_with(|config| {
        config.oauth.device_poll_interval = Duration::ZERO;
        config.oauth.device_guess_limit = 3;
    })
    .await;
    app.login(EMAIL, PASSWORD).await;
    let codes = started(&app, "cli", None).await;
    let user_code = codes["user_code"].as_str().unwrap();

    // Three misses, by page and by form alike.
    for typed in ["BCDF-GHJK", "WXZW-XZWX"] {
        let page = app
            .server
            .get("/device")
            .add_query_param("user_code", typed)
            .await;
        assert_eq!(page.status_code(), StatusCode::BAD_REQUEST, "{typed}");
    }
    let posted = answer(&app, "NOT-A-CODE", "allow").await;
    assert_eq!(posted.status_code(), StatusCode::BAD_REQUEST);

    // Now the right code gets the same answer a wrong one does, so a guesser learns nothing
    // by it: the page, and an answer posted without it.
    let page = app
        .server
        .get("/device")
        .add_query_param("user_code", user_code)
        .await;
    assert_eq!(page.status_code(), StatusCode::TOO_MANY_REQUESTS);
    assert!(!page.text().contains("Command Line"), "{}", page.text());
    let allowed = answer(&app, user_code, "allow").await;
    assert_eq!(allowed.status_code(), StatusCode::TOO_MANY_REQUESTS);

    // Nothing was granted.
    let (_, body) = poll(&app, "cli", codes["device_code"].as_str().unwrap()).await;
    assert_eq!(error_of(&body), "authorization_pending");
    let listed: Value = app.server.get("/api/account/authorizations").await.json();
    assert!(listed["authorizations"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn one_accounts_wrong_codes_do_not_lock_out_another() {
    let (mut app, _) = app_with(|config| {
        config.oauth.device_poll_interval = Duration::ZERO;
        config.oauth.device_guess_limit = 2;
    })
    .await;
    app.seed_account("jo@example.com", PASSWORD, false).await;
    let codes = started(&app, "cli", None).await;
    let user_code = codes["user_code"].as_str().unwrap();

    app.login(EMAIL, PASSWORD).await;
    for _ in 0..2 {
        app.server
            .get("/device")
            .add_query_param("user_code", "BCDF-GHJK")
            .await;
    }
    let locked = app
        .server
        .get("/device")
        .add_query_param("user_code", user_code)
        .await;
    assert_eq!(locked.status_code(), StatusCode::TOO_MANY_REQUESTS);

    // A second person, on another screen, is not held to the first's misses.
    app.server.clear_cookies();
    app.login("jo@example.com", PASSWORD).await;
    let page = app
        .server
        .get("/device")
        .add_query_param("user_code", user_code)
        .await;
    assert_eq!(page.status_code(), StatusCode::OK, "{}", page.text());
}

#[tokio::test]
async fn a_right_code_does_not_forgive_the_misses() {
    let (app, _) = app_with(|config| {
        config.oauth.device_poll_interval = Duration::ZERO;
        config.oauth.device_guess_limit = 2;
    })
    .await;
    app.login(EMAIL, PASSWORD).await;
    let mine = started(&app, "cli", None).await;
    let mine = mine["user_code"].as_str().unwrap();

    // A guesser who looks up a code of their own between guesses is still stopped.
    for _ in 0..2 {
        let page = app
            .server
            .get("/device")
            .add_query_param("user_code", mine)
            .await;
        assert_eq!(page.status_code(), StatusCode::OK);
        app.server
            .get("/device")
            .add_query_param("user_code", "BCDF-GHJK")
            .await;
    }
    let page = app
        .server
        .get("/device")
        .add_query_param("user_code", mine)
        .await;
    assert_eq!(page.status_code(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_client_must_be_allowed_the_device_flow() {
    let (app, secret) = app().await;
    app.register_client("plain", "plain.example.com", "Plain", false)
        .await;
    let plain_confidential = app
        .register_client("plain-tv", "tv2.example.com", "Plain TV", true)
        .await
        .unwrap();

    // Registered, authenticated, and still not allowed: refused as RFC 6749 section 5.2
    // says, with `unauthorized_client`.
    let refused = start(&app, "plain", None).await;
    assert_eq!(
        refused.status_code(),
        StatusCode::BAD_REQUEST,
        "{}",
        refused.text()
    );
    assert_eq!(error_of(&refused.json()), "unauthorized_client");

    let refused = app
        .server
        .post("/api/oauth/device_authorization")
        .add_header(
            header::AUTHORIZATION,
            basic("plain-tv", &plain_confidential),
        )
        .await;
    assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
    assert_eq!(error_of(&refused.json()), "unauthorized_client");

    // A client which is allowed is unaffected.
    assert!(
        app.server
            .post("/api/oauth/device_authorization")
            .add_header(header::AUTHORIZATION, basic("tv", &secret))
            .await
            .status_code()
            .is_success()
    );
}

#[tokio::test]
async fn taking_the_capability_away_ends_what_the_client_has_under_way() {
    let (app, _) = app().await;
    app.login(EMAIL, PASSWORD).await;
    let codes = started(&app, "cli", Some("openid")).await;
    let user_code = codes["user_code"].as_str().unwrap();
    answer(&app, user_code, "allow").await;

    app.state
        .clients
        .set_device_flow("cli", false)
        .await
        .unwrap();

    // Approved, but not collected: the device is refused, and so is a new request.
    let (status, body) = poll(&app, "cli", codes["device_code"].as_str().unwrap()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(error_of(&body), "unauthorized_client");
    assert!(body.get("access_token").is_none());
    assert_eq!(
        start(&app, "cli", None).await.status_code(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn the_capability_is_set_when_a_client_is_registered() {
    use serde_json::json;

    let app = TestApp::spawn().await;
    let admin = app.seed_account("root@example.com", PASSWORD, true).await;
    let _ = admin;
    app.login("root@example.com", PASSWORD).await;

    // By the API, for a public client...
    let created = app
        .server
        .post("/api/clients")
        .json(&json!({
            "client_id": "tool",
            "domains": ["tool.example.com"],
            "name": "Tool",
            "capabilities": "bastion:admin:device",
        }))
        .await;
    assert_eq!(
        created.status_code(),
        StatusCode::CREATED,
        "{}",
        created.text()
    );
    assert!(started_ok(&app, "tool").await);

    // ...not by default...
    app.server
        .post("/api/clients")
        .json(&json!({
            "client_id": "other",
            "domains": ["other.example.com"],
            "name": "Other",
        }))
        .await;
    assert!(!started_ok(&app, "other").await);

    // ...not for anything which is not a capability...
    let odd = app
        .server
        .post("/api/clients")
        .json(&json!({
            "client_id": "odd",
            "domains": ["odd.example.com"],
            "name": "Odd",
            "capabilities": "publish:library",
        }))
        .await;
    assert_eq!(odd.status_code(), StatusCode::BAD_REQUEST);

    // ...and an existing client which differs in it is a conflict, not a change.
    let same = app
        .server
        .put("/api/clients/tool")
        .json(&json!({
            "domains": ["tool.example.com"],
            "name": "Tool",
            "capabilities": "bastion:admin:device",
        }))
        .await;
    assert_eq!(same.status_code(), StatusCode::OK, "{}", same.text());
    let differs = app
        .server
        .put("/api/clients/other")
        .json(&json!({
            "domains": ["other.example.com"],
            "name": "Other",
            "capabilities": "bastion:admin:device",
        }))
        .await;
    assert_eq!(differs.status_code(), StatusCode::CONFLICT);
    assert!(!started_ok(&app, "other").await);
}

async fn started_ok(app: &TestApp, client_id: &str) -> bool {
    start(app, client_id, None).await.status_code().is_success()
}

#[tokio::test]
async fn nobody_can_ask_for_the_capability_as_a_scope() {
    let (app, _) = app().await;

    let reserved = start(&app, "cli", Some("bastion:admin:device")).await;
    assert_eq!(reserved.status_code(), StatusCode::BAD_REQUEST);
    assert_eq!(error_of(&reserved.json()), "invalid_scope");
}

#[tokio::test]
async fn codes_and_tokens_are_not_for_caches() {
    let (app, _) = app().await;
    app.login(EMAIL, PASSWORD).await;

    let response = start(&app, "cli", None).await;
    for (name, value) in [("cache-control", "no-store"), ("pragma", "no-cache")] {
        assert_eq!(response.header(name), value, "device authorization {name}");
    }
    let codes: Value = response.json();
    answer(&app, codes["user_code"].as_str().unwrap(), "allow").await;

    let tokens = app
        .server
        .post("/api/oauth/token")
        .form(&[
            ("grant_type", GRANT),
            ("device_code", codes["device_code"].as_str().unwrap()),
            ("client_id", "cli"),
        ])
        .await;
    assert_eq!(tokens.status_code(), StatusCode::OK);
    for (name, value) in [("cache-control", "no-store"), ("pragma", "no-cache")] {
        assert_eq!(tokens.header(name), value, "token {name}");
    }
}

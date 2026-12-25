//! Secrets and email addresses stay out of spans and log events, at any level.

use std::io::Write;
use std::sync::{Arc, Mutex};

use axum::http::{StatusCode, header};
use serde_json::Value;
use tracing_subscriber::filter::filter_fn;
use tracing_subscriber::fmt::format::FmtSpan;
use tracing_subscriber::layer::SubscriberExt;

use oath_testing::http::query_param;

use super::oidc::consent;
use super::support::TestApp;

const EMAIL: &str = "telemetry-user@example.com";
const NEW_EMAIL: &str = "telemetry-new@example.com";
const UNKNOWN_EMAIL: &str = "telemetry-nobody@example.com";
const PASSWORD: &str = "telemetry-password-1";
const STATE: &str = "telemetry-state-value";
const REDIRECT: &str = "https://app.example.com/callback";

/// Everything written by a subscriber, including each span's fields.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn secrets_and_emails_are_not_traced() {
    let captured = Captured::default();
    let writer = captured.clone();
    let output = tracing_subscriber::fmt::layer()
        .with_span_events(FmtSpan::NEW | FmtSpan::CLOSE)
        .with_ansi(false)
        .with_writer(move || writer.clone());
    // With only one subscriber alive, `tracing` lets tests on other threads cache a
    // callsite as disabled. A second one makes it ask every subscriber.
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    // Everything at `TRACE`, less what `oath-tracing` never records.
    let _subscriber = tracing::subscriber::set_default(
        tracing_subscriber::registry()
            .with(filter_fn(oath_tracing::is_safe_to_record))
            .with(output),
    );

    let mut app = TestApp::spawn().await;
    app.seed_account(EMAIL, PASSWORD, false).await;
    let client_secret = app
        .register_client("web-app", "app.example.com", "Web App", true)
        .await
        .expect("confidential client has a secret");
    app.register_client("cli", "cli.example.com", "Command Line", false)
        .await;
    app.allow_device_flow("cli").await;
    let mut secrets = vec![
        EMAIL.to_owned(),
        NEW_EMAIL.to_owned(),
        UNKNOWN_EMAIL.to_owned(),
        PASSWORD.to_owned(),
        STATE.to_owned(),
        client_secret.clone(),
    ];

    // Registration from a link.
    let link = app
        .state
        .registration_manager
        .new_account(&app.state.db, NEW_EMAIL)
        .await
        .expect("create registration link");
    let token = link.token.reveal().to_string();
    let csrf = app.csrf();
    app.server
        .get(&format!("/register/{token}"))
        .await
        .assert_status_ok();
    let registered = app
        .server
        .post(&format!("/register/{token}"))
        .form(&[
            ("email", NEW_EMAIL),
            ("password", PASSWORD),
            ("password-confirm", PASSWORD),
            ("token", &token),
            ("via", "password"),
            ("csrf", &csrf),
        ])
        .await;
    assert!(registered.status_code().is_redirection());
    secrets.push(token);
    // Registering signed in the new account. Sign out, so that the logins below happen.
    app.server.clear_cookies();

    // A failed login, then a successful one.
    app.login(UNKNOWN_EMAIL, PASSWORD).await;
    assert!(
        app.login(EMAIL, PASSWORD)
            .await
            .status_code()
            .is_redirection()
    );

    // The authorization code grant, then a refresh and a revocation.
    let authorize = consent(
        &app,
        &[
            ("response_type", "code"),
            ("client_id", "web-app"),
            ("redirect_uri", REDIRECT),
            ("scope", "openid email"),
            ("state", STATE),
        ],
    )
    .await;
    let location = authorize.header(header::LOCATION);
    let code = query_param(location.to_str().unwrap(), "code").expect("authorization code");
    let tokens: Value = app
        .server
        .post("/api/oauth/token")
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("client_id", "web-app"),
            ("client_secret", &client_secret),
        ])
        .await
        .json();
    let refresh = tokens["refresh_token"].as_str().expect("refresh token");
    let refreshed: Value = app
        .server
        .post("/api/oauth/token")
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
            ("client_id", "web-app"),
            ("client_secret", &client_secret),
        ])
        .await
        .json();
    let access = refreshed["access_token"].as_str().expect("access token");
    app.server
        .post("/api/oauth/revoke")
        .form(&[
            ("token", access),
            ("client_id", "web-app"),
            ("client_secret", &client_secret),
        ])
        .await
        .assert_status_ok();
    secrets.extend([code, refresh.to_owned(), access.to_owned()]);
    for response in [&tokens, &refreshed] {
        for key in ["access_token", "refresh_token", "id_token"] {
            secrets.extend(response[key].as_str().map(str::to_owned));
        }
    }

    // The device grant.
    let device: Value = app
        .server
        .post("/api/oauth/device_authorization")
        .form(&[("client_id", "cli")])
        .await
        .json();
    let device_code = device["device_code"].as_str().expect("device code");
    let user_code = device["user_code"].as_str().expect("user code");
    let csrf = app.csrf();
    app.server
        .get("/device")
        .add_query_param("user_code", user_code)
        .await
        .assert_status_ok();
    app.server
        .post("/device")
        .form(&[
            ("user_code", user_code),
            ("action", "allow"),
            ("csrf", &csrf),
        ])
        .await;
    let polled = app
        .server
        .post("/api/oauth/token")
        .form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", device_code),
            ("client_id", "cli"),
        ])
        .await;
    assert_eq!(polled.status_code(), StatusCode::OK, "{}", polled.text());
    secrets.extend([device_code.to_owned(), user_code.to_owned()]);

    let output = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    // Make sure the capture saw the requests at all.
    assert!(output.contains("/register/{token}"), "nothing captured");
    assert!(output.contains("web-app"), "nothing captured");

    let leaks: Vec<String> = secrets
        .iter()
        .filter_map(|secret| {
            let line = output.lines().find(|line| line.contains(secret.as_str()))?;
            Some(format!("{secret}: {line}"))
        })
        .collect();
    assert!(leaks.is_empty(), "leaked:\n{}", leaks.join("\n"));
}

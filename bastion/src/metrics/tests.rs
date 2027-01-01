use axum::http::StatusCode;
use metrics_exporter_prometheus::PrometheusRecorder;

use super::*;
use crate::auth::api_tokens::{self, NewApiToken};
use crate::e2e::support::TestApp;
use crate::models::AccountId;
use crate::oauth::client_tokens::{self, NewClientToken};
use crate::testing::TestApp as Inner;

const EMAIL: &str = "admin@example.com";
const PASSWORD: &str = "pw-12345678";
const DAY: Duration = Duration::from_hours(24);

/// A recorder like the server's. Made the default of the thread, it sees all a test does,
/// because a test has one thread.
fn recorder() -> PrometheusRecorder {
    exporter().unwrap().build_recorder()
}

/// The value of the one series of `name` which has all of `labels`.
fn value(recorder: &PrometheusRecorder, name: &str, labels: &[&str]) -> Option<f64> {
    let text = recorder.handle().render();
    let mut found = text.lines().filter(|line| {
        line.strip_prefix(name)
            .is_some_and(|rest| rest.starts_with(['{', ' ']))
            && labels.iter().all(|label| line.contains(label))
    });
    let line = found.next()?;
    assert!(found.next().is_none(), "more than one {name}: {text}");
    Some(line.rsplit_once(' ').unwrap().1.parse().unwrap())
}

async fn token(app: &TestApp, account: AccountId, name: &str) {
    let new = NewApiToken {
        account,
        name: name.into(),
        scope: "bastion:admin:clients:read".parse().unwrap(),
        ttl: Some(DAY * 5),
    };
    api_tokens::issue(&app.state.config.api_tokens, &app.state.db, new)
        .await
        .unwrap();
}

#[tokio::test]
async fn sign_ins_are_counted_by_what_came_of_them() {
    let recorder = recorder();
    let _guard = ::metrics::set_default_local_recorder(&recorder);
    let app = TestApp::from_builder(
        Inner::builder().configure(|config| config.registration.password_guess_limit = 2),
    )
    .await;
    app.seed_account(EMAIL, PASSWORD, true).await;

    app.login("nobody@example.com", PASSWORD).await;
    for _ in 0..3 {
        app.login(EMAIL, "wrong").await;
    }
    let count = |result: &str| {
        let result = format!("result=\"{result}\"");
        value(
            &recorder,
            "bastion_sign_ins_total",
            &["method=\"password\"", &result],
        )
    };
    assert_eq!(count("refused"), Some(3.0));
    assert_eq!(count("limited"), Some(1.0));
    assert_eq!(count("ok"), None);

    app.seed_account("other@example.com", PASSWORD, false).await;
    app.login("other@example.com", PASSWORD).await;
    assert_eq!(count("ok"), Some(1.0));
}

#[tokio::test]
async fn requests_are_counted_by_template_and_never_by_path() {
    let recorder = recorder();
    let _guard = ::metrics::set_default_local_recorder(&recorder);
    let app = TestApp::spawn().await;

    app.server.get("/register/a-secret-token").await;
    app.server.get("/no/such/page").await;

    let text = recorder.handle().render();
    assert!(text.contains(r#"route="/register/{token}""#), "{text}");
    assert!(!text.contains("a-secret-token"), "{text}");
    assert!(!text.contains("/no/such/page"), "{text}");
    let missing = value(
        &recorder,
        "bastion_http_requests_total",
        &["route=\"<unmatched>\"", "status=\"404\""],
    );
    assert_eq!(missing, Some(1.0));
}

#[tokio::test]
async fn token_requests_are_counted_and_a_made_up_grant_is_not_a_label() {
    let recorder = recorder();
    let _guard = ::metrics::set_default_local_recorder(&recorder);
    let app = TestApp::spawn().await;

    for form in [
        vec![("grant_type", "made-up")],
        vec![
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", "nonsense"),
            ("subject_token_type", "urn:ietf:params:oauth:token-type:jwt"),
            ("resource", "no-such-client"),
        ],
    ] {
        let response = app.server.post("/api/oauth/token").form(&form).await;
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    }

    let count = |labels: &[&str]| value(&recorder, "bastion_token_requests_total", labels);
    assert_eq!(
        count(&["grant=\"unknown\"", "result=\"unsupported_grant_type\""]),
        Some(1.0)
    );
    assert_eq!(
        count(&["grant=\"token_exchange\"", "result=\"invalid_grant\""]),
        Some(1.0)
    );
    assert_eq!(
        value(
            &recorder,
            "bastion_exchange_refusals_total",
            &["stage=\"client\""]
        ),
        Some(1.0)
    );
    assert!(!recorder.handle().render().contains("made-up"));
}

#[tokio::test]
async fn samples_say_what_expires_and_when_but_not_whose_it_is() {
    let recorder = recorder();
    let _guard = ::metrics::set_default_local_recorder(&recorder);
    let app = TestApp::from_builder(
        Inner::builder().configure(|config| config.api_tokens.enabled = true),
    )
    .await;
    let admin = app.seed_account(EMAIL, PASSWORD, true).await;
    token(&app, admin.id, "deploy-script").await;
    let now = app.state.db.clock().now().as_second() as f64;

    sample(&app.state).await.unwrap();

    let at = value(
        &recorder,
        "bastion_expiration_timestamp_seconds",
        &["kind=\"api_token\"", "name=\"deploy-script\""],
    )
    .unwrap();
    assert!((at - now - DAY.as_secs_f64() * 5.0).abs() < 60.0, "{at}");
    assert_eq!(value(&recorder, "bastion_build_info", &[]), Some(1.0));
    assert_eq!(
        value(&recorder, "bastion_ceiling_file_errors", &[]),
        Some(0.0)
    );
    assert!(
        value(
            &recorder,
            "bastion_signing_key_rotation_timestamp_seconds",
            &[]
        )
        .is_some()
    );

    let text = recorder.handle().render();
    assert!(!text.contains(EMAIL), "{text}");
    assert!(!text.contains(&admin.id.to_string()), "{text}");
}

#[tokio::test]
async fn samples_say_which_client_a_token_is_for() {
    let recorder = recorder();
    let _guard = ::metrics::set_default_local_recorder(&recorder);
    let app = TestApp::from_builder(
        Inner::builder().configure(|config| config.client_tokens.enabled = true),
    )
    .await;
    let admin = app.seed_account(EMAIL, PASSWORD, true).await;
    app.register_client("registry", "registry.example.com", "Registry", false)
        .await;
    let new = NewClientToken {
        client: "registry".into(),
        created_by: admin.id,
        name: "nightly-mirror".into(),
        scope: "read".parse().unwrap(),
        grants: Vec::new(),
        ttl: Some(DAY * 5),
    };
    client_tokens::issue(&app.state.config.client_tokens, &app.state.db, new)
        .await
        .unwrap();

    sample(&app.state).await.unwrap();

    let found = value(
        &recorder,
        "bastion_expiration_timestamp_seconds",
        &[
            "kind=\"client_token\"",
            "name=\"nightly-mirror\"",
            "client=\"registry\"",
        ],
    );
    assert!(found.is_some(), "{}", recorder.handle().render());
    let text = recorder.handle().render();
    assert!(!text.contains(&admin.id.to_string()), "{text}");
}

#[tokio::test]
async fn what_is_revoked_leaves_the_metrics() {
    // As the server's, but quicker to forget.
    let recorder = PrometheusBuilder::new()
        .idle_timeout(MetricKindMask::GAUGE, Some(Duration::from_millis(50)))
        .build_recorder();
    let _guard = ::metrics::set_default_local_recorder(&recorder);
    let app = TestApp::from_builder(
        Inner::builder().configure(|config| config.api_tokens.enabled = true),
    )
    .await;
    let admin = app.seed_account(EMAIL, PASSWORD, true).await;
    token(&app, admin.id, "old-script").await;

    sample(&app.state).await.unwrap();
    assert!(recorder.handle().render().contains("old-script"));

    for held in app.state.db.api_tokens().list().await.unwrap() {
        app.state.db.api_tokens().revoke(held.id).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    sample(&app.state).await.unwrap();

    let text = recorder.handle().render();
    assert!(!text.contains("old-script"), "{text}");
    assert!(text.contains("bastion_build_info"), "{text}");
}

#[tokio::test]
async fn an_address_in_use_is_no_reason_to_stop() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    assert!(!serve(taken.local_addr().unwrap()));
}

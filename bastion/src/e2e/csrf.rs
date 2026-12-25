//! CSRF protection in the running application.

use http::{StatusCode, header::ORIGIN};

use super::support::TestApp;

const PASSWORD: &str = "correct-horse-battery-staple";

#[tokio::test]
async fn a_form_must_come_from_our_origin_with_its_sessions_token() {
    let mut app = TestApp::spawn().await;
    app.seed_account("alice@example.com", PASSWORD, true).await;
    app.seed_account("bob@example.com", PASSWORD, true).await;
    app.login("bob@example.com", PASSWORD).await;
    let bobs = app.csrf();
    app.server.clear_cookies();
    app.login("alice@example.com", PASSWORD).await;
    let alices = app.csrf();

    let post = async |origin: &str, csrf: &str| {
        let mut request = app
            .server
            .post("/account/@me/display-name")
            .form(&[("display_name", "Alice"), ("csrf", csrf)]);
        request = request
            .clear_headers()
            .add_header(ORIGIN, origin.to_owned());
        request.expect_failure().await.status_code()
    };
    let ours = app.state.config.server.origin.clone();

    assert_eq!(post(&ours, &bobs).await, StatusCode::BAD_REQUEST);
    assert_eq!(post(&ours, "").await, StatusCode::BAD_REQUEST);
    assert_eq!(
        post("https://evil.example.com", &alices).await,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn signing_in_from_another_origin_is_refused() {
    let app = TestApp::spawn().await;
    app.seed_account("alice@example.com", PASSWORD, false).await;

    let response = app
        .server
        .post("/login")
        .clear_headers()
        .add_header(ORIGIN, "https://evil.example.com")
        .form(&[
            ("email", "alice@example.com"),
            ("password", PASSWORD),
            ("via", "password"),
            ("csrf", ""),
        ])
        .expect_failure()
        .await;

    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
}

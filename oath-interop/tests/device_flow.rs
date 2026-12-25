//! The `oath` client's device authorization flow (RFC 8628) against Bastion.

use std::time::Duration;

use bastion::testing::TestApp;
use http::StatusCode;
use oath::Error;
use oath_interop::{Idp, csrf_field};
use oath_types::ScopeSet;
use oath_types::token::OAuthErrorCode;

/// An IdP whose devices may poll as fast as they like, and a signed-in person.
///
/// `oath` waits at least a second between polls, whatever the server asks for, so the
/// tests take about that long.
async fn idp() -> Idp {
    let mut idp = Idp::new(TestApp::builder().configure(|config| {
        config.oauth.device_poll_interval = Duration::ZERO;
    }))
    .await;
    idp.app.allow_device_flow(Idp::PUBLIC.client_id).await;
    idp.app.allow_device_flow(Idp::CONFIDENTIAL.client_id).await;
    idp.browser_login().await;
    idp
}

/// The person enters `user_code` on the device page and answers it.
async fn answer(idp: &mut Idp, user_code: &str, action: &str) {
    let page = format!("{}/device?user_code={user_code}", idp.origin());
    let visit = idp.browser.get(page).await.expect("the device page");
    assert_eq!(visit.response.status, StatusCode::OK);

    let form = format!("{}/device", idp.origin());
    let csrf = csrf_field(&visit).expect("a token in the device form");
    let visit = idp
        .browser
        .post_form(
            &form.parse::<http::Uri>().unwrap(),
            &[
                ("user_code", user_code),
                ("action", action),
                ("csrf", &csrf),
            ],
        )
        .await
        .expect("the answer");
    assert_eq!(visit.response.status, StatusCode::OK);
}

#[tokio::test]
async fn a_device_signs_in_through_a_person() {
    let mut idp = idp().await;
    let endpoint = idp
        .endpoint_builder(Idp::PUBLIC.client_id)
        .await
        .build()
        .expect("endpoint builds");
    assert!(
        endpoint.device_uri().is_some(),
        "discovery names the endpoint"
    );

    let scope: ScopeSet = "openid email".parse().unwrap();
    let auth = endpoint
        .start_device_flow(Some(scope.clone()))
        .await
        .expect("the device authorization request");
    assert!(
        auth.verification_uri.ends_with("/device"),
        "{}",
        auth.verification_uri
    );
    assert!(
        auth.verification_uri_complete
            .as_deref()
            .is_some_and(|uri| uri.ends_with(&auth.user_code)),
        "{:?}",
        auth.verification_uri_complete
    );

    // The device polls while the person answers: its first poll is a second away, and finds
    // nobody. The next finds the answer.
    let polling = tokio::spawn({
        let endpoint = endpoint.clone();
        let auth = auth.clone();
        async move { endpoint.poll_device_token(&auth).await }
    });
    tokio::time::sleep(Duration::from_millis(1500)).await;
    answer(&mut idp, &auth.user_code, "allow").await;

    let tokens = polling.await.unwrap().expect("the device collects tokens");
    assert_eq!(tokens.scope, Some(scope));
    assert!(tokens.refresh_token.is_some());
    assert!(tokens.id_token.is_some());

    // The access token is Alice's.
    let info = idp
        .get("/api/oauth/userinfo", Some(tokens.access_token.revealed()))
        .await;
    assert_eq!(info.status, StatusCode::OK);
    let info: serde_json::Value = serde_json::from_slice(&info.body).unwrap();
    assert_eq!(info["email"], Idp::EMAIL);
}

#[tokio::test]
async fn a_confidential_device_client_signs_in() {
    let mut idp = idp().await;
    let endpoint = idp
        .endpoint_builder(Idp::CONFIDENTIAL.client_id)
        .await
        .build()
        .expect("endpoint builds");

    let auth = endpoint.start_device_flow(None).await.expect("start");
    answer(&mut idp, &auth.user_code, "allow").await;

    let tokens = endpoint.poll_device_token(&auth).await.expect("tokens");
    assert!(tokens.access_token.revealed().len() > 20);
}

#[tokio::test]
async fn a_refused_device_is_told_so() {
    let mut idp = idp().await;
    let endpoint = idp
        .endpoint_builder(Idp::PUBLIC.client_id)
        .await
        .build()
        .expect("endpoint builds");

    let auth = endpoint.start_device_flow(None).await.expect("start");
    answer(&mut idp, &auth.user_code, "deny").await;

    match endpoint.poll_device_token(&auth).await {
        Err(Error::TokenError(response)) => {
            assert_eq!(response.code, OAuthErrorCode::AccessDenied);
        }
        other => panic!("expected access_denied, got {other:?}"),
    }
}

#[tokio::test]
async fn an_expired_device_is_told_so() {
    let idp = Idp::new(TestApp::builder().configure(|config| {
        config.oauth.device_poll_interval = Duration::ZERO;
        config.oauth.device_code_ttl = Duration::from_millis(1);
    }))
    .await;
    idp.app.allow_device_flow(Idp::PUBLIC.client_id).await;
    let endpoint = idp
        .endpoint_builder(Idp::PUBLIC.client_id)
        .await
        .build()
        .expect("endpoint builds");

    let auth = endpoint.start_device_flow(None).await.expect("start");
    // The client's own deadline is the server's `expires_in`, a whole number of seconds
    // which is zero here, so it gives up before it asks. Ask once, as a device which
    // slept through the expiry would.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let request = oath_types::grant::DeviceCodeRequest::new(auth.device_code.clone());
    match endpoint.exchange(request).await {
        Err(Error::TokenError(response)) => {
            assert_eq!(response.code.as_str(), "expired_token");
        }
        other => panic!("expected expired_token, got {other:?}"),
    }
}

#[tokio::test]
async fn a_device_which_never_gets_an_answer_gives_up() {
    let idp = Idp::new(TestApp::builder().configure(|config| {
        config.oauth.device_poll_interval = Duration::ZERO;
        config.oauth.device_code_ttl = Duration::from_secs(2);
    }))
    .await;
    idp.app.allow_device_flow(Idp::PUBLIC.client_id).await;
    let endpoint = idp
        .endpoint_builder(Idp::PUBLIC.client_id)
        .await
        .build()
        .expect("endpoint builds");

    let auth = endpoint.start_device_flow(None).await.expect("start");
    assert_eq!(auth.expires_in, 2);

    // Its own deadline, from the server's `expires_in`, ends the polling.
    match endpoint.poll_device_token(&auth).await {
        Err(Error::DeviceFlowTimeout) => {}
        // Or the server's: whichever of the two is reached first.
        Err(Error::TokenError(response)) => {
            assert_eq!(response.code.as_str(), "expired_token");
        }
        other => panic!("expected the flow to give up, got {other:?}"),
    }
}

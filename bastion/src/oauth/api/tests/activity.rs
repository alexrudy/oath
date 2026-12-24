use super::publishers::{publisher_fixture, target_fixture};
use super::*;

// ------------------------------------------------------------------------
// GET /api/trusted-publishers/{pid}/activity, and the same under a client
// ------------------------------------------------------------------------

const ACTIVITY: [&str; 2] = [
    "/api/trusted-publishers/00000000-0000-7000-8000-000000000001/activity",
    "/api/clients/app/trusted-publishers/00000000-0000-7000-8000-000000000001/activity",
];

/// The publisher's history, which both paths must agree on.
async fn activity(fx: &Fixture) -> Vec<Value> {
    let mut histories = Vec::new();
    for path in ACTIVITY {
        let response = fx.script(Method::GET, path).await.await;
        assert_eq!(response.status_code(), StatusCode::OK, "{path}");
        histories.push(response.json::<Vec<Value>>());
    }
    assert_eq!(histories[0], histories[1]);
    histories.remove(0)
}

#[tokio::test]
async fn an_unused_publisher_has_no_activity() {
    let fx = target_fixture().await;

    assert!(activity(&fx).await.is_empty());
}

#[tokio::test]
async fn activity_of_an_unknown_publisher_is_404() {
    let fx = publisher_fixture().await;
    let path = format!("/api/trusted-publishers/{}/activity", Uuid::now_v7());

    let response = fx.script(Method::GET, &path).await.await;

    assert_error(&response, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn activity_shows_an_exchange_without_either_token() {
    let fx = target_fixture().await;
    let subject_token = KeySet::trusted().token("http://localhost", "used");
    let exchange = fx.exchange(&subject_token, None).await;
    assert_eq!(
        exchange.status_code(),
        StatusCode::OK,
        "{}",
        exchange.text()
    );
    let access_token = exchange.json::<Value>()["access_token"]
        .as_str()
        .expect("an access token")
        .to_owned();

    let history = activity(&fx).await;

    assert_eq!(history.len(), 1);
    assert_eq!(history[0]["publisher"], TARGET);
    assert_eq!(history[0]["jti"], "used");
    assert_eq!(
        history[0]["presented"]["subject"],
        "repo:me/repo:ref:refs/heads/main"
    );
    assert_eq!(history[0]["minted"]["scope"], "publish read");

    // Neither token, nor the signature which would let one be rebuilt.
    let text = Value::from(history).to_string();
    for token in [subject_token, access_token] {
        let signature = token.rsplit('.').next().expect("a signature");
        assert!(!text.contains(signature), "{text}");
    }
}

#[tokio::test]
async fn activity_includes_an_exchange_refused_for_its_scope() {
    let fx = target_fixture().await;
    let subject_token = KeySet::trusted().token("http://localhost", "greedy");
    let exchange = fx.exchange(&subject_token, Some("admin")).await;
    assert_error(&exchange, StatusCode::BAD_REQUEST);

    let history = activity(&fx).await;

    assert_eq!(history.len(), 1);
    assert_eq!(history[0]["jti"], "greedy");
    assert!(history[0]["minted"].is_null(), "{}", history[0]);
}

/// Anyone holding a used token can present it again and again, so recording
/// that would let them fill the database.
#[tokio::test]
async fn replaying_a_token_adds_nothing_to_the_activity() {
    let fx = target_fixture().await;
    let subject_token = KeySet::trusted().token("http://localhost", "twice");
    fx.exchange(&subject_token, None).await;
    let before = activity(&fx).await;
    assert_eq!(before.len(), 1);

    for _ in 0..3 {
        let replay = fx.exchange(&subject_token, None).await;
        assert_error(&replay, StatusCode::BAD_REQUEST);
    }

    let after = activity(&fx).await;
    assert_eq!(after.len(), 1, "{after:?}");
    assert_eq!(after[0]["minted"], before[0]["minted"]);
}

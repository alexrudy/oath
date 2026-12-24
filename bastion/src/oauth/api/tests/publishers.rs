use super::*;

// ------------------------------------------------------------------------
// POST /api/clients/{id}/trusted-publishers
//
// A publisher is held to the same rules as one made with the web form.
// ------------------------------------------------------------------------

/// A server with a client named `app`.
pub(super) async fn publisher_fixture() -> Fixture {
    let fx = Fixture::new().await;
    fx.confidential("app").await;
    fx
}

/// Assert that creating a publisher from `body` is a `400` which stores nothing.
async fn assert_publisher_refused(body: Value) {
    let fx = publisher_fixture().await;

    let response = fx
        .script(Method::POST, "/api/clients/app/trusted-publishers")
        .await
        .json(&body)
        .await;

    assert_error(&response, StatusCode::BAD_REQUEST);
    assert!(fx.publishers("app").await.is_empty(), "{body}");
}

#[tokio::test]
async fn creating_a_publisher_is_201_and_stores_it() {
    let fx = publisher_fixture().await;
    let path = "/api/clients/app/trusted-publishers";

    let response = fx
        .script(Method::POST, path)
        .await
        .json(&new_publisher())
        .await;

    assert_eq!(
        response.status_code(),
        StatusCode::CREATED,
        "{}",
        response.text()
    );
    let stored = fx.publishers("app").await;
    assert_eq!(stored.len(), 1);
    let publisher = &stored[0];
    assert_eq!(publisher.client_id, "app");
    assert_eq!(publisher.issuer, TrustedIssuer::GITHUB);
    assert_eq!(
        publisher.claims,
        [("repository".to_string(), "me/repo".to_string())].into()
    );
    assert_eq!(publisher.scopes.to_string(), "publish read");
    assert_eq!(publisher.lifetime, Duration::from_secs(600));

    let created: Value = response.json();
    assert_eq!(
        created,
        json!({
            "id": publisher.id,
            "issuer": "github",
            "claims": [{ "key": "repository", "value": "me/repo" }],
            "scope": "publish read",
            "lifetime": 600,
        })
    );
    let listed = fx.script(Method::GET, path).await.await;
    assert_eq!(listed.json::<Value>(), json!([created]));
}

#[tokio::test]
async fn creating_a_publisher_accepts_a_client_id_matching_the_path() {
    let fx = publisher_fixture().await;
    let mut body = new_publisher();
    body["client_id"] = "app".into();

    let response = fx
        .script(Method::POST, "/api/clients/app/trusted-publishers")
        .await
        .json(&body)
        .await;

    assert_eq!(
        response.status_code(),
        StatusCode::CREATED,
        "{}",
        response.text()
    );
    assert_eq!(fx.publishers("app").await.len(), 1);
}

#[tokio::test]
async fn creating_a_publisher_for_another_client_than_the_paths_is_400() {
    let fx = publisher_fixture().await;
    fx.public("other").await;
    let mut body = new_publisher();
    body["client_id"] = "other".into();

    let response = fx
        .script(Method::POST, "/api/clients/app/trusted-publishers")
        .await
        .json(&body)
        .await;

    assert_error(&response, StatusCode::BAD_REQUEST);
    assert!(fx.publishers("app").await.is_empty());
    assert!(fx.publishers("other").await.is_empty());
}

#[tokio::test]
async fn creating_a_publisher_for_an_unknown_client_is_404() {
    let fx = publisher_fixture().await;

    let response = fx
        .script(Method::POST, "/api/clients/ghost/trusted-publishers")
        .await
        .json(&new_publisher())
        .await;

    assert!(
        fx.publishers("ghost").await.is_empty(),
        "stored a publisher for a client which does not exist"
    );
    assert_error(&response, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_publisher_body_missing_a_field_is_a_400_with_a_json_error() {
    assert_publisher_refused(json!({ "issuer": "github" })).await;
}

#[tokio::test]
async fn a_publisher_with_an_unknown_issuer_is_refused() {
    let mut body = new_publisher();
    body["issuer"] = "gitlab".into();

    assert_publisher_refused(body).await;
}

#[tokio::test]
async fn a_publisher_with_an_issuer_this_server_does_not_trust_is_refused() {
    // The default configuration enables no issuer.
    let app = TestApp::spawn().await;
    let server = TestServer::new(app.router.clone()).expect("test server");
    let fx = Fixture { app, server };
    fx.confidential("app").await;

    let response = fx
        .script(Method::POST, "/api/clients/app/trusted-publishers")
        .await
        .json(&new_publisher())
        .await;

    assert_error(&response, StatusCode::BAD_REQUEST);
    assert!(fx.publishers("app").await.is_empty());
}

/// It would trust every workload its issuer vouches for.
#[tokio::test]
async fn a_publisher_requiring_no_claims_is_refused() {
    let mut body = new_publisher();
    body["claims"] = json!([]);

    assert_publisher_refused(body).await;
}

/// SCOPES.md, "What keeps them reserved".
#[tokio::test]
async fn a_publisher_with_a_reserved_scope_is_refused() {
    let mut body = new_publisher();
    body["scope"] = format!("publish {SCOPE}").into();

    assert_publisher_refused(body).await;
}

#[tokio::test]
async fn a_publisher_with_a_blank_claim_is_refused() {
    let mut body = new_publisher();
    body["claims"] = json!([{ "key": "repository", "value": " " }]);

    assert_publisher_refused(body).await;
}

#[tokio::test]
async fn a_publisher_naming_a_claim_twice_is_refused() {
    let mut body = new_publisher();
    body["claims"] = json!([
        { "key": "repository", "value": "me/repo" },
        { "key": "repository", "value": "me/other" },
    ]);

    assert_publisher_refused(body).await;
}

#[tokio::test]
async fn a_publisher_with_a_lifetime_over_a_day_is_refused() {
    let mut body = new_publisher();
    body["lifetime"] = (24 * 60 * 60 + 1).into();

    assert_publisher_refused(body).await;
}

// ------------------------------------------------------------------------
// GET, PUT, DELETE /api/clients/{id}/trusted-publishers/{pid}
// ------------------------------------------------------------------------

const TARGET_PATH: &str =
    "/api/clients/app/trusted-publishers/00000000-0000-7000-8000-000000000001";

/// A server where `app` has the publisher [`TARGET`].
pub(super) async fn target_fixture() -> Fixture {
    let fx = publisher_fixture().await;
    fx.store_target("app").await;
    fx
}

/// Assert that changing the publisher to `body` is a `400` which changes nothing.
async fn assert_change_refused(body: Value) {
    let fx = target_fixture().await;
    let before = format!("{:?}", fx.target().await);

    let response = fx.script(Method::PUT, TARGET_PATH).await.json(&body).await;

    assert_error(&response, StatusCode::BAD_REQUEST);
    assert_eq!(format!("{:?}", fx.target().await), before, "{body}");
}

#[tokio::test]
async fn inspecting_a_publisher_shows_its_settings() {
    let fx = target_fixture().await;

    let response = fx.script(Method::GET, TARGET_PATH).await.await;

    assert_eq!(response.status_code(), StatusCode::OK);
    assert_eq!(
        response.json::<Value>(),
        json!({
            "id": TARGET,
            "issuer": "github",
            "claims": [{ "key": "repository", "value": "me/repo" }],
            "scope": "publish read",
            "lifetime": 600,
        })
    );
}

/// Whether the publisher does not exist, or belongs to another client.
#[tokio::test]
async fn a_publisher_the_client_does_not_have_is_404_and_untouched() {
    let fx = publisher_fixture().await;
    fx.public("other").await;
    fx.store_target("other").await;
    let before = format!("{:?}", fx.target().await);
    let missing = format!("/api/clients/app/trusted-publishers/{}", Uuid::now_v7());
    let ghost = format!("/api/clients/ghost/trusted-publishers/{TARGET}");

    for path in [TARGET_PATH, &missing, &ghost] {
        for (method, suffix) in [
            (Method::GET, ""),
            (Method::PUT, ""),
            (Method::DELETE, ""),
            (Method::GET, "/activity"),
        ] {
            let response = fx
                .script(method.clone(), &format!("{path}{suffix}"))
                .await
                .json(&publisher_change())
                .await;

            let error = assert_error(&response, StatusCode::NOT_FOUND);
            assert_eq!(error["error"], "not_found", "{method} {path}{suffix}");
        }
    }

    assert_eq!(format!("{:?}", fx.target().await), before);
}

/// API.md, "Errors": everything under `/api` answers errors with JSON.
#[tokio::test]
async fn a_publisher_id_that_is_not_a_uuid_is_a_json_error() {
    let fx = publisher_fixture().await;
    let path = "/api/clients/app/trusted-publishers/nonsense";

    for (method, path) in [
        (Method::GET, path.to_string()),
        (Method::PUT, path.to_string()),
        (Method::DELETE, path.to_string()),
        (Method::GET, format!("{path}/activity")),
        (
            Method::GET,
            "/api/trusted-publishers/nonsense/activity".to_string(),
        ),
    ] {
        let response = fx
            .script(method.clone(), &path)
            .await
            .json(&publisher_change())
            .await;

        let error = assert_error(&response, StatusCode::BAD_REQUEST);
        assert_eq!(error["error"], "invalid_request", "{method} {path}");
    }
}

#[tokio::test]
async fn changing_a_publisher_replaces_its_settings() {
    let fx = target_fixture().await;
    let created_at = fx.target().await.expect("stored").created_at;

    let response = fx
        .script(Method::PUT, TARGET_PATH)
        .await
        .json(&publisher_change())
        .await;

    assert_eq!(
        response.status_code(),
        StatusCode::OK,
        "{}",
        response.text()
    );
    let expected = json!({
        "id": TARGET,
        "issuer": "github",
        "claims": [{ "key": "environment", "value": "release" }],
        "scope": "publish",
        "lifetime": 300,
    });
    assert_eq!(response.json::<Value>(), expected);
    let inspect = fx.script(Method::GET, TARGET_PATH).await.await;
    assert_eq!(inspect.json::<Value>(), expected);
    assert_eq!(fx.target().await.expect("stored").created_at, created_at);
}

/// A `PUT` of what is already there succeeds, so provisioning can be re-run.
#[tokio::test]
async fn putting_back_what_was_inspected_changes_nothing() {
    let fx = target_fixture().await;
    let current = fx
        .script(Method::GET, TARGET_PATH)
        .await
        .await
        .json::<Value>();

    let response = fx
        .script(Method::PUT, TARGET_PATH)
        .await
        .json(&current)
        .await;

    assert_eq!(
        response.status_code(),
        StatusCode::OK,
        "{}",
        response.text()
    );
    assert_eq!(response.json::<Value>(), current);
}

#[tokio::test]
async fn a_claims_value_can_be_changed() {
    let fx = target_fixture().await;
    let mut body = publisher_change();
    body["claims"] = json!([{ "key": "repository", "value": "me/moved" }]);

    let response = fx.script(Method::PUT, TARGET_PATH).await.json(&body).await;

    assert_eq!(
        response.status_code(),
        StatusCode::OK,
        "{}",
        response.text()
    );
    assert_eq!(
        fx.target().await.expect("stored").claims,
        [("repository".to_string(), "me/moved".to_string())].into()
    );
}

#[tokio::test]
async fn a_change_may_not_move_the_publisher_to_another_id_or_client() {
    for (field, value) in [
        ("id", Uuid::now_v7().to_string()),
        ("client_id", "other".to_string()),
    ] {
        let mut body = publisher_change();
        body[field] = value.into();

        assert_change_refused(body).await;
    }
}

#[tokio::test]
async fn a_change_to_an_unknown_issuer_is_refused() {
    let mut body = publisher_change();
    body["issuer"] = "gitlab".into();

    assert_change_refused(body).await;
}

#[tokio::test]
async fn a_change_to_an_issuer_this_server_does_not_trust_is_refused() {
    // The default configuration enables no issuer.
    let app = TestApp::spawn().await;
    let server = TestServer::new(app.router.clone()).expect("test server");
    let fx = Fixture { app, server };
    fx.confidential("app").await;
    fx.store_target("app").await;
    let mut body = publisher_change();
    body["issuer"] = "github".into();

    let response = fx.script(Method::PUT, TARGET_PATH).await.json(&body).await;

    assert_error(&response, StatusCode::BAD_REQUEST);
    assert_eq!(
        fx.target().await.expect("stored").scopes.to_string(),
        "publish read"
    );
}

#[tokio::test]
async fn a_change_adding_a_reserved_scope_is_refused() {
    let mut body = publisher_change();
    body["scope"] = format!("publish {SCOPE}").into();

    assert_change_refused(body).await;
}

#[tokio::test]
async fn a_change_to_a_lifetime_over_a_day_is_refused() {
    let mut body = publisher_change();
    body["lifetime"] = (24 * 60 * 60 + 1).into();

    assert_change_refused(body).await;
}

#[tokio::test]
async fn a_change_with_a_blank_claim_is_refused() {
    let mut body = publisher_change();
    body["claims"] = json!([{ "key": "environment", "value": " " }]);

    assert_change_refused(body).await;
}

#[tokio::test]
async fn a_change_removing_every_claim_is_refused() {
    let mut body = publisher_change();
    body["claims"] = json!([]);

    assert_change_refused(body).await;
}

#[tokio::test]
async fn a_change_missing_a_field_is_a_400_with_a_json_error() {
    assert_change_refused(json!({ "lifetime": 300 })).await;
}

#[tokio::test]
async fn deleting_a_publisher_removes_it_alone() {
    let fx = target_fixture().await;
    fx.store_publisher("app").await;

    let response = fx.script(Method::DELETE, TARGET_PATH).await.await;

    assert_eq!(
        response.status_code(),
        StatusCode::NO_CONTENT,
        "{}",
        response.text()
    );
    assert_eq!(response.text(), "");
    assert!(fx.target().await.is_none());
    assert_eq!(fx.publishers("app").await.len(), 1);
    assert!(fx.stored("app").await.is_some());
    let again = fx.script(Method::DELETE, TARGET_PATH).await.await;
    assert_error(&again, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_change_may_not_make_a_publisher_the_same_as_another() {
    let fx = target_fixture().await;
    let body = |repository: &str| {
        json!({
            "claims": [{ "key": "repository", "value": repository }],
            "scope": "publish",
            "lifetime": 600,
        })
    };
    let created = fx
        .script(Method::POST, "/api/clients/app/trusted-publishers")
        .await
        .json(&json!({
            "issuer": "github",
            "claims": [{ "key": "repository", "value": "me/other" }],
            "scope": "publish",
            "lifetime": 600,
        }))
        .await;
    assert_eq!(created.status_code(), StatusCode::CREATED);
    let other = created.json::<Value>()["id"].clone();
    let before = format!("{:?}", fx.target().await);

    for path in [
        TARGET_PATH.to_owned(),
        format!("{TARGET_PATH}?dry_run=true"),
    ] {
        let refused = fx
            .script(Method::PUT, &path)
            .await
            .json(&body("me/other"))
            .await;
        assert_eq!(refused.status_code(), StatusCode::CONFLICT, "{path}");
        assert_eq!(refused.json::<Value>()["publisher_id"], other, "{path}");
    }
    assert_eq!(format!("{:?}", fx.target().await), before);
}

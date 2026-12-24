use super::*;

// ------------------------------------------------------------------------
// Who may call (API.md, "Authentication" and section 4)
// ------------------------------------------------------------------------

/// Every endpoint in this module, with a body if it takes one. Made in this
/// order against a client named `app`, each succeeds for an administrator.
fn endpoints() -> [(Method, &'static str, Option<Value>, StatusCode); 17] {
    [
        (Method::GET, "/api/clients", None, StatusCode::OK),
        (
            Method::POST,
            "/api/clients",
            Some(registration("one")),
            StatusCode::CREATED,
        ),
        (
            Method::POST,
            "/api/client/register",
            Some(registration("two")),
            StatusCode::CREATED,
        ),
        (
            Method::PUT,
            "/api/clients/three",
            Some(registration("three")),
            StatusCode::CREATED,
        ),
        (Method::GET, "/api/clients/app", None, StatusCode::OK),
        (
            Method::GET,
            "/api/clients/app/trusted-publishers",
            None,
            StatusCode::OK,
        ),
        (
            Method::POST,
            "/api/clients/app/trusted-publishers",
            Some(another_publisher()),
            StatusCode::CREATED,
        ),
        (
            Method::GET,
            "/api/clients/app/trusted-publishers/00000000-0000-7000-8000-000000000001",
            None,
            StatusCode::OK,
        ),
        (
            Method::PUT,
            "/api/clients/app/trusted-publishers/00000000-0000-7000-8000-000000000001",
            Some(publisher_change()),
            StatusCode::OK,
        ),
        (
            Method::GET,
            "/api/clients/app/trusted-publishers/00000000-0000-7000-8000-000000000001/activity",
            None,
            StatusCode::OK,
        ),
        (
            Method::GET,
            "/api/trusted-publishers/00000000-0000-7000-8000-000000000001/activity",
            None,
            StatusCode::OK,
        ),
        (
            Method::DELETE,
            "/api/clients/app/trusted-publishers/00000000-0000-7000-8000-000000000001",
            None,
            StatusCode::NO_CONTENT,
        ),
        (
            Method::PUT,
            "/api/clients/app/publisher-ceiling",
            Some(ceiling()),
            StatusCode::OK,
        ),
        (
            Method::GET,
            "/api/clients/app/publisher-ceiling",
            None,
            StatusCode::OK,
        ),
        (
            Method::DELETE,
            "/api/clients/app/publisher-ceiling",
            None,
            StatusCode::NO_CONTENT,
        ),
        (
            Method::POST,
            "/api/clients/app/secret",
            None,
            StatusCode::OK,
        ),
        (
            Method::DELETE,
            "/api/clients/app",
            None,
            StatusCode::NO_CONTENT,
        ),
    ]
}

/// Assert that every endpoint refuses a request carrying `credential`, and
/// that nothing changes. The requests are JSON, so that a session is judged
/// on who it is and not on what it sends.
async fn assert_all_refused(
    fx: &Fixture,
    status: StatusCode,
    expected_challenge: Option<&str>,
    credential: impl Fn(TestRequest) -> TestRequest,
) {
    let secret = fx.confidential("app").await;
    fx.store_target("app").await;
    let publishers = fx.publishers("app").await;

    for (method, path, body, _) in endpoints() {
        let request = credential(fx.server.method(method.clone(), path));
        let response = request.json(&body).await;

        assert_eq!(
            response.status_code(),
            status,
            "{method} {path}: {}",
            response.text()
        );
        assert!(
            response.json::<Value>()["error"].is_string(),
            "{method} {path}"
        );
        assert_eq!(
            challenge(&response).as_deref(),
            expected_challenge,
            "{method} {path}"
        );
    }

    fx.assert_only_app(&secret).await;
    // Nothing was added, removed or changed.
    assert_eq!(
        format!("{:?}", fx.publishers("app").await),
        format!("{publishers:?}")
    );
}

#[tokio::test]
async fn no_credential_is_401() {
    let fx = Fixture::new().await;

    assert_all_refused(&fx, StatusCode::UNAUTHORIZED, Some("Bearer"), |r| r).await;
}

#[tokio::test]
async fn a_bad_bearer_token_is_401_even_beside_an_administrators_session() {
    let mut fx = Fixture::new().await;
    fx.sign_in(true).await;

    assert_all_refused(
        &fx,
        StatusCode::UNAUTHORIZED,
        Some(r#"Bearer error="invalid_token""#),
        |r| r.authorization_bearer("garbage"),
    )
    .await;
}

#[tokio::test]
async fn a_session_that_is_not_an_administrators_is_403() {
    let mut fx = Fixture::new().await;
    fx.sign_in(false).await;

    assert_all_refused(&fx, StatusCode::FORBIDDEN, None, |r| r).await;
}

#[tokio::test]
async fn a_users_token_is_403_whatever_its_scope() {
    let fx = Fixture::new().await;
    // Even an administrator's own token, claiming the scope.
    let admin = fx.app.seed_account(EMAIL, PASSWORD, true).await;
    let token = fx.token(&admin.id.to_string(), "app", SCOPE).await;

    assert_all_refused(&fx, StatusCode::FORBIDDEN, Some(INSUFFICIENT_SCOPE), |r| {
        r.authorization_bearer(&token)
    })
    .await;
}

#[tokio::test]
async fn a_publishers_token_is_403_whatever_its_scope() {
    let fx = Fixture::new().await;
    let publisher = publisher("app");
    fx.app
        .state
        .db
        .trusted_publishers()
        .store(&publisher)
        .await
        .expect("store publisher");
    let token = fx.token(&publisher.subject(), "app", SCOPE).await;

    assert_all_refused(&fx, StatusCode::FORBIDDEN, Some(INSUFFICIENT_SCOPE), |r| {
        r.authorization_bearer(&token)
    })
    .await;
}

#[tokio::test]
async fn a_local_token_without_the_clients_scope_is_403() {
    let fx = Fixture::new().await;
    let token = fx
        .token(LOCAL_SUBJECT, LOCAL_AUDIENCE, "bastion:admin:accounts")
        .await;

    assert_all_refused(&fx, StatusCode::FORBIDDEN, Some(INSUFFICIENT_SCOPE), |r| {
        r.authorization_bearer(&token)
    })
    .await;
}

#[tokio::test]
async fn a_local_token_with_the_scope_may_call_every_endpoint() {
    let fx = Fixture::new().await;
    fx.confidential("app").await;
    fx.store_target("app").await;

    for (method, path, body, status) in endpoints() {
        // A bearer token needs no CSRF token, nor a content type.
        let mut request = fx.script(method.clone(), path).await;
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.await;

        assert_eq!(
            response.status_code(),
            status,
            "{method} {path}: {}",
            response.text()
        );
    }
}

#[tokio::test]
async fn an_administrators_session_may_call_every_endpoint() {
    let mut fx = Fixture::new().await;
    fx.sign_in(true).await;
    fx.confidential("app").await;
    fx.store_target("app").await;

    for (method, path, body, status) in endpoints() {
        let request = fx.server.method(method.clone(), path);
        let response = match body {
            Some(body) => request.json(&body),
            None => request.content_type("application/json"),
        }
        .await;

        assert_eq!(
            response.status_code(),
            status,
            "{method} {path}: {}",
            response.text()
        );
    }
}

#[tokio::test]
async fn a_session_may_only_change_things_with_a_json_content_type() {
    let mut fx = Fixture::new().await;
    fx.sign_in(true).await;
    let secret = fx.confidential("app").await;
    fx.store_target("app").await;
    let publishers = format!("{:?}", fx.publishers("app").await);

    for (method, path, ..) in endpoints() {
        if method == Method::GET {
            continue;
        }

        let form = fx
            .server
            .method(method.clone(), path)
            .form(&[("client_id", "intruder"), ("domain", DOMAIN)])
            .await;
        assert_error(&form, StatusCode::BAD_REQUEST);

        let bare = fx.server.method(method, path).await;
        assert_error(&bare, StatusCode::BAD_REQUEST);
    }

    fx.assert_only_app(&secret).await;
    assert_eq!(format!("{:?}", fx.publishers("app").await), publishers);
}

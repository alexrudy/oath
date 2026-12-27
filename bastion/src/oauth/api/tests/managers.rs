use super::*;

const SECRET_HEADER: &str = "bastion-service-secret";

/// A person with the role `bastion:publishers` on the confidential client `app`, a token for
/// them with the scope, and the client's secret, which the client's service sends with it.
async fn manager(fx: &Fixture) -> (String, String) {
    let secret = fx.confidential("app").await;
    let token = token_with_role(fx, "app").await;
    (token, secret)
}

/// A token issued to `app` for a person given the role on it.
async fn token_with_role(fx: &Fixture, app: &str) -> String {
    let existing = fx
        .app
        .state
        .db
        .accounts()
        .get_by_email("manager@example.com")
        .await
        .unwrap();
    let account = match existing {
        Some(account) => account,
        None => {
            fx.app
                .seed_account("manager@example.com", "pw-12345678", false)
                .await
        }
    };
    fx.app
        .state
        .db
        .account_grants()
        .set(
            account.id,
            app,
            &bastion_api::AccountGrants {
                grants: Vec::new(),
                roles: vec![crate::models::roles::PUBLISHERS_ROLE.to_owned()],
            },
            "test",
        )
        .await
        .expect("grant the role");
    fx.token(&account.id.to_string(), app, "bastion:client:publishers")
        .await
}

#[tokio::test]
async fn a_manager_reads_and_manages_publishers() {
    let fx = Fixture::new().await;
    let (token, secret) = manager(&fx).await;
    let list = "/api/clients/app/trusted-publishers";

    let created = fx
        .server
        .post(list)
        .authorization_bearer(&token)
        .add_header(SECRET_HEADER, &secret)
        .json(&new_publisher())
        .await;
    assert_eq!(
        created.status_code(),
        StatusCode::CREATED,
        "{}",
        created.text()
    );
    let id = created.json::<Value>()["id"].as_str().unwrap().to_owned();
    assert_eq!(fx.publishers("app").await.len(), 1);

    let listed = fx
        .server
        .get(list)
        .authorization_bearer(&token)
        .add_header(SECRET_HEADER, &secret)
        .await;
    assert_eq!(listed.status_code(), StatusCode::OK);
    assert_eq!(listed.json::<Value>().as_array().unwrap().len(), 1);
    let one = format!("{list}/{id}");
    let got = fx
        .server
        .get(&one)
        .authorization_bearer(&token)
        .add_header(SECRET_HEADER, &secret)
        .await;
    assert_eq!(got.status_code(), StatusCode::OK);
    let activity = fx
        .server
        .get(&format!("{one}/activity"))
        .authorization_bearer(&token)
        .add_header(SECRET_HEADER, &secret)
        .await;
    assert_eq!(activity.status_code(), StatusCode::OK);

    let mut change = new_publisher();
    change["scope"] = json!("read");
    let changed = fx
        .server
        .put(&one)
        .authorization_bearer(&token)
        .add_header(SECRET_HEADER, &secret)
        .json(&change)
        .await;
    assert_eq!(changed.status_code(), StatusCode::OK, "{}", changed.text());

    let deleted = fx
        .server
        .delete(&one)
        .authorization_bearer(&token)
        .add_header(SECRET_HEADER, &secret)
        .await;
    assert_eq!(deleted.status_code(), StatusCode::NO_CONTENT);
    assert!(fx.publishers("app").await.is_empty());
}

#[tokio::test]
async fn a_manager_reaches_only_the_clients_it_holds_the_role_on() {
    let fx = Fixture::new().await;
    let (token, secret) = manager(&fx).await;
    fx.public("other").await;
    fx.store_publisher("other").await;

    let response = fx
        .server
        .get("/api/clients/other/trusted-publishers")
        .authorization_bearer(&token)
        .add_header(SECRET_HEADER, &secret)
        .await;
    assert_eq!(response.status_code(), StatusCode::NOT_FOUND);
    let response = fx
        .server
        .post("/api/clients/other/trusted-publishers")
        .authorization_bearer(&token)
        .add_header(SECRET_HEADER, &secret)
        .json(&new_publisher())
        .await;
    assert_eq!(response.status_code(), StatusCode::NOT_FOUND);
    assert_eq!(fx.publishers("other").await.len(), 1);
}

#[tokio::test]
async fn a_manager_reaches_nothing_but_publishers() {
    let fx = Fixture::new().await;
    let (token, secret) = manager(&fx).await;
    let ceiling_before = fx
        .script(Method::GET, "/api/clients/app/publisher-ceiling")
        .await
        .await
        .json::<Value>();

    for (method, path, body) in [
        (Method::GET, "/api/clients", None),
        (Method::GET, "/api/clients/app", None),
        (
            Method::PUT,
            "/api/clients/app/publisher-ceiling",
            Some(ceiling()),
        ),
        (Method::DELETE, "/api/clients/app/publisher-ceiling", None),
        (Method::GET, "/api/clients/app/grants-schema", None),
        (
            Method::PUT,
            "/api/clients/app/grants-schema",
            Some(json!({ "kinds": {} })),
        ),
        (Method::POST, "/api/clients/app/secret", None),
        (Method::DELETE, "/api/clients/app", None),
        (Method::GET, "/api/registrar", None),
        (Method::GET, "/api/accounts", None),
    ] {
        let request = fx
            .server
            .method(method.clone(), path)
            .authorization_bearer(&token)
            .add_header(SECRET_HEADER, &secret);
        let response = match body {
            Some(body) => request.json(&body).await,
            None => request.await,
        };
        assert_eq!(
            response.status_code(),
            StatusCode::FORBIDDEN,
            "{method} {path}: {}",
            response.text()
        );
    }
    let after = fx
        .script(Method::GET, "/api/clients/app/publisher-ceiling")
        .await
        .await
        .json::<Value>();
    assert_eq!(after, ceiling_before);
    assert!(
        fx.app
            .state
            .db
            .clients()
            .get("app")
            .await
            .unwrap()
            .is_some(),
        "the client is still there"
    );
}

#[tokio::test]
async fn the_scope_and_the_role_are_each_needed() {
    let fx = Fixture::new().await;
    let (_, secret) = manager(&fx).await;
    let list = "/api/clients/app/trusted-publishers";

    // The role without the scope.
    let account = fx
        .app
        .state
        .db
        .accounts()
        .get_by_email("manager@example.com")
        .await
        .unwrap()
        .expect("the manager");
    let token = fx.token(&account.id.to_string(), "app", "openid").await;
    let response = fx
        .server
        .get(list)
        .authorization_bearer(&token)
        .add_header(SECRET_HEADER, &secret)
        .await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);

    // The scope without the role.
    let other = fx
        .app
        .seed_account("other@example.com", "pw-12345678", false)
        .await;
    let token = fx
        .token(&other.id.to_string(), "app", "bastion:client:publishers")
        .await;
    let response = fx
        .server
        .get(list)
        .authorization_bearer(&token)
        .add_header(SECRET_HEADER, &secret)
        .await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);

    // A disabled account's token no longer does.
    let token = fx
        .token(&account.id.to_string(), "app", "bastion:client:publishers")
        .await;
    fx.app
        .state
        .account_manager
        .disable_account(&fx.app.state.db, account.id)
        .await
        .expect("disable");
    let response = fx
        .server
        .get(list)
        .authorization_bearer(&token)
        .add_header(SECRET_HEADER, &secret)
        .await;
    assert!(
        response.status_code() == StatusCode::FORBIDDEN
            || response.status_code() == StatusCode::UNAUTHORIZED,
        "{}",
        response.status_code()
    );
}

#[tokio::test]
async fn a_manager_needs_no_ceiling_and_is_not_held_to_one() {
    let fx = Fixture::new().await;
    let (token, secret) = manager(&fx).await;
    let list = "/api/clients/app/trusted-publishers";
    let mut beyond = new_publisher();
    beyond["claims"] = json!([{ "key": "repository", "value": "evil/repo" }]);
    beyond["scope"] = json!("publish admin");

    // No ceiling.
    let created = fx
        .server
        .post(list)
        .authorization_bearer(&token)
        .add_header(SECRET_HEADER, &secret)
        .json(&new_publisher())
        .await;
    assert_eq!(
        created.status_code(),
        StatusCode::CREATED,
        "{}",
        created.text()
    );

    // A ceiling does not limit a manager either.
    fx.script(Method::PUT, "/api/clients/app/publisher-ceiling")
        .await
        .json(&ceiling())
        .await;
    let over = fx
        .server
        .post(list)
        .authorization_bearer(&token)
        .add_header(SECRET_HEADER, &secret)
        .json(&beyond)
        .await;
    assert_eq!(over.status_code(), StatusCode::CREATED, "{}", over.text());
}

#[tokio::test]
async fn a_managers_token_needs_the_clients_own_secret() {
    let fx = Fixture::new().await;
    let (token, _) = manager(&fx).await;
    let others = fx.confidential("other").await;
    let list = "/api/clients/app/trusted-publishers";

    for (what, secret) in [
        ("no secret", None),
        ("a wrong secret", Some("guess")),
        ("another client's secret", Some(others.as_str())),
    ] {
        let mut request = fx
            .server
            .post(list)
            .authorization_bearer(&token)
            .json(&new_publisher());
        if let Some(secret) = secret {
            request = request.add_header(SECRET_HEADER, secret);
        }
        let response = request.await;
        assert_eq!(
            response.status_code(),
            StatusCode::FORBIDDEN,
            "{what}: {}",
            response.text()
        );
    }
    assert!(fx.publishers("app").await.is_empty());
}

#[tokio::test]
async fn a_token_issued_to_another_client_does_not_manage_this_one() {
    let fx = Fixture::new().await;
    let (_, secret) = manager(&fx).await;
    let others = fx.confidential("other").await;
    // The same person holds the role on both, and uses a token issued to `other`.
    let token = token_with_role(&fx, "other").await;

    for secret in [&secret, &others] {
        let response = fx
            .server
            .post("/api/clients/app/trusted-publishers")
            .authorization_bearer(&token)
            .add_header(SECRET_HEADER, secret)
            .json(&new_publisher())
            .await;
        assert!(
            matches!(
                response.status_code(),
                StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
            ),
            "{}",
            response.text()
        );
    }
    assert!(fx.publishers("app").await.is_empty());
}

#[tokio::test]
async fn a_public_clients_service_secret_serves_a_manager() {
    let fx = Fixture::new().await;
    fx.public("cli").await;
    let secret = fx
        .app
        .state
        .clients
        .set_service_secret("cli")
        .await
        .expect("set the secret")
        .expect("the client");
    let token = token_with_role(&fx, "cli").await;

    let response = fx
        .server
        .post("/api/clients/cli/trusted-publishers")
        .authorization_bearer(&token)
        .add_header(SECRET_HEADER, secret.as_ref())
        .json(&new_publisher())
        .await;
    assert_eq!(
        response.status_code(),
        StatusCode::CREATED,
        "{}",
        response.text()
    );
}

#[tokio::test]
async fn a_manager_sets_grants_which_fit_the_clients_schema() {
    let fx = Fixture::new().await;
    let (token, secret) = manager(&fx).await;
    let schema = fx
        .script(Method::PUT, "/api/clients/app/grants-schema")
        .await
        .json(&json!({
            "kinds": { "repository": { "pattern": "repository", "actions": ["publish"] } },
            "default_kind": "repository",
        }))
        .await;
    assert_eq!(schema.status_code(), StatusCode::OK, "{}", schema.text());

    for (action, expected) in [
        ("publish", StatusCode::CREATED),
        ("deploy", StatusCode::BAD_REQUEST),
    ] {
        let mut body = new_publisher();
        body["claims"] = json!([{ "key": "repository", "value": format!("me/{action}") }]);
        body["grants"] =
            json!([{ "type": "repository", "identifier": "me/*", "actions": [action] }]);
        let response = fx
            .server
            .post("/api/clients/app/trusted-publishers")
            .authorization_bearer(&token)
            .add_header(SECRET_HEADER, &secret)
            .json(&body)
            .await;
        assert_eq!(response.status_code(), expected, "{}", response.text());
    }
}

use super::*;

// ------------------------------------------------------------------------
// POST /api/clients and POST /api/client/register
// ------------------------------------------------------------------------

#[tokio::test]
async fn registering_a_confidential_client_is_201_with_its_secret() {
    let fx = Fixture::new().await;

    for (path, client_id) in REGISTER.into_iter().zip(["one", "two"]) {
        let mut body = registration(client_id);
        body["name"] = "An app".into();
        let response = fx.script(Method::POST, path).await.json(&body).await;

        assert_eq!(response.status_code(), StatusCode::CREATED, "{path}");
        let body: Value = response.json();
        let secret = body["client_secret"].as_str().expect("a secret");
        assert_eq!(
            body,
            json!({ "client_id": client_id, "client_secret": secret })
        );

        let client = fx.stored(client_id).await.expect("stored");
        assert_eq!(client.name, "An app");
        assert_eq!(client.domains, [DOMAIN]);
        assert!(fx.accepts_secret(client_id, secret).await, "{path}");
    }
}

#[tokio::test]
async fn a_client_is_public_unless_registered_as_confidential() {
    let fx = Fixture::new().await;

    for (path, client_id) in REGISTER.into_iter().zip(["one", "two"]) {
        let response = fx
            .script(Method::POST, path)
            .await
            .json(&json!({ "client_id": client_id, "name": "An app", "domain": DOMAIN }))
            .await;

        assert_eq!(response.status_code(), StatusCode::CREATED, "{path}");
        assert_eq!(response.json::<Value>(), json!({ "client_id": client_id }));
        let client = fx.stored(client_id).await.expect("stored");
        assert!(!client.is_confidential(), "{path}");
    }
}

/// `409` is still only proposed here, so today this is a `400`.
#[tokio::test]
async fn registering_a_taken_id_is_refused_and_the_client_is_unchanged() {
    let fx = Fixture::new().await;
    let secret = fx.confidential("app").await;

    for path in REGISTER {
        let mut body = registration("app");
        body["domain"] = "evil.example.com".into();
        let response = fx.script(Method::POST, path).await.json(&body).await;

        let error = assert_error(&response, StatusCode::BAD_REQUEST);
        assert_eq!(error["error"], "invalid_request", "{path}");
        assert!(error.get("client_secret").is_none(), "{path}");
    }

    let client = fx.stored("app").await.expect("stored");
    assert_eq!(client.domains, [DOMAIN]);
    assert!(client.verify_secret(&secret).await);
}

#[tokio::test]
async fn ids_in_the_bastion_namespace_are_refused() {
    let fx = Fixture::new().await;
    let id = "bastion:local";

    for (method, path) in [
        (Method::POST, "/api/clients"),
        (Method::POST, "/api/client/register"),
        (Method::PUT, "/api/clients/bastion:local"),
    ] {
        let response = fx
            .script(method.clone(), path)
            .await
            .json(&registration(id))
            .await;

        assert_error(&response, StatusCode::BAD_REQUEST);
        assert!(fx.stored(id).await.is_none(), "{method} {path}");
    }
}

#[tokio::test]
async fn a_domain_that_is_not_a_host_is_refused() {
    let fx = Fixture::new().await;
    let mut body = registration("app");
    body["domain"] = "https://app.example.com/callback".into();

    for (method, path) in [
        (Method::POST, "/api/clients"),
        (Method::POST, "/api/client/register"),
        (Method::PUT, "/api/clients/app"),
    ] {
        let response = fx.script(method.clone(), path).await.json(&body).await;

        assert_error(&response, StatusCode::BAD_REQUEST);
        assert!(fx.stored("app").await.is_none(), "{method} {path}");
    }
}

#[tokio::test]
async fn a_body_missing_a_field_is_a_400_with_a_json_error() {
    let fx = Fixture::new().await;

    let response = fx
        .script(Method::POST, "/api/clients")
        .await
        .json(&json!({ "client_id": "app" }))
        .await;

    assert_error(&response, StatusCode::BAD_REQUEST);
}

// ------------------------------------------------------------------------
// PUT /api/clients/{id}
//
// `client_id` is optional in the body. The tests that send it, other than
// the mismatch test, send the path's id.
// ------------------------------------------------------------------------

/// The example in section 5, which names the client only in the path.
#[tokio::test]
async fn put_accepts_the_documented_body() {
    let fx = Fixture::new().await;

    let response = fx
        .script(Method::PUT, "/api/clients/ott")
        .await
        .json(&json!({ "name": "ott", "domain": "127.0.0.1", "confidential": true }))
        .await;

    assert_eq!(
        response.status_code(),
        StatusCode::CREATED,
        "{}",
        response.text()
    );
    let body: Value = response.json();
    assert_eq!(body["client_id"], "ott");
    assert!(body["client_secret"].is_string(), "{body}");
    assert!(fx.stored("ott").await.is_some());
}

#[tokio::test]
async fn put_never_registers_an_id_other_than_the_paths() {
    let fx = Fixture::new().await;

    let response = fx
        .script(Method::PUT, "/api/clients/ott")
        .await
        .json(&registration("other"))
        .await;

    assert_error(&response, StatusCode::BAD_REQUEST);
    assert!(fx.stored("ott").await.is_none());
    assert!(
        fx.stored("other").await.is_none(),
        "PUT /api/clients/ott registered `other`"
    );
}

#[tokio::test]
async fn putting_the_same_client_twice_is_201_then_200_without_a_secret() {
    let fx = Fixture::new().await;

    for (client_id, confidential) in [("app", true), ("spa", false)] {
        let path = format!("/api/clients/{client_id}");
        let mut body = registration(client_id);
        body["confidential"] = confidential.into();

        let first = fx.script(Method::PUT, &path).await.json(&body).await;
        assert_eq!(first.status_code(), StatusCode::CREATED, "{client_id}");
        let secret = first.json::<Value>()["client_secret"]
            .as_str()
            .map(str::to_owned);
        assert_eq!(secret.is_some(), confidential, "{client_id}");
        let created = fx.stored(client_id).await.expect("stored");

        let again = fx.script(Method::PUT, &path).await.json(&body).await;
        assert_eq!(again.status_code(), StatusCode::OK, "{client_id}");
        assert_eq!(again.json::<Value>(), json!({ "client_id": client_id }));
        let kept = fx.stored(client_id).await.expect("stored");
        assert_eq!(kept.created_at, created.created_at);
        if let Some(secret) = secret {
            assert!(kept.verify_secret(&secret).await, "the secret changed");
        }
    }
}

#[tokio::test]
async fn put_with_a_different_domain_is_409() {
    let fx = Fixture::new().await;
    let secret = fx.confidential("app").await;
    let mut body = registration("app");
    body["domain"] = "other.example.com".into();

    let response = fx
        .script(Method::PUT, "/api/clients/app")
        .await
        .json(&body)
        .await;

    let client = fx.stored("app").await.expect("stored");
    assert_eq!(client.domains, [DOMAIN]);
    assert!(client.verify_secret(&secret).await);
    assert_error(&response, StatusCode::CONFLICT);
}

#[tokio::test]
async fn put_that_would_make_a_confidential_client_public_is_409() {
    let fx = Fixture::new().await;
    let secret = fx.confidential("app").await;
    let mut body = registration("app");
    body["confidential"] = false.into();

    let response = fx
        .script(Method::PUT, "/api/clients/app")
        .await
        .json(&body)
        .await;

    let client = fx.stored("app").await.expect("stored");
    assert!(client.verify_secret(&secret).await);
    assert_error(&response, StatusCode::CONFLICT);
}

#[tokio::test]
async fn put_that_would_make_a_public_client_confidential_is_409() {
    let fx = Fixture::new().await;
    fx.public("app").await;

    let response = fx
        .script(Method::PUT, "/api/clients/app")
        .await
        .json(&registration("app"))
        .await;

    assert!(!fx.stored("app").await.expect("stored").is_confidential());
    assert_error(&response, StatusCode::CONFLICT);
}

// ------------------------------------------------------------------------
// GET /api/clients
// ------------------------------------------------------------------------

#[tokio::test]
async fn listing_shows_every_client_and_no_secrets() {
    let fx = Fixture::new().await;

    let empty = fx.script(Method::GET, "/api/clients").await.await;
    assert_eq!(empty.status_code(), StatusCode::OK);
    assert_eq!(empty.json::<Value>(), json!([]));

    fx.confidential("app").await;
    fx.public("spa").await;
    let app = fx.stored("app").await.expect("stored");
    let spa = fx.stored("spa").await.expect("stored");

    let response = fx.script(Method::GET, "/api/clients").await.await;

    assert_eq!(response.status_code(), StatusCode::OK);
    // The whole body, so that no other field (a secret hash, say) slips in.
    assert_eq!(
        response.json::<Value>(),
        json!([
            {
                "client_id": "app", "name": "app", "created_at": app.created_at,
                "created_by_registrar": false,
            },
            {
                "client_id": "spa", "name": "spa", "created_at": spa.created_at,
                "created_by_registrar": false,
            },
        ])
    );
}

// ------------------------------------------------------------------------
// GET /api/clients/{id}
// ------------------------------------------------------------------------

#[tokio::test]
async fn inspecting_a_client_includes_only_its_own_trusted_publishers() {
    let fx = Fixture::new().await;
    fx.confidential("app").await;
    fx.public("other").await;
    let created_at = fx.stored("app").await.expect("stored").created_at;

    let response = fx.script(Method::GET, "/api/clients/app").await.await;
    assert_eq!(response.status_code(), StatusCode::OK);
    assert_eq!(
        response.json::<Value>(),
        json!({
            "client_id": "app",
            "name": "app",
            "created_at": created_at,
            "created_by_registrar": false,
            "domains": [DOMAIN],
            "confidential": true,
            // A secret made with the client was set when the client was.
            "secret_set_at": created_at,
            "trusted_publishers": [],
        })
    );

    fx.store_publisher("app").await;
    fx.store_publisher("other").await;
    let id = fx.publishers("app").await[0].id;

    let response = fx.script(Method::GET, "/api/clients/app").await.await;
    assert_eq!(response.status_code(), StatusCode::OK);
    assert_eq!(
        response.json::<Value>()["trusted_publishers"],
        json!([{
            "id": id,
            "issuer": "github",
            "claims": [{ "key": "repository", "value": "me/repo" }],
            "scope": "publish read",
            "lifetime": 600,
        }])
    );
}

#[tokio::test]
async fn a_disabled_client_says_so_and_why() {
    let fx = Fixture::new().await;
    fx.confidential("app").await;
    let mut client = fx.stored("app").await.expect("stored");
    client.disabled_at = Some(client.created_at);
    client.disabled_reason = Some("credential leaked".into());
    fx.app.state.db.clients().save(&client).await.expect("save");

    let body = fx
        .script(Method::GET, "/api/clients/app")
        .await
        .await
        .json::<Value>();
    assert_eq!(body["disabled_at"], json!(client.created_at));
    assert_eq!(body["disabled_reason"], "credential leaked");

    let list = fx
        .script(Method::GET, "/api/clients")
        .await
        .await
        .json::<Value>();
    assert_eq!(list[0]["disabled_at"], json!(client.created_at));
}

#[tokio::test]
async fn inspecting_an_unknown_client_is_404() {
    let fx = Fixture::new().await;

    let response = fx.script(Method::GET, "/api/clients/ghost").await.await;

    assert_error(&response, StatusCode::NOT_FOUND);
}

/// `error` is a code; prose belongs in `error_description`.
#[tokio::test]
async fn the_unknown_client_error_is_a_code_not_a_sentence() {
    let fx = Fixture::new().await;

    let response = fx.script(Method::GET, "/api/clients/ghost").await.await;

    let body: Value = response.json();
    let code = body["error"].as_str().expect("an error");
    assert!(
        code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
        "not an error code: {code:?}"
    );
}

// ------------------------------------------------------------------------
// DELETE /api/clients/{id}
// ------------------------------------------------------------------------

#[tokio::test]
async fn deleting_a_client_removes_it_and_its_publishers() {
    let fx = Fixture::new().await;
    fx.confidential("app").await;
    fx.confidential("kept").await;
    fx.store_publisher("app").await;

    let response = fx.script(Method::DELETE, "/api/clients/app").await.await;

    assert_eq!(response.status_code(), StatusCode::NO_CONTENT);
    assert_eq!(response.text(), "");
    assert!(fx.stored("app").await.is_none());
    assert!(fx.stored("kept").await.is_some());
    let publishers = fx.app.state.db.trusted_publishers().for_client("app").await;
    assert!(publishers.expect("list publishers").is_empty());
    let inspect = fx.script(Method::GET, "/api/clients/app").await.await;
    assert_error(&inspect, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn deleting_a_client_revokes_its_authorizations() {
    let fx = Fixture::new().await;
    let account = fx.app.seed_account(EMAIL, PASSWORD, false).await;
    let authorizations = fx.app.state.db.authorizations();
    for client_id in ["app", "kept"] {
        fx.confidential(client_id).await;
        authorizations
            .grant(account.id, client_id, &ScopeSet::new(), &[])
            .await
            .expect("grant");
    }

    let response = fx.script(Method::DELETE, "/api/clients/app").await.await;

    assert_eq!(response.status_code(), StatusCode::NO_CONTENT);
    let left = authorizations.list(account.id).await.expect("list");
    let left: Vec<&str> = left.iter().map(|a| a.client_id.as_str()).collect();
    assert_eq!(left, ["kept"]);
}

#[tokio::test]
async fn a_deleted_clients_secret_stops_working_at_once() {
    let fx = Fixture::new().await;
    let secret = fx.confidential("app").await;
    // Also puts the client in the server's cache.
    assert!(fx.accepts_secret("app", &secret).await);

    fx.script(Method::DELETE, "/api/clients/app").await.await;

    assert!(!fx.accepts_secret("app", &secret).await);
}

#[tokio::test]
async fn deleting_an_unknown_client_is_404() {
    let fx = Fixture::new().await;

    let response = fx.script(Method::DELETE, "/api/clients/ghost").await.await;

    assert_error(&response, StatusCode::NOT_FOUND);
}

// ------------------------------------------------------------------------
// POST /api/clients/{id}/secret
// ------------------------------------------------------------------------

#[tokio::test]
async fn rotating_returns_a_new_secret_once() {
    let fx = Fixture::new().await;
    let old = fx.confidential("app").await;

    let response = fx
        .script(Method::POST, "/api/clients/app/secret")
        .await
        .await;

    assert_eq!(response.status_code(), StatusCode::OK);
    let body: Value = response.json();
    let new = body["client_secret"].as_str().expect("a secret");
    assert_eq!(body, json!({ "client_id": "app", "client_secret": new }));
    assert_ne!(new, old);

    let client = fx.stored("app").await.expect("stored");
    assert!(client.verify_secret(new).await);
    assert!(!client.verify_secret(&old).await);

    let inspect = fx.script(Method::GET, "/api/clients/app").await.await;
    assert!(!inspect.text().contains(new), "the secret is shown again");
}

#[tokio::test]
async fn a_rotated_secret_takes_effect_at_once() {
    let fx = Fixture::new().await;
    let old = fx.confidential("app").await;
    assert!(fx.accepts_secret("app", &old).await);

    let response = fx
        .script(Method::POST, "/api/clients/app/secret")
        .await
        .await;
    let body: Value = response.json();
    let new = body["client_secret"].as_str().expect("a secret");

    assert!(
        !fx.accepts_secret("app", &old).await,
        "the old secret still works"
    );
    assert!(
        fx.accepts_secret("app", new).await,
        "the new secret is refused"
    );
}

#[tokio::test]
async fn a_public_client_has_no_secret_to_rotate() {
    let fx = Fixture::new().await;
    fx.public("spa").await;

    let response = fx
        .script(Method::POST, "/api/clients/spa/secret")
        .await
        .await;

    let error = assert_error(&response, StatusCode::BAD_REQUEST);
    assert!(error.get("client_secret").is_none());
    assert!(!fx.stored("spa").await.expect("stored").is_confidential());
}

#[tokio::test]
async fn rotating_an_unknown_clients_secret_is_404() {
    let fx = Fixture::new().await;

    let response = fx
        .script(Method::POST, "/api/clients/ghost/secret")
        .await
        .await;

    assert_error(&response, StatusCode::NOT_FOUND);
}

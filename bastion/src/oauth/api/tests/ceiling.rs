use super::*;

// ------------------------------------------------------------------------
// GET /api/clients/{id}/trusted-publishers
// ------------------------------------------------------------------------

#[tokio::test]
async fn listing_publishers_shows_only_the_clients_own() {
    let fx = Fixture::new().await;
    fx.confidential("app").await;
    fx.public("other").await;
    let path = "/api/clients/app/trusted-publishers";

    let empty = fx.script(Method::GET, path).await.await;
    assert_eq!(empty.status_code(), StatusCode::OK);
    assert_eq!(empty.json::<Value>(), json!([]));

    fx.store_publisher("app").await;
    fx.store_publisher("other").await;
    let id = fx.publishers("app").await[0].id;

    let response = fx.script(Method::GET, path).await.await;

    assert_eq!(response.status_code(), StatusCode::OK);
    assert_eq!(
        response.json::<Value>(),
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
async fn a_ceiling_is_set_read_and_removed() {
    let fx = Fixture::new().await;
    fx.confidential("app").await;
    let path = "/api/clients/app/publisher-ceiling";

    let none = fx.script(Method::GET, path).await.await;
    assert_eq!(none.status_code(), StatusCode::NOT_FOUND);

    let set = fx.script(Method::PUT, path).await.json(&ceiling()).await;
    assert_eq!(set.status_code(), StatusCode::OK, "{}", set.text());
    assert_eq!(set.json::<Value>(), ceiling());

    let got = fx.script(Method::GET, path).await.await;
    assert_eq!(got.json::<Value>(), ceiling());
    let details = fx.script(Method::GET, "/api/clients/app").await.await;
    assert_eq!(details.json::<Value>()["publisher_ceiling"], ceiling());

    let removed = fx.script(Method::DELETE, path).await.await;
    assert_eq!(removed.status_code(), StatusCode::NO_CONTENT);
    let again = fx.script(Method::DELETE, path).await.await;
    assert_eq!(again.status_code(), StatusCode::NOT_FOUND);
    let details = fx.script(Method::GET, "/api/clients/app").await.await;
    assert!(details.json::<Value>().get("publisher_ceiling").is_none());
}

#[tokio::test]
async fn a_dry_run_ceiling_changes_nothing() {
    let fx = Fixture::new().await;
    fx.confidential("app").await;
    let path = "/api/clients/app/publisher-ceiling";

    let dry = fx
        .script(Method::PUT, &format!("{path}?dry_run=true"))
        .await
        .json(&ceiling())
        .await;
    assert_eq!(dry.status_code(), StatusCode::OK, "{}", dry.text());
    assert_eq!(dry.header("Bastion-Dry-Run"), "true");
    let got = fx.script(Method::GET, path).await.await;
    assert_eq!(got.status_code(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_ceiling_which_could_not_do_its_job_is_refused() {
    let fx = Fixture::new().await;
    fx.confidential("app").await;
    let path = "/api/clients/app/publisher-ceiling";

    let with = |change: &dyn Fn(&mut Value)| {
        let mut body = ceiling();
        change(&mut body);
        body
    };
    let bad = [
        ("no issuer", with(&|b| b["issuers"] = json!([]))),
        (
            "an issuer which is not enabled",
            with(&|b| b["issuers"] = json!(["gitlab"])),
        ),
        (
            "no pinned claim",
            with(&|b| b["claims"] = json!([{ "key": "repository" }])),
        ),
        ("no lifetime", with(&|b| b["max_lifetime"] = json!(0))),
        (
            "a reserved scope",
            with(&|b| b["scopes"] = json!("publish bastion:admin:clients")),
        ),
    ];
    for (what, body) in bad {
        let response = fx.script(Method::PUT, path).await.json(&body).await;
        assert_eq!(
            response.status_code(),
            StatusCode::BAD_REQUEST,
            "{what}: {}",
            response.text()
        );
    }
    let got = fx.script(Method::GET, path).await.await;
    assert_eq!(
        got.status_code(),
        StatusCode::NOT_FOUND,
        "nothing was stored"
    );
}

#[tokio::test]
async fn a_publisher_over_the_ceiling_is_flagged_and_keeps_working() {
    let fx = Fixture::new().await;
    fx.confidential("app").await;
    fx.store_publisher("app").await;
    let id = fx.publishers("app").await[0].id;
    let list = "/api/clients/app/trusted-publishers";
    let one = format!("{list}/{id}");

    // No ceiling, nothing to be over.
    let before = fx.script(Method::GET, list).await.await.json::<Value>();
    assert!(before[0].get("over_ceiling").is_none());

    // Within it.
    let set = fx
        .script(Method::PUT, "/api/clients/app/publisher-ceiling")
        .await
        .json(&ceiling())
        .await;
    assert_eq!(set.status_code(), StatusCode::OK);
    let within = fx.script(Method::GET, &one).await.await.json::<Value>();
    assert!(within.get("over_ceiling").is_none(), "{within}");

    // Lowered below it: flagged in the list, the one, and the client's details.
    let mut lower = ceiling();
    lower["scopes"] = json!("read");
    let set = fx
        .script(Method::PUT, "/api/clients/app/publisher-ceiling")
        .await
        .json(&lower)
        .await;
    assert_eq!(set.status_code(), StatusCode::OK);
    let listed = fx.script(Method::GET, list).await.await.json::<Value>();
    let reason = listed[0]["over_ceiling"].as_str().expect("flagged");
    assert!(reason.contains("publish"), "{reason}");
    let single = fx.script(Method::GET, &one).await.await.json::<Value>();
    assert_eq!(single["over_ceiling"], listed[0]["over_ceiling"]);
    let details = fx.script(Method::GET, "/api/clients/app").await.await;
    assert_eq!(
        details.json::<Value>()["trusted_publishers"][0]["over_ceiling"],
        listed[0]["over_ceiling"]
    );
    // It is still there.
    assert_eq!(fx.publishers("app").await.len(), 1);
}

/// A person with the role `bastion:publishers` on `app`, and a token for them with the
/// scope. `app` has the ceiling `ceiling()` if `with_ceiling`.
async fn manager(fx: &Fixture, with_ceiling: bool) -> String {
    fx.confidential("app").await;
    let account = fx
        .app
        .seed_account("manager@example.com", "pw-12345678", false)
        .await;
    fx.app
        .state
        .db
        .account_grants()
        .set(
            account.id,
            "app",
            &bastion_api::AccountGrants {
                grants: Vec::new(),
                roles: vec![crate::oauth::account_grants::PUBLISHERS_ROLE.to_owned()],
            },
            "test",
        )
        .await
        .expect("grant the role");
    if with_ceiling {
        let set = fx
            .script(Method::PUT, "/api/clients/app/publisher-ceiling")
            .await
            .json(&ceiling())
            .await;
        assert_eq!(set.status_code(), StatusCode::OK, "{}", set.text());
    }
    fx.token(&account.id.to_string(), "app", "bastion:client:publishers")
        .await
}

#[tokio::test]
async fn a_manager_reads_and_manages_publishers_within_the_ceiling() {
    let fx = Fixture::new().await;
    let token = manager(&fx, true).await;
    let list = "/api/clients/app/trusted-publishers";

    let created = fx
        .server
        .post(list)
        .authorization_bearer(&token)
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

    let listed = fx.server.get(list).authorization_bearer(&token).await;
    assert_eq!(listed.status_code(), StatusCode::OK);
    assert_eq!(listed.json::<Value>().as_array().unwrap().len(), 1);
    let one = format!("{list}/{id}");
    let got = fx.server.get(&one).authorization_bearer(&token).await;
    assert_eq!(got.status_code(), StatusCode::OK);
    let activity = fx
        .server
        .get(&format!("{one}/activity"))
        .authorization_bearer(&token)
        .await;
    assert_eq!(activity.status_code(), StatusCode::OK);

    let mut change = new_publisher();
    change["scope"] = json!("read");
    let changed = fx
        .server
        .put(&one)
        .authorization_bearer(&token)
        .json(&change)
        .await;
    assert_eq!(changed.status_code(), StatusCode::OK, "{}", changed.text());

    let deleted = fx.server.delete(&one).authorization_bearer(&token).await;
    assert_eq!(deleted.status_code(), StatusCode::NO_CONTENT);
    assert!(fx.publishers("app").await.is_empty());

    // The ceiling is readable, so that a page can show the limits.
    let read = fx
        .server
        .get("/api/clients/app/publisher-ceiling")
        .authorization_bearer(&token)
        .await;
    assert_eq!(read.json::<Value>(), ceiling());
}

#[tokio::test]
async fn a_manager_may_not_go_beyond_the_ceiling() {
    let fx = Fixture::new().await;
    let token = manager(&fx, true).await;
    let list = "/api/clients/app/trusted-publishers";

    let with = |change: &dyn Fn(&mut Value)| {
        let mut body = new_publisher();
        change(&mut body);
        body
    };
    let over = [
        (
            "another repository",
            with(&|b| b["claims"] = json!([{ "key": "repository", "value": "evil/repo" }])),
        ),
        (
            "no repository claim",
            with(&|b| b["claims"] = json!([{ "key": "ref", "value": "main" }])),
        ),
        (
            "a scope beyond",
            with(&|b| b["scope"] = json!("publish admin")),
        ),
        ("a longer lifetime", with(&|b| b["lifetime"] = json!(601))),
    ];
    for (what, body) in over {
        let response = fx
            .server
            .post(list)
            .authorization_bearer(&token)
            .json(&body)
            .await;
        assert_eq!(
            response.status_code(),
            StatusCode::FORBIDDEN,
            "{what}: {}",
            response.text()
        );
        assert!(response.text().contains("ceiling"), "{what}");
    }
    assert!(fx.publishers("app").await.is_empty());

    // A change to an existing publisher is held to it as well.
    fx.store_target("app").await;
    let one = format!("{list}/{TARGET}");
    let before = fx.target().await.expect("stored");
    let mut change = new_publisher();
    change["lifetime"] = json!(601);
    let response = fx
        .server
        .put(&one)
        .authorization_bearer(&token)
        .json(&change)
        .await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
    assert_eq!(
        format!("{:?}", fx.target().await),
        format!("{:?}", Some(before))
    );
}

#[tokio::test]
async fn a_manager_may_do_nothing_to_a_client_without_a_ceiling() {
    let fx = Fixture::new().await;
    let token = manager(&fx, false).await;
    fx.store_target("app").await;
    let list = "/api/clients/app/trusted-publishers";

    // It may look.
    let listed = fx.server.get(list).authorization_bearer(&token).await;
    assert_eq!(listed.status_code(), StatusCode::OK);

    for (method, path, body) in [
        (Method::POST, list.to_owned(), Some(new_publisher())),
        (
            Method::PUT,
            format!("{list}/{TARGET}"),
            Some(publisher_change()),
        ),
        (Method::DELETE, format!("{list}/{TARGET}"), None),
    ] {
        let request = fx
            .server
            .method(method.clone(), &path)
            .authorization_bearer(&token);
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
    assert_eq!(fx.publishers("app").await.len(), 1);
}

#[tokio::test]
async fn a_manager_reaches_only_the_clients_it_holds_the_role_on() {
    let fx = Fixture::new().await;
    let token = manager(&fx, true).await;
    fx.public("other").await;
    fx.store_publisher("other").await;

    let response = fx
        .server
        .get("/api/clients/other/trusted-publishers")
        .authorization_bearer(&token)
        .await;
    assert_eq!(response.status_code(), StatusCode::NOT_FOUND);
    let response = fx
        .server
        .post("/api/clients/other/trusted-publishers")
        .authorization_bearer(&token)
        .json(&new_publisher())
        .await;
    assert_eq!(response.status_code(), StatusCode::NOT_FOUND);
    assert_eq!(fx.publishers("other").await.len(), 1);
}

#[tokio::test]
async fn a_manager_reaches_nothing_but_publishers() {
    let fx = Fixture::new().await;
    let token = manager(&fx, true).await;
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
            .authorization_bearer(&token);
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
    let _ = manager(&fx, true).await;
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
    let response = fx.server.get(list).authorization_bearer(&token).await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);

    // The scope without the role.
    let other = fx
        .app
        .seed_account("other@example.com", "pw-12345678", false)
        .await;
    let token = fx
        .token(&other.id.to_string(), "app", "bastion:client:publishers")
        .await;
    let response = fx.server.get(list).authorization_bearer(&token).await;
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
    let response = fx.server.get(list).authorization_bearer(&token).await;
    assert!(
        response.status_code() == StatusCode::FORBIDDEN
            || response.status_code() == StatusCode::UNAUTHORIZED,
        "{}",
        response.status_code()
    );
}

#[tokio::test]
async fn a_dry_run_delete_of_the_ceiling_changes_nothing() {
    let fx = Fixture::new().await;
    fx.confidential("app").await;
    let path = "/api/clients/app/publisher-ceiling";
    fx.script(Method::PUT, path).await.json(&ceiling()).await;

    let dry = fx
        .script(Method::DELETE, &format!("{path}?dry_run=true"))
        .await
        .await;
    assert_eq!(dry.status_code(), StatusCode::NO_CONTENT);
    assert_eq!(dry.header("Bastion-Dry-Run"), "true");
    let got = fx.script(Method::GET, path).await.await;
    assert_eq!(got.json::<Value>(), ceiling(), "the ceiling is still there");

    let real = fx.script(Method::DELETE, path).await.await;
    assert_eq!(real.status_code(), StatusCode::NO_CONTENT);
    let got = fx.script(Method::GET, path).await.await;
    assert_eq!(got.status_code(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_manager_may_not_set_or_change_a_publishers_grants() {
    let fx = Fixture::new().await;
    let token = manager(&fx, true).await;
    let list = "/api/clients/app/trusted-publishers";
    let grants = json!([{ "type": "repository", "identifier": "*", "actions": ["write"] }]);

    let mut with_grants = new_publisher();
    with_grants["grants"] = grants.clone();
    let response = fx
        .server
        .post(list)
        .authorization_bearer(&token)
        .json(&with_grants)
        .await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
    assert!(response.text().contains("grants"), "{}", response.text());
    assert!(fx.publishers("app").await.is_empty());

    // Nor on a publisher which is there.
    fx.store_target("app").await;
    let one = format!("{list}/{TARGET}");
    let mut change = new_publisher();
    change["grants"] = grants;
    let response = fx
        .server
        .put(&one)
        .authorization_bearer(&token)
        .json(&change)
        .await;
    assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
    assert!(fx.target().await.expect("stored").grants.is_empty());
}

#[tokio::test]
async fn writing_a_publisher_over_the_ceiling_says_so_in_the_answer() {
    let fx = Fixture::new().await;
    fx.confidential("app").await;
    let mut lowest = ceiling();
    lowest["scopes"] = json!("read");
    let set = fx
        .script(Method::PUT, "/api/clients/app/publisher-ceiling")
        .await
        .json(&lowest)
        .await;
    assert_eq!(set.status_code(), StatusCode::OK);

    // An administrator is not held to the ceiling, and is told when a publisher is over it.
    let created = fx
        .script(Method::POST, "/api/clients/app/trusted-publishers")
        .await
        .json(&new_publisher())
        .await;
    assert_eq!(
        created.status_code(),
        StatusCode::CREATED,
        "{}",
        created.text()
    );
    let created = created.json::<Value>();
    assert!(created["over_ceiling"].is_string(), "{created}");

    let id = created["id"].as_str().unwrap().to_owned();
    let changed = fx
        .script(
            Method::PUT,
            &format!("/api/clients/app/trusted-publishers/{id}"),
        )
        .await
        .json(&new_publisher())
        .await;
    assert_eq!(changed.status_code(), StatusCode::OK, "{}", changed.text());
    assert!(changed.json::<Value>()["over_ceiling"].is_string());

    // Within it, nothing is said.
    let mut within = new_publisher();
    within["scope"] = json!("read");
    within["claims"] = json!([{ "key": "repository", "value": "me/other" }]);
    let created = fx
        .script(Method::POST, "/api/clients/app/trusted-publishers")
        .await
        .json(&within)
        .await;
    assert_eq!(created.status_code(), StatusCode::CREATED);
    assert!(created.json::<Value>().get("over_ceiling").is_none());
}

#[tokio::test]
async fn listing_an_unknown_clients_publishers_is_404() {
    let fx = Fixture::new().await;

    let response = fx
        .script(Method::GET, "/api/clients/ghost/trusted-publishers")
        .await
        .await;

    let error = assert_error(&response, StatusCode::NOT_FOUND);
    assert_eq!(error["error"], "not_found");
}

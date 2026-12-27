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

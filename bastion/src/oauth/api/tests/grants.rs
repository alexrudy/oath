use super::publishers::publisher_fixture;
use super::*;

// ------------------------------------------------------------------------
// Grants
// ------------------------------------------------------------------------

/// A schema with one kind, as a service would describe itself.
fn repository_schema() -> Value {
    json!({
        "kinds": {
            "repository": {
                "pattern": "repository",
                "actions": ["read", "publish"],
            },
        },
        "default_kind": "repository",
    })
}

async fn set_schema(fx: &Fixture, schema: &Value) -> TestResponse {
    fx.script(Method::PUT, "/api/clients/app/grants-schema")
        .await
        .json(schema)
        .await
}

fn with_grants(grants: Value) -> Value {
    let mut body = new_publisher();
    body["grants"] = grants;
    body
}

#[tokio::test]
async fn a_client_has_no_schema_until_one_is_set() {
    let fx = publisher_fixture().await;
    let path = "/api/clients/app/grants-schema";

    let response = fx.script(Method::GET, path).await.await;
    assert_error(&response, StatusCode::NOT_FOUND);

    let set = set_schema(&fx, &repository_schema()).await;
    assert_eq!(set.status_code(), StatusCode::OK, "{}", set.text());

    let response = fx.script(Method::GET, path).await.await;
    assert_eq!(response.json::<Value>(), repository_schema());
}

#[tokio::test]
async fn a_schema_for_an_unknown_client_is_404() {
    let fx = publisher_fixture().await;
    let response = fx
        .script(Method::PUT, "/api/clients/ghost/grants-schema")
        .await
        .json(&repository_schema())
        .await;
    assert_error(&response, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_publisher_has_grants_which_fit_the_clients_schema() {
    let fx = publisher_fixture().await;
    set_schema(&fx, &repository_schema()).await;
    let grants = json!([
        { "type": "repository", "identifier": "me/*", "actions": ["read", "publish"] },
    ]);

    let response = fx
        .script(Method::POST, "/api/clients/app/trusted-publishers")
        .await
        .json(&with_grants(grants.clone()))
        .await;

    assert_eq!(
        response.status_code(),
        StatusCode::CREATED,
        "{}",
        response.text()
    );
    assert_eq!(response.json::<Value>()["grants"], grants);
    assert_eq!(fx.publishers("app").await[0].grants.len(), 1);
}

#[tokio::test]
async fn grants_which_do_not_fit_are_refused() {
    let unknown_action = json!([
        { "type": "repository", "identifier": "me/*", "actions": ["admin"] },
    ]);
    let unknown_kind = json!([
        { "type": "volume", "identifier": "*", "actions": ["read"] },
    ]);
    let bad_pattern = json!([
        { "type": "repository", "identifier": "not-a-repository", "actions": ["read"] },
    ]);
    let nothing = json!([
        { "type": "repository", "identifier": "me/*", "actions": [] },
    ]);

    for grants in [unknown_action, unknown_kind, bad_pattern, nothing] {
        let fx = publisher_fixture().await;
        set_schema(&fx, &repository_schema()).await;

        let response = fx
            .script(Method::POST, "/api/clients/app/trusted-publishers")
            .await
            .json(&with_grants(grants.clone()))
            .await;

        assert_error(&response, StatusCode::BAD_REQUEST);
        assert!(fx.publishers("app").await.is_empty(), "{grants}");
    }
}

#[tokio::test]
async fn a_client_with_no_schema_takes_no_grants() {
    let fx = publisher_fixture().await;
    let response = fx
        .script(Method::POST, "/api/clients/app/trusted-publishers")
        .await
        .json(&with_grants(json!([
            { "type": "repository", "identifier": "me/*", "actions": ["read"] },
        ])))
        .await;

    assert_error(&response, StatusCode::BAD_REQUEST);
    assert!(fx.publishers("app").await.is_empty());
}

#[tokio::test]
async fn a_schema_which_a_publishers_grants_do_not_fit_is_refused() {
    let fx = publisher_fixture().await;
    set_schema(&fx, &repository_schema()).await;
    fx.script(Method::POST, "/api/clients/app/trusted-publishers")
        .await
        .json(&with_grants(json!([
            { "type": "repository", "identifier": "me/*", "actions": ["publish"] },
        ])))
        .await;

    let narrower = json!({
        "kinds": { "repository": { "pattern": "repository", "actions": ["read"] } },
        "default_kind": "repository",
    });
    let response = set_schema(&fx, &narrower).await;

    assert_error(&response, StatusCode::BAD_REQUEST);
    let kept = fx
        .script(Method::GET, "/api/clients/app/grants-schema")
        .await
        .await;
    assert_eq!(kept.json::<Value>(), repository_schema());
}

#[tokio::test]
async fn replacing_a_publisher_replaces_its_grants() {
    let fx = publisher_fixture().await;
    set_schema(&fx, &repository_schema()).await;
    let created = fx
        .script(Method::POST, "/api/clients/app/trusted-publishers")
        .await
        .json(&with_grants(json!([
            { "type": "repository", "identifier": "me/*", "actions": ["read"] },
        ])))
        .await;
    let id = created.json::<Value>()["id"].as_str().unwrap().to_owned();
    let path = format!("/api/clients/app/trusted-publishers/{id}");

    let mut change = publisher_change();
    change["grants"] = json!([
        { "type": "repository", "identifier": "me/app", "actions": ["publish"] },
    ]);
    let response = fx.script(Method::PUT, &path).await.json(&change).await;
    assert_eq!(
        response.status_code(),
        StatusCode::OK,
        "{}",
        response.text()
    );
    assert_eq!(response.json::<Value>()["grants"], change["grants"]);

    let mut cleared = publisher_change();
    cleared.as_object_mut().unwrap().remove("grants");
    let response = fx.script(Method::PUT, &path).await.json(&cleared).await;
    assert_eq!(
        response.status_code(),
        StatusCode::OK,
        "{}",
        response.text()
    );
    assert!(response.json::<Value>().get("grants").is_none());
}

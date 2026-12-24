//! What a person may do in a service: the grants and roles Bastion keeps for an account, one
//! record for each client.
//!
//! A person's token says who they are. The service asks here what that account may do, and
//! Bastion answers from its database on every question, so a change takes effect at once. See
//! `reference/PEOPLE_GRANTS.md`.

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::response::{IntoResponse as _, Response};
use bastion_api::{AccountAccess, AccountGrants, AccountGrantsRecord};
use http::StatusCode;
use oath_grants::{Grants, Schema};
use oath_types::token::OAuthErrorResponse;

use crate::auth::access::{AccountsAdmin, Caller, SelfService};
use crate::error::{Error, Result};
use crate::handlers::api::{error_message, error_response, json_body, path_params};
use crate::models::{AccountId, AuditAction};
use crate::oauth::access::ServiceClient;
use crate::server::AppState;

fn account_not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, "not_found", "account not found")
}

fn client_not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, "not_found", "client not found")
}

fn record_not_found() -> Response {
    error_response(
        StatusCode::NOT_FOUND,
        "not_found",
        "the account has no grants for the client",
    )
}

/// The role which lets an account manage a client's trusted publishers, within the client's
/// ceiling (see `reference/CLIENT_PUBLISHERS.md`).
pub const PUBLISHERS_ROLE: &str = "bastion:publishers";

/// The roles Bastion itself defines. They are not in any client's schema, which is the client's
/// own vocabulary: a role that changes Bastion's behaviour is Bastion's to name.
pub const BASTION_ROLES: [&str; 1] = [PUBLISHERS_ROLE];

/// Whether `name` is in Bastion's namespace of roles, `bastion:`. A client's schema may not
/// declare one, and a service is never told of one.
pub fn is_bastion_role(name: &str) -> bool {
    name.starts_with(crate::scope::NAMESPACE)
}

/// Refuse a schema that declares a role in Bastion's namespace. The schema is what a client's
/// managers can't change, but the client itself can, and a role it could name would be a role it
/// could define the meaning of.
pub(crate) fn check_schema_roles(schema: &Schema) -> std::result::Result<(), String> {
    match schema.roles().find(|role| is_bastion_role(role)) {
        Some(role) => Err(format!(
            "Role {role:?} is in Bastion's namespace, `{}`, which a schema may not use",
            crate::scope::NAMESPACE
        )),
        None => Ok(()),
    }
}

/// Check that `access` fits `schema`: the grants are valid for it, and each role is one of its
/// roles, or one of Bastion's own, which no schema lists. Returns it with the roles sorted and
/// without repeats, which is how it is kept.
///
/// A client without a schema may only hold Bastion's roles: grants and the schema's roles need
/// it.
pub(crate) fn fit(schema: Option<&Schema>, access: &AccountGrants) -> Result<AccountGrants> {
    match schema {
        Some(schema) => {
            Grants::from_details(schema, &access.grants)
                .map_err(|error| Error::invalid_request(format!("Invalid grants: {error}")))?;
        }
        None if !access.grants.is_empty() => {
            return Err(Error::invalid_request(
                "The client has no grants schema, so its accounts cannot have grants",
            ));
        }
        None => {}
    }
    let mut roles = access.roles.clone();
    roles.sort();
    roles.dedup();
    for role in &roles {
        if is_bastion_role(role) {
            if !BASTION_ROLES.contains(&role.as_str()) {
                return Err(Error::invalid_request(format!(
                    "{role:?} is not a role of Bastion's"
                )));
            }
        } else if !schema.is_some_and(|schema| schema.has_role(role)) {
            return Err(Error::invalid_request(match schema {
                Some(_) => format!("The client's grants schema has no role {role:?}"),
                None => format!(
                    "The client has no grants schema, so its accounts cannot have the role {role:?}"
                ),
            }));
        }
    }
    Ok(AccountGrants {
        grants: access.grants.clone(),
        roles,
    })
}

/// Check each requested record against its client's schema, and return them fitted. Refuses a
/// client which does not exist.
pub(crate) async fn fit_all(
    state: &AppState,
    requested: &std::collections::BTreeMap<String, AccountGrants>,
) -> Result<Vec<(String, AccountGrants)>> {
    let mut fitted = Vec::new();
    for (client_id, access) in requested {
        if state.db.clients().get(client_id).await?.is_none() {
            return Err(Error::invalid_request(format!(
                "There is no client {client_id:?}"
            )));
        }
        let schema = state.db.grant_schemas().get(client_id).await?;
        fitted.push((client_id.clone(), fit(schema.as_ref(), access)?));
    }
    Ok(fitted)
}

fn describe(record: Option<&AccountGrants>) -> String {
    match record {
        Some(record) => serde_json::to_string(record).unwrap_or_else(|_| "?".into()),
        None => "none".into(),
    }
}

fn parts(record: &AccountGrantsRecord) -> AccountGrants {
    AccountGrants {
        grants: record.grants.clone(),
        roles: record.roles.clone(),
    }
}

/// Set the record of `account` for `client_id` to `access`, which must already fit the client's
/// schema, and record the change in the audit log with what it was before.
pub(crate) async fn store(
    state: &AppState,
    caller: &Caller,
    account: AccountId,
    client_id: &str,
    access: &AccountGrants,
) -> Result<AccountGrantsRecord> {
    let by = caller.to_string();
    let before = state
        .db
        .account_grants()
        .set(account, client_id, access, &by)
        .await?;
    state
        .audit(
            caller,
            AuditAction::AccountGrantsSet,
            format!(
                "{} in client {client_id}",
                state.account_label(account).await
            ),
            Some(format!(
                "before: {}; after: {}",
                describe(before.as_ref().map(parts).as_ref()),
                describe(Some(access))
            )),
        )
        .await;
    state
        .db
        .account_grants()
        .get(account, client_id)
        .await?
        .ok_or_else(|| Error::internal("the record just set is missing"))
}

/// Delete the record of `account` for `client_id` and audit it. Returns whether there was one.
pub(crate) async fn remove(
    state: &AppState,
    caller: &Caller,
    account: AccountId,
    client_id: &str,
) -> Result<bool> {
    let Some(before) = state.db.account_grants().delete(account, client_id).await? else {
        return Ok(false);
    };
    state
        .audit(
            caller,
            AuditAction::AccountGrantsDelete,
            format!(
                "{} in client {client_id}",
                state.account_label(account).await
            ),
            Some(format!("before: {}", describe(Some(&parts(&before))))),
        )
        .await;
    Ok(true)
}

/// Set what an account may do in a client
///
/// Replaces the account's record for the client. The grants and roles must fit the client's
/// grants schema, which the client must have. The change is recorded with what it was before.
#[utoipa::path(
    put,
    path = "/accounts/{id}/grants/{client}",
    tag = "account grants",
    params(
        ("id" = uuid::Uuid, Path, description = "Account id"),
        ("client" = String, Path, description = "Client id"),
    ),
    request_body = AccountGrants,
    security(("session" = []), ("local_token" = ["bastion:admin:accounts"]), ("api_token" = ["bastion:admin:accounts"])),
    responses(
        (status = 200, description = "The record as set", body = AccountGrantsRecord),
        (status = 400, description = "The request is not valid, or does not fit the schema", body = OAuthErrorResponse),
        (status = 404, description = "No such account or client", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn put_account_grants(
    State(state): State<AppState>,
    admin: AccountsAdmin,
    path: Result<Path<(AccountId, String)>, PathRejection>,
    body: Result<Json<AccountGrants>, JsonRejection>,
) -> Result<Response> {
    let (account, client_id) = path_params(path)?;
    let requested = json_body(body)?;
    if state.db.accounts().get_by_id(account).await?.is_none() {
        return Ok(account_not_found());
    }
    if state.db.clients().get(&client_id).await?.is_none() {
        return Ok(client_not_found());
    }
    let requests = std::collections::BTreeMap::from([(client_id.clone(), requested)]);
    let (_, access) = fit_all(&state, &requests).await?.remove(0);

    let record = store(&state, admin.caller(), account, &client_id, &access).await?;
    Ok(Json(record).into_response())
}

/// Delete what an account may do in a client
#[utoipa::path(
    delete,
    path = "/accounts/{id}/grants/{client}",
    tag = "account grants",
    params(
        ("id" = uuid::Uuid, Path, description = "Account id"),
        ("client" = String, Path, description = "Client id"),
    ),
    security(("session" = []), ("local_token" = ["bastion:admin:accounts"]), ("api_token" = ["bastion:admin:accounts"])),
    responses(
        (status = 204, description = "Done"),
        (status = 404, description = "The account has no record for the client", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn delete_account_grants(
    State(state): State<AppState>,
    admin: AccountsAdmin,
    path: Result<Path<(AccountId, String)>, PathRejection>,
) -> Result<Response> {
    let (account, client_id) = path_params(path)?;
    if !remove(&state, admin.caller(), account, &client_id).await? {
        return Ok(record_not_found());
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// List what an account may do
///
/// Every client's record for the account.
#[utoipa::path(
    get,
    path = "/accounts/{id}/grants",
    tag = "account grants",
    params(("id" = uuid::Uuid, Path, description = "Account id")),
    security(("session" = []), ("local_token" = ["bastion:admin:accounts"]), ("api_token" = ["bastion:admin:accounts"])),
    responses(
        (status = 200, description = "The records", body = Vec<AccountGrantsRecord>),
        (status = 404, description = "No such account", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn list_account_grants(
    State(state): State<AppState>,
    _: AccountsAdmin,
    path: Result<Path<AccountId>, PathRejection>,
) -> Result<Response> {
    let account = path_params(path)?;
    if state.db.accounts().get_by_id(account).await?.is_none() {
        return Ok(account_not_found());
    }
    let records = state.db.account_grants().for_account(account).await?;
    Ok(Json(records).into_response())
}

/// List who may do what in a client
///
/// Every account's record for the client.
#[utoipa::path(
    get,
    path = "/clients/{client}/grants",
    tag = "account grants",
    params(("client" = String, Path, description = "Client id")),
    security(("session" = []), ("local_token" = ["bastion:admin:accounts"]), ("api_token" = ["bastion:admin:accounts"])),
    responses(
        (status = 200, description = "The records", body = Vec<AccountGrantsRecord>),
        (status = 404, description = "No such client", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn list_client_grants(
    State(state): State<AppState>,
    _: AccountsAdmin,
    path: Result<Path<String>, PathRejection>,
) -> Result<Response> {
    let client_id = path_params(path)?;
    if state.db.clients().get(&client_id).await?.is_none() {
        return Ok(client_not_found());
    }
    let records = state.db.account_grants().for_client(&client_id).await?;
    Ok(Json(records).into_response())
}

/// List your own grants
///
/// What the signed-in account may do in each client. Read-only.
#[utoipa::path(
    get,
    path = "/account/grants",
    tag = "account self-service",
    security(("session" = []), ("access_token" = ["bastion:account"])),
    responses(
        (status = 200, description = "The records", body = Vec<AccountGrantsRecord>),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn own_grants(State(state): State<AppState>, user: SelfService) -> Result<Response> {
    let records = state.db.account_grants().for_account(user.id()).await?;
    Ok(Json(records).into_response())
}

/// What an account may do in a client
///
/// A service's question about the account behind a person's token. Only the client itself may
/// ask, and only about its own record: a confidential client with its secret, and a public one
/// with its service secret. A disabled or unknown account
/// is not active, and the service treats it as nobody. Nothing is cached: the answer is read
/// from the database for each question.
#[utoipa::path(
    get,
    path = "/clients/{client}/accounts/{id}/grants",
    tag = "account grants",
    params(
        ("client" = String, Path, description = "Client id"),
        ("id" = uuid::Uuid, Path, description = "Account id"),
    ),
    security(("client_basic" = [])),
    responses(
        (status = 200, description = "What the account may do in the client", body = AccountAccess),
        (status = 401, description = "The client did not authenticate", body = OAuthErrorResponse),
        (status = 403, description = "The path names another client", body = OAuthErrorResponse),
    ),
)]
pub async fn account_access(
    State(state): State<AppState>,
    ServiceClient(client): ServiceClient,
    path: Result<Path<(String, AccountId)>, PathRejection>,
) -> Result<Response> {
    let (client_id, account) = path_params(path)?;
    if client.client_id != client_id {
        tracing::warn!(
            client_id = client.client_id,
            asked = client_id,
            "Client asked about another client's accounts"
        );
        return Ok(error_message(
            StatusCode::FORBIDDEN,
            "access_denied",
            "a client may only ask about its own accounts",
        ));
    }

    let active = state
        .db
        .accounts()
        .get_by_id(account)
        .await?
        .is_some_and(|account| account.is_active());
    if !active {
        return Ok(Json(AccountAccess::inactive()).into_response());
    }

    let record = state.db.account_grants().get(account, &client_id).await?;
    Ok(Json(AccountAccess {
        active: true,
        grants: record
            .as_ref()
            .map(|r| r.grants.clone())
            .unwrap_or_default(),
        // Bastion's own roles are Bastion's business: the service is not told of them.
        roles: record
            .map(|r| r.roles)
            .unwrap_or_default()
            .into_iter()
            .filter(|role| !is_bastion_role(role))
            .collect(),
    })
    .into_response())
}

#[cfg(test)]
mod tests {
    use axum_test::{TestRequest, TestResponse, TestServer};
    use base64::Engine as _;
    use http::{Method, StatusCode, header};
    use serde_json::{Value, json};

    use crate::auth::middleware::{LOCAL_AUDIENCE, LOCAL_SUBJECT};
    use crate::models::AccountId;
    use crate::testing::TestApp;

    const SCOPES: &str = "bastion:admin:accounts bastion:admin:clients";

    struct Fixture {
        app: TestApp,
        server: TestServer,
        secret: String,
        account: AccountId,
    }

    impl Fixture {
        /// A confidential client `app` with a schema, and an account.
        async fn new() -> Self {
            let app = TestApp::builder().build().await;
            let server = TestServer::new(app.router.clone()).expect("test server");
            let secret = app
                .register_client("app", "app.example.com", "app", true)
                .await
                .expect("a secret");
            let account = app
                .seed_account("a@example.com", "pw-12345678", false)
                .await
                .id;
            let fx = Self {
                app,
                server,
                secret,
                account,
            };
            let set = fx
                .admin(Method::PUT, "/api/clients/app/grants-schema")
                .await
                .json(&schema())
                .await;
            assert_eq!(set.status_code(), StatusCode::OK, "{}", set.text());
            fx
        }

        async fn admin(&self, method: Method, path: &str) -> TestRequest {
            let token = self
                .app
                .state
                .token_manager
                .generate_token_pair(
                    &self.app.state.db,
                    LOCAL_SUBJECT.into(),
                    LOCAL_AUDIENCE.into(),
                    Some(SCOPES.parse().expect("scopes")),
                )
                .await
                .expect("token")
                .access_token
                .revealed()
                .to_owned();
            self.server.method(method, path).authorization_bearer(token)
        }

        fn path(&self) -> String {
            format!("/api/accounts/{}/grants/app", self.account)
        }

        async fn put(&self, body: &Value) -> TestResponse {
            self.admin(Method::PUT, &self.path()).await.json(body).await
        }

        /// The service's question, as client `client` with `secret`.
        async fn ask(
            &self,
            client: &str,
            secret: &str,
            about: &str,
            account: &str,
        ) -> TestResponse {
            let basic =
                base64::engine::general_purpose::STANDARD.encode(format!("{client}:{secret}"));
            self.server
                .get(&format!("/api/clients/{about}/accounts/{account}/grants"))
                .add_header(header::AUTHORIZATION, format!("Basic {basic}"))
                .await
        }
    }

    fn schema() -> Value {
        json!({
            "kinds": { "repository": { "pattern": "repository", "actions": ["read", "publish"] } },
            "default_kind": "repository",
            "roles": ["admin"],
        })
    }

    fn access() -> Value {
        json!({
            "grants": [{ "type": "repository", "identifier": "me/*", "actions": ["read"] }],
            "roles": ["admin"],
        })
    }

    #[tokio::test]
    async fn an_administrator_sets_and_reads_a_record() {
        let fx = Fixture::new().await;
        let response = fx.put(&access()).await;
        assert_eq!(
            response.status_code(),
            StatusCode::OK,
            "{}",
            response.text()
        );
        assert_eq!(response.json::<Value>()["roles"], json!(["admin"]));

        let by_account = fx
            .admin(Method::GET, &format!("/api/accounts/{}/grants", fx.account))
            .await
            .await;
        assert_eq!(by_account.json::<Value>().as_array().unwrap().len(), 1);
        let by_client = fx.admin(Method::GET, "/api/clients/app/grants").await.await;
        assert_eq!(by_client.json::<Value>()[0]["client"], "app");

        let deleted = fx.admin(Method::DELETE, &fx.path()).await.await;
        assert_eq!(deleted.status_code(), StatusCode::NO_CONTENT);
        let again = fx.admin(Method::DELETE, &fx.path()).await.await;
        assert_eq!(again.status_code(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_record_which_does_not_fit_the_schema_is_refused() {
        let fx = Fixture::new().await;
        for body in [
            json!({ "roles": ["root"] }),
            json!({ "grants": [{ "type": "repository", "identifier": "me/*", "actions": ["admin"] }] }),
            json!({ "grants": [{ "type": "volume", "identifier": "*", "actions": ["read"] }] }),
        ] {
            let response = fx.put(&body).await;
            assert_eq!(response.status_code(), StatusCode::BAD_REQUEST, "{body}");
        }
        assert!(
            fx.app
                .state
                .db
                .account_grants()
                .for_client("app")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn an_unknown_account_or_client_is_404() {
        let fx = Fixture::new().await;
        let ghost = AccountId::generate();
        let response = fx
            .admin(Method::PUT, &format!("/api/accounts/{ghost}/grants/app"))
            .await
            .json(&access())
            .await;
        assert_eq!(response.status_code(), StatusCode::NOT_FOUND);
        let response = fx
            .admin(
                Method::PUT,
                &format!("/api/accounts/{}/grants/ghost", fx.account),
            )
            .await
            .json(&access())
            .await;
        assert_eq!(response.status_code(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_schema_which_a_record_does_not_fit_is_refused() {
        let fx = Fixture::new().await;
        fx.put(&access()).await;
        let mut narrower = schema();
        narrower["roles"] = json!([]);
        let response = fx
            .admin(Method::PUT, "/api/clients/app/grants-schema")
            .await
            .json(&narrower)
            .await;
        assert_eq!(
            response.status_code(),
            StatusCode::BAD_REQUEST,
            "{}",
            response.text()
        );
    }

    #[tokio::test]
    async fn a_client_asks_what_an_account_may_do() {
        let fx = Fixture::new().await;
        fx.put(&access()).await;
        let id = fx.account.to_string();

        let response = fx.ask("app", &fx.secret, "app", &id).await;
        assert_eq!(
            response.status_code(),
            StatusCode::OK,
            "{}",
            response.text()
        );
        let body = response.json::<Value>();
        assert_eq!(body["active"], true);
        assert_eq!(body["roles"], json!(["admin"]));
        assert_eq!(body["grants"], access()["grants"]);

        // An account with no record is active and has nothing.
        let other = fx
            .app
            .seed_account("b@example.com", "pw-12345678", false)
            .await;
        let body = fx
            .ask("app", &fx.secret, "app", &other.id.to_string())
            .await
            .json::<Value>();
        assert_eq!(body, json!({ "active": true, "grants": [], "roles": [] }));
    }

    #[tokio::test]
    async fn a_bastion_role_needs_no_schema_and_is_not_told_to_the_service() {
        let fx = Fixture::new().await;
        let secret = fx
            .app
            .register_client("bare", "bare.example.com", "bare", true)
            .await
            .expect("a secret");
        let path = format!("/api/accounts/{}/grants/bare", fx.account);
        let id = fx.account.to_string();

        let response = fx
            .admin(Method::PUT, &path)
            .await
            .json(&json!({ "roles": ["bastion:publishers"] }))
            .await;
        assert_eq!(
            response.status_code(),
            StatusCode::OK,
            "{}",
            response.text()
        );
        assert_eq!(
            response.json::<Value>()["roles"],
            json!(["bastion:publishers"])
        );

        // The client's service is not told of it.
        let body = fx.ask("bare", &secret, "bare", &id).await.json::<Value>();
        assert_eq!(body, json!({ "active": true, "grants": [], "roles": [] }));

        // With a schema, the service still hears of its own roles only.
        let both = fx
            .put(&json!({ "roles": ["admin", "bastion:publishers"] }))
            .await;
        assert_eq!(both.status_code(), StatusCode::OK, "{}", both.text());
        let body = fx.ask("app", &fx.secret, "app", &id).await.json::<Value>();
        assert_eq!(body["roles"], json!(["admin"]));
    }

    #[tokio::test]
    async fn without_a_schema_only_bastions_roles_are_allowed() {
        let fx = Fixture::new().await;
        fx.app
            .register_client("bare", "bare.example.com", "bare", true)
            .await
            .expect("a secret");
        let path = format!("/api/accounts/{}/grants/bare", fx.account);

        for body in [
            json!({ "roles": ["admin"] }),
            json!({ "grants": [{ "type": "repository", "identifier": "me/*", "actions": ["read"] }] }),
            json!({ "roles": ["bastion:something-else"] }),
        ] {
            let response = fx.admin(Method::PUT, &path).await.json(&body).await;
            assert_eq!(
                response.status_code(),
                StatusCode::BAD_REQUEST,
                "{body}: {}",
                response.text()
            );
        }
    }

    #[tokio::test]
    async fn a_schema_may_not_declare_a_role_in_bastions_namespace() {
        let fx = Fixture::new().await;
        let mut schema = schema();
        schema["roles"] = json!(["admin", "bastion:publishers"]);
        let response = fx
            .admin(Method::PUT, "/api/clients/app/grants-schema")
            .await
            .json(&schema)
            .await;
        assert_eq!(
            response.status_code(),
            StatusCode::BAD_REQUEST,
            "{}",
            response.text()
        );
    }

    #[tokio::test]
    async fn replacing_a_schema_keeps_a_record_with_a_bastion_role() {
        let fx = Fixture::new().await;
        let held = fx
            .put(&json!({ "roles": ["admin", "bastion:publishers"] }))
            .await;
        assert_eq!(held.status_code(), StatusCode::OK, "{}", held.text());

        // The record fits a schema with no `admin` only if its Bastion role is left out of the
        // comparison, and it is not: `admin` is gone, so this is refused for that alone.
        let mut changed = schema();
        changed["roles"] = json!([]);
        let response = fx
            .admin(Method::PUT, "/api/clients/app/grants-schema")
            .await
            .json(&changed)
            .await;
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
        assert!(response.text().contains("admin"), "{}", response.text());

        // And one which keeps `admin` is fine.
        let mut changed = schema();
        changed["roles"] = json!(["admin", "viewer"]);
        let response = fx
            .admin(Method::PUT, "/api/clients/app/grants-schema")
            .await
            .json(&changed)
            .await;
        assert_eq!(
            response.status_code(),
            StatusCode::OK,
            "{}",
            response.text()
        );
    }

    #[tokio::test]
    async fn disabling_an_account_is_seen_at_once() {
        let fx = Fixture::new().await;
        fx.put(&access()).await;
        let id = fx.account.to_string();
        let disabled = fx
            .admin(Method::POST, &format!("/api/accounts/{id}/disable"))
            .await
            .await;
        assert_eq!(disabled.status_code(), StatusCode::NO_CONTENT);

        let body = fx.ask("app", &fx.secret, "app", &id).await.json::<Value>();
        assert_eq!(body, json!({ "active": false, "grants": [], "roles": [] }));
    }

    #[tokio::test]
    async fn only_the_client_itself_may_ask() {
        let fx = Fixture::new().await;
        let id = fx.account.to_string();
        let other = fx
            .app
            .register_client("other", "other.example.com", "other", true)
            .await
            .unwrap();

        let response = fx.ask("other", &other, "app", &id).await;
        assert_eq!(response.status_code(), StatusCode::FORBIDDEN);
        let response = fx.ask("app", "wrong", "app", &id).await;
        assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
        let response = fx
            .server
            .get(&format!("/api/clients/app/accounts/{id}/grants"))
            .await;
        assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn deleting_an_account_or_a_client_deletes_its_records() {
        let fx = Fixture::new().await;
        fx.put(&access()).await;
        let deleted = fx
            .admin(Method::DELETE, &format!("/api/accounts/{}", fx.account))
            .await
            .await;
        assert_eq!(
            deleted.status_code(),
            StatusCode::NO_CONTENT,
            "{}",
            deleted.text()
        );
        let db = &fx.app.state.db;
        assert!(
            db.account_grants()
                .for_client("app")
                .await
                .unwrap()
                .is_empty()
        );

        let other = fx
            .app
            .seed_account("c@example.com", "pw-12345678", false)
            .await;
        db.account_grants()
            .set(
                other.id,
                "app",
                &bastion_api::AccountGrants::default(),
                "test",
            )
            .await
            .unwrap();
        db.clients().delete("app").await.unwrap();
        assert!(
            db.account_grants()
                .for_client("app")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn making_an_account_makes_its_access() {
        let fx = Fixture::new().await;
        let response = fx
            .admin(Method::POST, "/api/accounts")
            .await
            .json(&json!({ "email": "new@example.com", "notify": false, "grants": { "app": access() } }))
            .await;
        assert_eq!(
            response.status_code(),
            StatusCode::CREATED,
            "{}",
            response.text()
        );
        let account = response.json::<Value>()["account"]
            .as_str()
            .unwrap()
            .to_owned();

        let body = fx
            .ask("app", &fx.secret, "app", &account)
            .await
            .json::<Value>();
        // Not an account until the link is completed.
        assert_eq!(body["active"], false);
        let records = fx.admin(Method::GET, "/api/clients/app/grants").await.await;
        assert_eq!(records.json::<Value>()[0]["account"], account.as_str());

        // Grants for a client with no schema stop the account being made.
        let response = fx
            .admin(Method::POST, "/api/accounts")
            .await
            .json(&json!({ "email": "two@example.com", "notify": false, "grants": { "ghost": access() } }))
            .await;
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
    }
}

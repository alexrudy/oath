//! A client's trusted publishers, and their exchange history.

use std::time::Duration;

use axum::Json;
use axum::extract::Path;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::response::IntoResponse as _;
use axum::{extract::State, response::Response};
use bastion_api::{
    ClaimRule, CreatePublisherRequest, PublisherCeiling, PublisherDetail, PutPublisher,
    TrustedTokenInfo,
};
use http::StatusCode;
use jiff::Timestamp;
use oath_grants::{Detail, Grants};
use oath_types::token::OAuthErrorResponse;

use super::common::{answered, visible_client};
use super::policy::{
    grants_unchanged_for_manager, grants_unchanged_for_registrar, within_ceiling,
    within_publisher_ceiling,
};
use super::publishing::PublishingState;
use crate::auth::registrar::PublisherAccess;
use crate::db::Database;
use crate::error::{Error, Result};
use crate::handlers::api::{error_response, json_body, path_params};
use crate::models::Operation;
use crate::models::{AuditAction, PublisherId, TrustedPublisher, TrustedToken};
use crate::oauth::trust::PublisherValues;

impl From<TrustedPublisher> for PublisherDetail {
    fn from(publisher: TrustedPublisher) -> Self {
        PublisherDetail {
            id: publisher.id,
            issuer: publisher.issuer,
            claims: publisher
                .claims
                .into_iter()
                .map(|(key, value)| ClaimRule { key, value })
                .collect(),
            scope: publisher.scopes.to_string(),
            grants: publisher.grants,
            lifetime: publisher.lifetime.as_secs(),
            over_ceiling: None,
        }
    }
}

/// A publisher as the API shows it, flagged if it is over the client's ceiling.
pub(super) fn publisher_detail(
    publisher: TrustedPublisher,
    ceiling: Option<&PublisherCeiling>,
) -> PublisherDetail {
    let over_ceiling = ceiling.and_then(|ceiling| publisher.over_ceiling(ceiling));
    PublisherDetail {
        over_ceiling,
        ..publisher.into()
    }
}

/// Check that grants fit the client's schema, which they need to have.
async fn check_grants(db: &Database, client_id: &str, grants: &[Detail]) -> Result<()> {
    if grants.is_empty() {
        return Ok(());
    }
    let schema = db.grant_schemas().get(client_id).await?.ok_or_else(|| {
        Error::invalid_request(
            "The client has no grants schema, so its publishers cannot have grants",
        )
    })?;
    Grants::from_details(&schema, grants)
        .map(|_| ())
        .map_err(|error| Error::invalid_request(format!("Invalid grants: {error}")))
}

/// What a caller is told when it may not see a publisher's client: the same as when there is
/// no such publisher, so it cannot tell the two apart.
fn publisher_or_client_missing(_client_missing: Response) -> Response {
    publisher_not_found()
}

/// The `409` for a publisher which the client already has: the same issuer and claims.
fn publisher_exists(existing: &TrustedPublisher) -> Response {
    (
        StatusCode::CONFLICT,
        Json(serde_json::json!({
            "error": "conflict",
            "error_description": format!(
                "the client already has publisher {} with this issuer and these claims",
                existing.id
            ),
            "publisher_id": existing.id,
        })),
    )
        .into_response()
}

fn publisher_not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, "not_found", "publisher not found")
}

/// List a client's trusted publishers
#[utoipa::path(
    get,
    path = "/clients/{id}/trusted-publishers",
    tag = "trusted publishers",
    params(("id" = String, Path, description = "Client id")),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"]), ("access_token" = ["bastion:client:publishers"])),
    responses(
        (status = 200, description = "The publishers", body = Vec<PublisherDetail>),
        (status = 404, description = "No such client", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn list_publishers(
    State(state): State<PublishingState>,
    access: PublisherAccess,
    Path(client_id): Path<String>,
) -> Result<Response> {
    if let Err(response) = access.require(Operation::Publishers) {
        return Ok(response);
    }
    let client = match visible_client(&state.clients, &state.db, &access, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };

    let publishers = state
        .db
        .trusted_publishers()
        .for_client(&client_id)
        .await?
        .into_iter()
        .map(|publisher| publisher_detail(publisher, client.publisher_ceiling.as_ref()))
        .collect::<Vec<PublisherDetail>>();
    Ok(Json(publishers).into_response())
}

/// Create a trusted publisher
#[utoipa::path(
    post,
    path = "/clients/{id}/trusted-publishers",
    tag = "trusted publishers",
    params(("id" = String, Path, description = "Client id"), ("dry_run" = Option<bool>, Query, description = "Make every check and change nothing. The answer is what the request would have been, without a secret, and has `Bastion-Dry-Run: true`")),
    request_body = CreatePublisherRequest,
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"]), ("access_token" = ["bastion:client:publishers"])),
    responses(
        (status = 201, description = "Created", body = PublisherDetail),
        (status = 400, description = "The request is not valid", body = OAuthErrorResponse),
        (status = 404, description = "No such client", body = OAuthErrorResponse),
        (status = 409, description = "The client has a publisher with this issuer and these claims. The answer has its `publisher_id`", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn create_publisher(
    State(state): State<PublishingState>,
    admin: PublisherAccess,
    Path(client_id): Path<String>,
    body: Result<Json<CreatePublisherRequest>, JsonRejection>,
) -> Result<Response> {
    let request = json_body(body)?;
    if let Err(response) = admin.require(Operation::Publishers) {
        return Ok(response);
    }
    if request
        .client_id
        .as_ref()
        .is_some_and(|id| *id != client_id)
    {
        return Err(Error::invalid_request("client_id does not match the path"));
    }
    let client = match visible_client(&state.clients, &state.db, &admin, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };
    if let Err(response) = admin.writable(&client) {
        return Ok(response);
    }

    let values = PublisherValues::new(
        &state.trusted,
        &request.issuer,
        &request.claims,
        request.scope,
        Duration::from_secs(request.lifetime),
    )
    .map_err(Error::invalid_request)?;
    if let Err(response) = within_publisher_ceiling(&admin, &client, &values) {
        tracing::warn!(client_id, caller = %admin.caller(), "Publisher over the ceiling");
        return Ok(response);
    }
    if let Err(response) = grants_unchanged_for_manager(&admin, &[], &request.grants) {
        return Ok(response);
    }
    let PublisherValues {
        issuer,
        claims,
        scopes,
        lifetime,
    } = values;
    if let Err(response) = within_ceiling(&admin, &scopes) {
        admin
            .rejected(
                &state.audit,
                format!("client {client_id}"),
                "publisher scopes over the ceiling",
            )
            .await;
        return Ok(response);
    }

    if let Err(response) =
        grants_unchanged_for_registrar(&state.db, &admin, &client_id, &[], &request.grants).await?
    {
        admin
            .rejected(
                &state.audit,
                format!("client {client_id}"),
                "publisher grants set by a registrar",
            )
            .await;
        return Ok(response);
    }
    check_grants(&state.db, &client_id, &request.grants).await?;

    let publisher = TrustedPublisher {
        id: PublisherId::generate(),
        client_id,
        issuer,
        claims,
        scopes,
        grants: request.grants,
        lifetime,
        created_at: Timestamp::now(),
    };
    tracing::info!(client_id = %publisher.client_id, publisher = %publisher.id,
        "Registering trusted publisher");
    if admin.dry_run() {
        // The same check, which is not followed by a write.
        let same = state
            .db
            .trusted_publishers()
            .for_client(&publisher.client_id)
            .await?
            .into_iter()
            .find(|existing| existing.is_same_publisher(&publisher));
        return Ok(answered(
            &admin,
            match same {
                Some(existing) => publisher_exists(&existing),
                None => (
                    StatusCode::CREATED,
                    Json(publisher_detail(
                        publisher,
                        client.publisher_ceiling.as_ref(),
                    )),
                )
                    .into_response(),
            },
        ));
    }
    if let Some(existing) = state
        .db
        .trusted_publishers()
        .create_unless_same(&publisher)
        .await?
    {
        return Ok(publisher_exists(&existing));
    }
    state
        .audit
        .record(
            admin.caller(),
            AuditAction::PublisherRegister,
            format!("client {}", publisher.client_id),
            Some(format!("issuer {}", publisher.issuer)),
        )
        .await;

    Ok((
        StatusCode::CREATED,
        Json(publisher_detail(
            publisher,
            client.publisher_ceiling.as_ref(),
        )),
    )
        .into_response())
}

/// Get a trusted publisher
#[utoipa::path(
    get,
    path = "/clients/{client_id}/trusted-publishers/{publisher_id}",
    tag = "trusted publishers",
    params(("client_id" = String, Path, description = "Client id"), ("publisher_id" = Uuid, Path, description = "Trusted publisher id")),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"]), ("access_token" = ["bastion:client:publishers"])),
    responses(
        (status = 200, description = "The publisher", body = PublisherDetail),
        (status = 400, description = "The request is not valid", body = OAuthErrorResponse),
        (status = 404, description = "The client has no such publisher", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn get_publisher(
    State(state): State<PublishingState>,
    access: PublisherAccess,
    path: Result<Path<(String, PublisherId)>, PathRejection>,
) -> Result<Response> {
    let (client_id, publisher_id) = path_params(path)?;
    if let Err(response) = access.require(Operation::Publishers) {
        return Ok(response);
    }
    let client = match visible_client(&state.clients, &state.db, &access, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(publisher_or_client_missing(response)),
    };
    let Some(publisher) = state.db.trusted_publishers().get(publisher_id).await? else {
        return Ok(publisher_not_found());
    };

    if publisher.client_id != client_id {
        return Ok(publisher_not_found());
    }

    let detail = publisher_detail(publisher, client.publisher_ceiling.as_ref());
    Ok((StatusCode::OK, Json(detail)).into_response())
}

/// Replace a trusted publisher's settings
///
/// The issuer is kept if the body names none.
#[utoipa::path(
    put,
    path = "/clients/{client_id}/trusted-publishers/{publisher_id}",
    tag = "trusted publishers",
    params(("client_id" = String, Path, description = "Client id"), ("publisher_id" = Uuid, Path, description = "Trusted publisher id"), ("dry_run" = Option<bool>, Query, description = "Make every check and change nothing. The answer is what the request would have been, without a secret, and has `Bastion-Dry-Run: true`")),
    request_body = PutPublisher,
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"]), ("access_token" = ["bastion:client:publishers"])),
    responses(
        (status = 200, description = "The publisher as changed", body = PublisherDetail),
        (status = 400, description = "The request is not valid", body = OAuthErrorResponse),
        (status = 404, description = "The client has no such publisher", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn put_publisher(
    State(state): State<PublishingState>,
    admin: PublisherAccess,
    path: Result<Path<(String, PublisherId)>, PathRejection>,
    body: Result<Json<PutPublisher>, JsonRejection>,
) -> Result<Response> {
    let (client_id, publisher_id) = path_params(path)?;
    let request = json_body(body)?;
    if let Err(response) = admin.require(Operation::Publishers) {
        return Ok(response);
    }
    let client = match visible_client(&state.clients, &state.db, &admin, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(publisher_or_client_missing(response)),
    };
    if let Err(response) = admin.writable(&client) {
        return Ok(response);
    }
    if request
        .client_id
        .as_ref()
        .is_some_and(|id| *id != client_id)
    {
        return Err(Error::invalid_request("client_id does not match the path"));
    }

    if request.id.as_ref().is_some_and(|id| *id != publisher_id) {
        return Err(Error::invalid_request("id does not match the path"));
    }

    let Some(mut publisher) = state.db.trusted_publishers().get(publisher_id).await? else {
        return Ok(publisher_not_found());
    };

    if publisher.client_id != client_id {
        return Ok(publisher_not_found());
    }

    let values = PublisherValues::new(
        &state.trusted,
        request
            .issuer
            .as_deref()
            .unwrap_or_else(|| publisher.issuer.as_str()),
        &request.claims,
        request.scope,
        Duration::from_secs(request.lifetime),
    )
    .map_err(Error::invalid_request)?;
    if let Err(response) = within_publisher_ceiling(&admin, &client, &values) {
        tracing::warn!(client_id, caller = %admin.caller(), "Publisher over the ceiling");
        return Ok(response);
    }
    if let Err(response) = grants_unchanged_for_manager(&admin, &publisher.grants, &request.grants)
    {
        return Ok(response);
    }
    let PublisherValues {
        issuer,
        claims,
        scopes,
        lifetime,
    } = values;

    if let Err(response) = within_ceiling(&admin, &scopes) {
        admin
            .rejected(
                &state.audit,
                format!("client {client_id}"),
                "publisher scopes over the ceiling",
            )
            .await;
        return Ok(response);
    }
    if let Err(response) = grants_unchanged_for_registrar(
        &state.db,
        &admin,
        &client_id,
        &publisher.grants,
        &request.grants,
    )
    .await?
    {
        admin
            .rejected(
                &state.audit,
                format!("client {client_id}"),
                "publisher grants set by a registrar",
            )
            .await;
        return Ok(response);
    }
    check_grants(&state.db, &client_id, &request.grants).await?;

    publisher.issuer = issuer;
    publisher.claims = claims;
    publisher.scopes = scopes;
    publisher.grants = request.grants;
    publisher.lifetime = lifetime;

    if !admin.dry_run() {
        state.db.trusted_publishers().store(&publisher).await?;
        state
            .audit
            .record(
                admin.caller(),
                AuditAction::PublisherUpdate,
                format!("client {client_id}"),
                Some(format!("issuer {}", publisher.issuer)),
            )
            .await;
    }

    Ok(answered(
        &admin,
        (
            StatusCode::OK,
            Json(publisher_detail(
                publisher,
                client.publisher_ceiling.as_ref(),
            )),
        )
            .into_response(),
    ))
}

/// Delete a trusted publisher
#[utoipa::path(
    delete,
    path = "/clients/{client_id}/trusted-publishers/{publisher_id}",
    tag = "trusted publishers",
    params(("client_id" = String, Path, description = "Client id"), ("publisher_id" = Uuid, Path, description = "Trusted publisher id"), ("dry_run" = Option<bool>, Query, description = "Make every check and change nothing. The answer is what the request would have been, without a secret, and has `Bastion-Dry-Run: true`")),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"]), ("access_token" = ["bastion:client:publishers"])),
    responses(
        (status = 204, description = "Deleted"),
        (status = 400, description = "The request is not valid", body = OAuthErrorResponse),
        (status = 404, description = "The client has no such publisher", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn delete_publisher(
    State(state): State<PublishingState>,
    admin: PublisherAccess,
    path: Result<Path<(String, PublisherId)>, PathRejection>,
) -> Result<Response> {
    let (client_id, publisher_id) = path_params(path)?;
    if let Err(response) = admin.require(Operation::Publishers) {
        return Ok(response);
    }
    let client = match visible_client(&state.clients, &state.db, &admin, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(publisher_or_client_missing(response)),
    };
    if let Err(response) = admin.writable(&client) {
        return Ok(response);
    }
    let Some(publisher) = state.db.trusted_publishers().get(publisher_id).await? else {
        return Ok(publisher_not_found());
    };

    if publisher.client_id != client_id {
        return Ok(publisher_not_found());
    }

    if !admin.dry_run() {
        state.db.trusted_publishers().delete(publisher_id).await?;
        state
            .audit
            .record(
                admin.caller(),
                AuditAction::PublisherDelete,
                format!("client {client_id}"),
                Some(format!("issuer {}", publisher.issuer)),
            )
            .await;
    }

    Ok(answered(&admin, StatusCode::NO_CONTENT.into_response()))
}

impl From<TrustedToken> for TrustedTokenInfo {
    fn from(token: TrustedToken) -> Self {
        Self {
            publisher: token.publisher,
            jti: token.jti,
            issued_at: token.issued_at,
            expires_at: token.expires_at,
            minted: token.minted,
            presented: token.presented,
            request: token.request,
        }
    }
}

/// Exchange history of a client's publisher
#[utoipa::path(
    get,
    path = "/clients/{client_id}/trusted-publishers/{publisher_id}/activity",
    tag = "trusted publishers",
    params(("client_id" = String, Path, description = "Client id"), ("publisher_id" = Uuid, Path, description = "Trusted publisher id")),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"]), ("access_token" = ["bastion:client:publishers"])),
    responses(
        (status = 200, description = "The recorded exchanges", body = Vec<TrustedTokenInfo>),
        (status = 400, description = "The request is not valid", body = OAuthErrorResponse),
        (status = 404, description = "The client has no such publisher", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn publisher_activity(
    State(state): State<PublishingState>,
    access: PublisherAccess,
    path: Result<Path<(String, PublisherId)>, PathRejection>,
) -> Result<Response> {
    let (client_id, publisher_id) = path_params(path)?;
    if let Err(response) = access.require(Operation::Publishers) {
        return Ok(response);
    }
    if let Err(response) = visible_client(&state.clients, &state.db, &access, &client_id).await? {
        return Ok(publisher_or_client_missing(response));
    }
    let Some(publisher) = state.db.trusted_publishers().get(publisher_id).await? else {
        return Ok(publisher_not_found());
    };

    if publisher.client_id != client_id {
        return Ok(publisher_not_found());
    }

    let tokens = state
        .db
        .trusted_tokens()
        .list(publisher_id)
        .await?
        .into_iter()
        .map(TrustedTokenInfo::from)
        .collect::<Vec<_>>();

    Ok(Json(tokens).into_response())
}

/// Exchange history of a publisher
///
/// Names the publisher without its client.
#[utoipa::path(
    get,
    path = "/trusted-publishers/{publisher_id}/activity",
    tag = "trusted publishers",
    params(("publisher_id" = Uuid, Path, description = "Trusted publisher id")),
    security(("session" = []), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"]), ("access_token" = ["bastion:client:publishers"])),
    responses(
        (status = 200, description = "The recorded exchanges", body = Vec<TrustedTokenInfo>),
        (status = 400, description = "The request is not valid", body = OAuthErrorResponse),
        (status = 404, description = "The client has no such publisher", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn get_publisher_activity(
    State(state): State<PublishingState>,
    access: PublisherAccess,
    path: Result<Path<PublisherId>, PathRejection>,
) -> Result<Response> {
    let publisher_id = path_params(path)?;
    if let Err(response) = access.require(Operation::Publishers) {
        return Ok(response);
    }
    let Some(publisher) = state.db.trusted_publishers().get(publisher_id).await? else {
        return Ok(publisher_not_found());
    };
    if let Err(response) =
        visible_client(&state.clients, &state.db, &access, &publisher.client_id).await?
    {
        return Ok(publisher_or_client_missing(response));
    }

    let tokens = state
        .db
        .trusted_tokens()
        .list(publisher_id)
        .await?
        .into_iter()
        .map(TrustedTokenInfo::from)
        .collect::<Vec<_>>();

    Ok(Json(tokens).into_response())
}

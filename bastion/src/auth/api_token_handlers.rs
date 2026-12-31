//! The endpoints and account page actions for [API tokens](super::api_tokens).

use axum::Form;
use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::response::{Html, IntoResponse as _, Redirect, Response};
use bastion_api::{CreateApiTokenRequest, CreateApiTokenResponse};
use http::StatusCode;
use oath_types::token::OAuthErrorResponse;
use oath_types::{Scope, ScopeSet};
use serde::Deserialize;

use super::access::{AccountsAdmin, AccountsReader, Caller, CurrentApiToken, RecentAdmin};
use super::api_tokens::{self, NewApiToken};
use super::middleware::{AdminUser, AuthenticatedUser};
use crate::csrf::CsrfToken;
use crate::error::{Error, Result};
use crate::handlers::api::{error_response, json_body, path_params};
use crate::models::{AccountId, ApiTokenInfo, AuditAction, TokenId};
use crate::scope::BastionScope as _;
use crate::server::AppState;
use crate::views::api_tokens::ApiTokenView;

/// A lifetime as a person writes it, such as `30d`. Blank is none.
fn parse_ttl(ttl: Option<&str>) -> Result<Option<std::time::Duration>> {
    ttl.map(str::trim)
        .filter(|ttl| !ttl.is_empty())
        .map(|ttl| {
            humantime::parse_duration(ttl)
                .map_err(|_| Error::invalid_request("ttl is a duration, such as 30d"))
        })
        .transpose()
}

/// Create an API token
///
/// For the signed-in administrator's own account, and only if they signed in within the
/// last 10 minutes. No bearer token can create one. The token is sent once.
#[utoipa::path(
    post,
    path = "/api-tokens",
    tag = "api tokens",
    request_body = CreateApiTokenRequest,
    security(("session" = [])),
    responses(
        (status = 201, description = "The token", body = CreateApiTokenResponse),
        (status = 400, description = "The request is not valid, or API tokens are not enabled", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn create_api_token(
    State(state): State<AppState>,
    admin: RecentAdmin,
    body: Result<Json<CreateApiTokenRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<CreateApiTokenResponse>)> {
    let request = json_body(body)?;
    let new = NewApiToken {
        account: admin.account(),
        name: request.name,
        scope: request.scope,
        ttl: parse_ttl(request.ttl.as_deref())?,
    };
    let (info, token) = api_tokens::issue(&state.config.api_tokens, &state.db, new).await?;
    state
        .audit(
            &Caller::Session {
                account: admin.account(),
            },
            AuditAction::ApiTokenCreate,
            format!("API token {}", info.id),
            Some(format!("name {:?}, scope {}", info.name, info.scope)),
        )
        .await;
    Ok((
        StatusCode::CREATED,
        Json(CreateApiTokenResponse {
            id: info.id,
            token,
            scope: info.scope,
            expires_at: info.expires_at,
        }),
    ))
}

/// List API tokens
///
/// Every administrator's, including revoked and expired ones still on record. Never the
/// tokens themselves.
#[utoipa::path(
    get,
    path = "/api-tokens",
    tag = "api tokens",
    security(("session" = []), ("local_token" = ["bastion:admin:accounts"]), ("api_token" = ["bastion:admin:accounts"]), ("local_token" = ["bastion:admin:accounts:read"]), ("api_token" = ["bastion:admin:accounts:read"])),
    responses(
        (status = 200, description = "The tokens", body = Vec<ApiTokenInfo>),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn list_api_tokens(
    State(state): State<AppState>,
    _: AccountsReader,
) -> Result<Json<Vec<ApiTokenInfo>>> {
    Ok(Json(state.db.api_tokens().list().await?))
}

/// Revoke an API token
#[utoipa::path(
    delete,
    path = "/api-tokens/{id}",
    tag = "api tokens",
    params(("id" = Uuid, Path, description = "Token id")),
    security(("session" = []), ("local_token" = ["bastion:admin:accounts"]), ("api_token" = ["bastion:admin:accounts"])),
    responses(
        (status = 204, description = "Revoked"),
        (status = 400, description = "Not a token id, or a session request which is not JSON", body = OAuthErrorResponse),
        (status = 404, description = "No such token", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn revoke_api_token(
    State(state): State<AppState>,
    admin: AccountsAdmin,
    path: Result<Path<TokenId>, PathRejection>,
) -> Result<Response> {
    let id = path_params(path)?;
    if !state.db.api_tokens().revoke(id).await? {
        return Ok(error_response(
            StatusCode::NOT_FOUND,
            "not_found",
            "API token not found",
        ));
    }
    tracing::info!(token = %id, caller = %admin.caller(), "Revoked an API token");
    state
        .audit(
            admin.caller(),
            AuditAction::ApiTokenRevoke,
            format!("API token {id}"),
            None,
        )
        .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Revoke the API token in use
///
/// A token revokes itself, whatever its scope.
#[utoipa::path(
    delete,
    path = "/api-tokens/current",
    tag = "api tokens",
    security(("api_token" = [])),
    responses(
        (status = 204, description = "Revoked"),
        crate::openapi::AccessErrors,
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn revoke_current_api_token(
    State(state): State<AppState>,
    current: CurrentApiToken,
) -> Result<StatusCode> {
    let account = state
        .db
        .api_tokens()
        .list()
        .await?
        .into_iter()
        .find(|token| token.id == current.id())
        .map(|token| token.account);
    state.db.api_tokens().revoke(current.id()).await?;
    tracing::info!(token = %current.id(), "An API token revoked itself");
    if let Some(account) = account {
        let caller = Caller::ApiToken {
            account,
            token: current.id(),
        };
        state
            .audit(
                &caller,
                AuditAction::ApiTokenRevoke,
                format!("API token {}", current.id()),
                Some("revoked itself".into()),
            )
            .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The form on the account page which creates a token.
#[derive(Debug, Deserialize)]
pub struct CreateApiTokenForm {
    name: String,
    ttl: Option<String>,
    /// Checkboxes: present when ticked.
    clients_read: Option<String>,
    accounts_read: Option<String>,
    clients: Option<String>,
    accounts: Option<String>,
    csrf: String,
}

/// A token is only ever created by the administrator it will act as.
fn own_account(user: &AuthenticatedUser, segment: &str) -> Result<AccountId> {
    let account = user.manage(segment)?.id();
    if account != user.id {
        return Err(Error::forbidden());
    }
    Ok(account)
}

/// Go to the form which creates a token, signing in again first if the last sign-in is not
/// recent. Someone sent to sign in when they submit the form comes back here too.
pub async fn new_api_token_page(
    State(state): State<AppState>,
    admin: AdminUser,
    Path(account): Path<String>,
) -> Result<Redirect> {
    let account = own_account(&admin.user, &account)?;
    if !admin.user.signed_in_recently(state.db.clock().now()) {
        return Err(Error::reauthentication_required());
    }
    Ok(Redirect::to(&format!("/account/{account}#api-tokens")))
}

/// Create a token from the account page, and show it once.
pub async fn create_api_token_page(
    State(state): State<AppState>,
    admin: AdminUser,
    csrf: CsrfToken,
    Path(account): Path<String>,
    Form(form): Form<CreateApiTokenForm>,
) -> Result<Html<String>> {
    csrf.verify(&form.csrf)?;
    let account = own_account(&admin.user, &account)?;
    if !admin.user.signed_in_recently(state.db.clock().now()) {
        return Err(Error::reauthentication_required());
    }

    let scope: ScopeSet = [
        (form.clients_read, Scope::BASTION_CLIENTS_READ),
        (form.accounts_read, Scope::BASTION_ACCOUNTS_READ),
        (form.clients, Scope::BASTION_CLIENTS),
        (form.accounts, Scope::BASTION_ACCOUNTS),
    ]
    .into_iter()
    .filter_map(|(ticked, scope)| ticked.map(|_| scope))
    .collect();
    let new = NewApiToken {
        account,
        name: form.name,
        scope,
        ttl: parse_ttl(form.ttl.as_deref())?,
    };
    let (info, token) = api_tokens::issue(&state.config.api_tokens, &state.db, new).await?;

    state
        .audit(
            &admin.caller(),
            AuditAction::ApiTokenCreate,
            format!("API token {}", info.id),
            Some(format!("name {:?}, scope {}", info.name, info.scope)),
        )
        .await;

    state.templates.view(&ApiTokenView {
        token: token.revealed(),
        info: &info,
        user: &admin,
        page: "profile",
    })
}

#[derive(Debug, Deserialize)]
pub struct RevokeApiTokenForm {
    csrf: String,
}

/// Revoke one of an account's tokens from its page. Any administrator may, as with
/// `DELETE /api/api-tokens/{id}`.
pub async fn revoke_api_token_page(
    State(state): State<AppState>,
    admin: AdminUser,
    csrf: CsrfToken,
    Path((account, id)): Path<(String, TokenId)>,
    Form(form): Form<RevokeApiTokenForm>,
) -> Result<Redirect> {
    csrf.verify(&form.csrf)?;
    let account = admin.user.manage(&account)?.id();

    let tokens = state.db.api_tokens().list_for(account).await?;
    if !tokens.iter().any(|token| token.id == id) {
        return Err(Error::forbidden());
    }
    state.db.api_tokens().revoke(id).await?;
    tracing::info!(token = %id, %account, admin_id = %admin.id(), "Revoked an API token");
    state
        .audit(
            &admin.caller(),
            AuditAction::ApiTokenRevoke,
            format!("API token {id}"),
            None,
        )
        .await;

    Ok(Redirect::to(&format!("/account/{account}")))
}

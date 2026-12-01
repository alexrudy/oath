//! Account management endpoint handlers

use crate::auth::access::ManagedAccount;
use crate::models::AccountId;
use axum::response::Html;
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use oath_types::ScopeSet;
use oath_types::token::OAuthErrorResponse;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use webauthn_rs::prelude::CredentialID;

use crate::error::{Error, Result};
use crate::models::Authorization;
use crate::models::account::PasskeyInfo;
use crate::server::AppState;
use crate::views::{AccountDetailView, AccountListItemView};

use super::access::SelfService;
use super::middleware::AuthenticatedUser;

// ===============
// Manage Passkeys
// ===============
/// The registered passkeys
#[derive(utoipa::ToSchema, Debug, Serialize)]
pub struct ListPasskeysResponse {
    /// Every passkey of the account
    pub passkeys: Vec<PasskeyInfo>,
}

/// List your passkeys
#[utoipa::path(
    get,
    path = "/account/passkeys",
    tag = "account self-service",
    security(("session" = []), ("access_token" = ["bastion:account"])),
    responses(
        (status = 200, description = "The passkeys", body = ListPasskeysResponse),
        crate::openapi::AccessErrors,
    ),
)]
#[tracing::instrument(skip(state, user))]
pub async fn list_passkeys(
    State(state): State<AppState>,
    user: SelfService,
) -> Result<Json<ListPasskeysResponse>> {
    tracing::info!(account_id = %user.id(), "Listing passkeys");

    let account = state
        .account_manager
        .load_account(&state.db, user.id())
        .await?;

    let passkeys = account.passkeys.iter().map(|pk| pk.info()).collect();
    Ok(Json(ListPasskeysResponse { passkeys }))
}

/// Revoke one of an account's passkeys.
///
/// The route is `/account/{account}/passkeys/{passkey_id}`, so both segments are
/// extracted together as a tuple: axum extracts each `Path` against *all* of a
/// route's parameters, so two separate `Path`s cannot work.
pub async fn hx_revoke_passkey(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path((account, passkey)): Path<(String, CredentialID)>,
) -> Result<StatusCode> {
    let account_id = user.manage(&account)?;
    tracing::info!(%account_id, "Revoking passkey");

    state
        .account_manager
        .remove_passkey(&state.db, account_id.id(), &passkey)
        .await?;

    Ok(StatusCode::OK)
}

// ============================================================================
// List Authorizations
// ============================================================================

/// Response containing list of authorized applications
#[derive(utoipa::ToSchema, Debug, Serialize)]
pub struct ListAuthorizationsResponse {
    /// List of authorized applications
    pub authorizations: Vec<AuthorizationInfo>,
}

/// Information about an authorized application
#[derive(utoipa::ToSchema, Debug, Serialize)]
pub struct AuthorizationInfo {
    /// Unique ID for this authorization
    pub id: Uuid,
    /// Client ID of the application
    pub client_id: String,
    /// When authorization was granted
    #[schema(value_type = String, format = DateTime)]
    pub granted_at: String,
    /// When authorization was last used
    #[schema(value_type = String, format = DateTime)]
    pub last_used: String,
    /// Scopes granted
    #[schema(value_type = String)]
    pub scopes: ScopeSet,
}

impl From<Authorization> for AuthorizationInfo {
    fn from(auth: Authorization) -> Self {
        Self {
            id: auth.id,
            client_id: auth.client_id,
            granted_at: auth.granted_at.to_string(),
            last_used: auth.last_used.to_string(),
            scopes: auth.scopes,
        }
    }
}

/// List the applications you have authorized
///
/// Most recently used first.
#[utoipa::path(
    get,
    path = "/account/authorizations",
    tag = "account self-service",
    security(("session" = []), ("access_token" = ["bastion:account"])),
    responses(
        (status = 200, description = "The authorizations", body = ListAuthorizationsResponse),
        crate::openapi::AccessErrors,
    ),
)]
#[tracing::instrument(skip(state, user))]
pub async fn list_authorizations(
    State(state): State<AppState>,
    user: SelfService,
) -> Result<Json<ListAuthorizationsResponse>> {
    tracing::info!(account_id = %user.id(), "Listing authorizations");

    let mut authorizations: Vec<AuthorizationInfo> = state
        .db
        .authorizations()
        .list(user.id())
        .await?
        .into_iter()
        .map(Into::into)
        .collect();

    // Sort by last used (most recent first)
    authorizations
        .sort_by(|a: &AuthorizationInfo, b: &AuthorizationInfo| b.last_used.cmp(&a.last_used));

    tracing::info!(
        account_id = %user.id(),
        count = authorizations.len(),
        "Authorizations listed"
    );

    Ok(Json(ListAuthorizationsResponse { authorizations }))
}

// ============================================================================
// Revoke Authorization
// ============================================================================

/// Request to revoke an authorization
#[derive(utoipa::ToSchema, Debug, Deserialize)]
pub struct RevokeAuthorizationRequest {
    /// ID of the authorization to revoke
    pub authorization_id: Uuid,
}

/// Response after revoking authorization
#[derive(utoipa::ToSchema, Debug, Serialize)]
pub struct RevokeAuthorizationResponse {
    /// Whether revocation was successful
    pub success: bool,
    /// Message describing the result
    pub message: String,
}

#[tracing::instrument(skip(state, user))]
pub async fn hx_revoke_authorization(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path((account, authorization_id)): Path<(String, Uuid)>,
) -> Result<StatusCode> {
    let account_id = user.manage(&account)?;

    match state
        .db
        .authorizations()
        .revoke_by_id(account_id.id(), authorization_id)
        .await?
    {
        Some(auth) => {
            tracing::info!(
                %account_id,
                authorization_id = %authorization_id,
                client_id = %auth.client_id,
                "Authorization revoked"
            );
            Ok(StatusCode::OK)
        }
        None => Ok(StatusCode::NOT_FOUND),
    }
}

/// Revoke an application's authorization
///
/// Answers `200` with `success: false` if the account has no such authorization.
#[utoipa::path(
    post,
    path = "/account/{account}/authorizations/revoke",
    tag = "account self-service",
    params(("account" = String, Path, description = "Account id, or `@me` for the caller's own")),
    request_body = RevokeAuthorizationRequest,
    security(("session" = []), ("access_token" = ["bastion:account"])),
    responses(
        (status = 200, description = "Whether it was revoked", body = RevokeAuthorizationResponse),
        (status = 400, description = "The request is not valid", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
        (status = 422, description = "The body could not be read. This answer is plain text"),
    ),
)]
#[tracing::instrument(skip(state, user))]
pub async fn revoke_authorization(
    State(state): State<AppState>,
    user: SelfService,
    Path(account): Path<String>,
    Json(req): Json<RevokeAuthorizationRequest>,
) -> Result<Json<RevokeAuthorizationResponse>> {
    let account_id = user.manage(&account)?;

    tracing::info!(
        %account_id,
        authorization_id = %req.authorization_id,
        "Revoking authorization"
    );

    let revoked = state
        .db
        .authorizations()
        .revoke_by_id(account_id.id(), req.authorization_id)
        .await?;

    if let Some(auth) = &revoked {
        tracing::info!(
            %account_id,
            authorization_id = %req.authorization_id,
            client_id = %auth.client_id,
            "Authorization revoked"
        );
    }

    if revoked.is_some() {
        Ok(Json(RevokeAuthorizationResponse {
            success: true,
            message: "Authorization revoked successfully".to_string(),
        }))
    } else {
        Ok(Json(RevokeAuthorizationResponse {
            success: false,
            message: "Authorization not found".to_string(),
        }))
    }
}

// ============================================================================
// Account Information
// ============================================================================

/// A summary of an account
#[derive(utoipa::ToSchema, Debug, Serialize)]
pub struct AccountInfoResponse {
    /// The account's id
    pub id: AccountId,
    /// Email address of the account
    pub email: String,
    /// Number of registered passkeys
    pub passkey_count: usize,
    /// Number of authorized applications
    pub authorization_count: usize,
}

/// Summarize an account
///
/// An administrator's session may name any account. Anyone else may only name their own.
#[utoipa::path(
    get,
    path = "/account/{account}/info",
    tag = "account self-service",
    params(("account" = String, Path, description = "Account id, or `@me` for the caller's own")),
    security(("session" = []), ("access_token" = ["bastion:account"])),
    responses(
        (status = 200, description = "The summary", body = AccountInfoResponse),
        (status = 400, description = "Not an account id", body = OAuthErrorResponse),
        (status = 404, description = "No such account", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
#[tracing::instrument(skip(state, auth))]
pub async fn get_account_info(
    State(state): State<AppState>,
    auth: SelfService,
    Path(account): Path<String>,
) -> Result<Json<AccountInfoResponse>> {
    let account_id = auth.manage(&account)?;
    tracing::info!(%account_id, "Getting account info");

    // Load account to get passkey count
    let account = state
        .account_manager
        .load_account(&state.db, account_id.id())
        .await?;

    // Count authorizations
    let authorization_count = state.db.authorizations().count(account_id.id()).await?;

    Ok(Json(AccountInfoResponse {
        id: account.id,
        email: account.email,
        passkey_count: account.passkeys.len(),
        authorization_count,
    }))
}

// ============================================================================
// Account Status Management
// ============================================================================

/// Helper function to toggle account status between active and disabled
///
/// This function loads the target account, determines its current status,
/// and toggles it to the opposite state. It handles both enabling disabled
/// accounts and disabling active accounts.
///
/// # Arguments
/// * `state` - Application state containing account manager
/// * `admin_id` - Id of the admin performing the action
/// * `target` - The account to toggle
async fn toggle_account_status_impl(
    state: &AppState,
    admin_id: AccountId,
    target: ManagedAccount,
) -> Result<()> {
    let target_id = target.id();
    if target_id == admin_id {
        return Err(Error::invalid_request("Can't toggle current user"));
    }

    // Load the account to get current status
    let account = state
        .account_manager
        .load_account(&state.db, target_id)
        .await?;

    // Toggle the status
    let new_active = !account.is_active();

    tracing::info!(
        %admin_id,
        %target_id,
        current_status = %account.is_active(),
        new_status = %new_active,
        "Toggling account status"
    );

    if new_active {
        state
            .account_manager
            .enable_account(&state.db, target_id)
            .await?;
    } else {
        state
            .account_manager
            .disable_account(&state.db, target_id)
            .await?;
    }

    Ok(())
}

/// HTMX handler to toggle account status (for accounts list)
#[tracing::instrument(skip(state, user))]
pub async fn hx_toggle_account_status(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(account): Path<String>,
) -> Result<Html<String>> {
    let target = user.manage(&account)?;

    toggle_account_status_impl(&state, user.id, target).await?;

    // Reload the account to get updated status
    let updated_account = state
        .account_manager
        .load_account(&state.db, target.id())
        .await?;

    // Return updated account list item HTML
    state.templates.view(&AccountListItemView {
        account: updated_account.info(),
        user: &user,
    })
}

// ============================================================================
// Admin Promotion
// ============================================================================

/// Helper function to toggle admin status between admin and regular user
///
/// This function loads the target account, determines its current admin status,
/// and toggles it to the opposite state. It handles both promoting users to
/// admin and demoting admins to regular users.
///
/// # Arguments
/// * `state` - Application state containing account manager
/// * `admin_id` - Id of the admin performing the action
/// * `target` - The account to toggle
async fn toggle_admin_status_impl(
    state: &AppState,
    admin_id: AccountId,
    target: ManagedAccount,
) -> Result<()> {
    let target_id = target.id();
    if target_id == admin_id {
        return Err(Error::invalid_request("Can't toggle current user"));
    }
    // Load the account to get current admin status
    let account = state
        .account_manager
        .load_account(&state.db, target_id)
        .await?;

    // Toggle the admin status
    let new_admin = !account.admin;

    tracing::info!(
        %admin_id,
        %target_id,
        current_admin = %account.admin,
        new_admin = %new_admin,
        "Toggling admin status"
    );

    if new_admin {
        state
            .account_manager
            .promote_to_admin(&state.db, target_id)
            .await?;
    } else {
        state
            .account_manager
            .demote_from_admin(&state.db, target_id)
            .await?;
    }

    Ok(())
}

/// HTMX handler to toggle admin status (for accounts list)
#[tracing::instrument(skip(state, user))]
pub async fn hx_toggle_admin_status(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(account): Path<String>,
) -> Result<Html<String>> {
    let target = user.manage(&account)?;

    toggle_admin_status_impl(&state, user.id, target).await?;

    // Reload the account to get updated admin status
    let updated_account = state
        .account_manager
        .load_account(&state.db, target.id())
        .await?;

    // Return updated account list item HTML
    state.templates.view(&AccountListItemView {
        account: updated_account.info(),
        user: &user,
    })
}

/// HTMX handler to toggle admin status (for account detail page)
#[tracing::instrument(skip(state, user))]
pub async fn hx_toggle_admin_status_detail(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(account): Path<String>,
) -> Result<Html<String>> {
    let target = user.manage(&account)?;

    toggle_admin_status_impl(&state, user.id, target).await?;

    // Reload the account to get updated admin status
    let updated_account = state
        .account_manager
        .load_account(&state.db, target.id())
        .await?;

    // Return updated account detail section HTML
    state.templates.view(&AccountDetailView {
        account: updated_account.info(),
        user: &user,
    })
}

/// HTMX handler to toggle account status (for account detail page)
#[tracing::instrument(skip(state, user))]
pub async fn hx_toggle_account_status_detail(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(account): Path<String>,
) -> Result<Html<String>> {
    let target = user.manage(&account)?;

    toggle_account_status_impl(&state, user.id, target).await?;

    // Reload the account to get updated status
    let updated_account = state
        .account_manager
        .load_account(&state.db, target.id())
        .await?;

    // Return updated account detail section HTML
    state.templates.view(&AccountDetailView {
        account: updated_account.info(),
        user: &user,
    })
}

pub async fn hx_revoke_password(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Path(account): Path<String>,
) -> Result<StatusCode> {
    let account_id = user.manage(&account)?;

    tracing::info!(%account_id, "Revoking password");

    state
        .account_manager
        .revoke_password(&state.db, account_id.id())
        .await?;

    Ok(StatusCode::OK)
}

#[cfg(test)]
mod tests {
    use oath_types::Scope;

    use super::*;
    use crate::models::Authorization;

    #[test]
    fn test_authorization_info_conversion() {
        let auth = Authorization::new(AccountId::generate(), "my-app".to_string());
        let info: AuthorizationInfo = auth.clone().into();

        assert_eq!(info.id, auth.id);
        assert_eq!(info.client_id, "my-app");
        assert_eq!(info.scopes, ScopeSet::from_iter([Scope::OPENID]));
    }

    #[test]
    fn test_response_serialization() {
        let response = RevokeAuthorizationResponse {
            success: true,
            message: "Success".to_string(),
        };

        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("success"));
        assert!(json.contains("Success"));
    }
}

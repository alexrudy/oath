//! JSON API handlers for passkey ceremonies, password registration and account
//! administration

use crate::auth::access::{AccountsAdmin, Caller};
use crate::auth::middleware::{AuthenticatedUser, cookie};
use crate::auth::registration::load_link;
use crate::db::repos::Administered;
use crate::error::{Error, Result};
use crate::handlers::api::{error_response, json_body, path_params};
use crate::models::account::{AccountInfo, normalize_email};
use crate::models::{Account, AccountId, AccountStatus, AuditAction, AuthenticationState};
use crate::models::{RegistrationToken, SessionId};
use crate::passwords::Passcode;
use crate::server::AppState;
use axum::extract::Path;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::response::Response;
use axum::{Json, extract::State, response::IntoResponse};
use axum_extra::extract::{PrivateCookieJar, cookie::Key};
use bastion_api::{
    CreateAccountRequest, Credential, LinkResponse, RegistrationLinkInfo, RegistrationRequest,
    RegistrationResponse, ResetAccountRequest,
};
use oath_types::token::OAuthErrorResponse;

use http::StatusCode;
use oath_redirect::{self, relative_redirect};
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::*;

// ============================================================================
// Registration Ceremony
// ============================================================================

/// Request to begin passkey registration
#[derive(utoipa::ToSchema, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BeginRegistrationRequest {
    /// Registration token from the invitation link
    #[schema(value_type = Uuid)]
    pub token: RegistrationToken,
    /// Temporary password from the invitation, for links that have one
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub code: Option<Passcode>,
    /// Name for the passkey
    pub passkey: String,
    /// Where to redirect the user after successful registration
    #[serde(default)]
    pub return_to: Option<String>,
}

/// Response containing the WebAuthn challenge
#[derive(utoipa::ToSchema, Debug, Serialize)]
pub struct BeginRegistrationResponse {
    /// WebAuthn creation challenge options
    #[schema(value_type = Object)]
    pub options: CreationChallengeResponse,
}

/// Begin passkey registration
///
/// Checks the registration link and its code, and returns the WebAuthn challenge for
/// the authenticator. Needs a browser with an authenticator to complete.
#[utoipa::path(
    post,
    path = "/register/begin",
    tag = "passkey ceremonies",
    request_body = BeginRegistrationRequest,
    responses(
        (status = 200, description = "The challenge", body = BeginRegistrationResponse),
        (status = 401, description = "The link or code is not accepted", body = OAuthErrorResponse),
        (status = 429, description = "The link has had too many wrong codes", body = OAuthErrorResponse),
        (status = 422, description = "The body could not be read. This answer is plain text"),
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn begin_registration(
    State(state): State<AppState>,
    Json(req): Json<BeginRegistrationRequest>,
) -> Result<Json<BeginRegistrationResponse>> {
    tracing::debug!("Begin registration");

    // Start the registration ceremony
    let (account_id, challenge, registration_state) = state
        .passkey_manager
        .start_token_registration(&state.db, req.token, req.code.as_ref())
        .await?;

    // Store the registration state for the finish step
    let session = state
        .session_manager
        .store_registration_state(
            &state.db,
            req.token,
            account_id,
            req.passkey,
            req.return_to,
            &registration_state,
        )
        .await?;

    tracing::info!(
        account_id = %session.account_id,
        "Registration challenge created"
    );

    Ok(Json(BeginRegistrationResponse { options: challenge }))
}

/// Request to finish passkey registration
#[derive(utoipa::ToSchema, Debug, Deserialize)]
pub struct FinishRegistrationRequest {
    /// Registration token
    #[schema(value_type = Uuid)]
    pub token: RegistrationToken,
    /// WebAuthn registration credential from the authenticator
    #[schema(value_type = Object)]
    pub credential: RegisterPublicKeyCredential,
}

/// Response after successful registration
#[derive(utoipa::ToSchema, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FinishRegistrationResponse {
    /// Whether registration was successful
    pub success: bool,
    /// Id of the account that was created or changed
    pub account_id: AccountId,
    /// Email address of the account
    pub email: String,
    /// Where to redirect the user after successful registration
    pub return_to: String,
}

/// Finish passkey registration
///
/// Verifies the authenticator's credential, then creates the account or adds the
/// passkey to it. Does not sign anyone in.
#[utoipa::path(
    post,
    path = "/register/finish",
    tag = "passkey ceremonies",
    request_body = FinishRegistrationRequest,
    responses(
        (status = 200, description = "The passkey was registered", body = FinishRegistrationResponse),
        (status = 401, description = "The link is not accepted", body = OAuthErrorResponse),
        (status = 404, description = "No registration is in progress for this token", body = OAuthErrorResponse),
        (status = 422, description = "The body could not be read. This answer is plain text"),
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn finish_registration(
    State(state): State<AppState>,
    Json(req): Json<FinishRegistrationRequest>,
) -> Result<Json<FinishRegistrationResponse>> {
    tracing::debug!("Finish registration");

    // Load the registration state
    let (session, registration_state) = state
        .session_manager
        .load_registration_state(&state.db, req.token)
        .await?;

    // Complete the registration ceremony
    let account = state
        .passkey_manager
        .finish_token_registration(
            &state.db,
            req.token,
            &req.credential,
            registration_state,
            &session.passkey,
        )
        .await?;

    // Clean up the registration state
    state
        .session_manager
        .delete_registration_state(&state.db, req.token)
        .await?;

    tracing::info!(
        account_id = %account.id,
        "Registration completed successfully"
    );

    Ok(Json(FinishRegistrationResponse {
        success: true,
        account_id: account.id,
        email: account.email,
        return_to: relative_redirect(session.return_to.as_deref(), "/account/@me").into_owned(),
    }))
}

// ============================================================================
// Authentication Ceremony
// ============================================================================

/// Request to begin passkey authentication
#[derive(utoipa::ToSchema, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BeginAuthenticationRequest {
    /// Email address of the account. Without it the browser offers the passkeys
    /// it holds for this site, and the one chosen says which account it is.
    #[serde(default)]
    pub email: Option<String>,

    /// Return URL to redirect to after successful authentication
    #[serde(default)]
    pub return_to: Option<String>,
}

/// Response containing the WebAuthn challenge
#[derive(utoipa::ToSchema, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BeginAuthenticationResponse {
    /// WebAuthn authentication challenge options
    #[schema(value_type = Object)]
    pub options: RequestChallengeResponse,
    /// Session ID for the finish step
    #[schema(value_type = Uuid)]
    pub session_id: SessionId,
}

/// Begin passkey authentication
///
/// Returns the WebAuthn challenge for the authenticator of the account with this email. With no email, the challenge is for any passkey the browser holds for this site.
#[utoipa::path(
    post,
    path = "/auth/begin",
    tag = "passkey ceremonies",
    request_body = BeginAuthenticationRequest,
    responses(
        (status = 200, description = "The challenge", body = BeginAuthenticationResponse),
        (status = 401, description = "The account cannot sign in with a passkey", body = OAuthErrorResponse),
        (status = 404, description = "No account has this email", body = OAuthErrorResponse),
        (status = 422, description = "The body could not be read. This answer is plain text"),
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn begin_authentication(
    State(state): State<AppState>,
    Json(req): Json<BeginAuthenticationRequest>,
) -> Result<Json<BeginAuthenticationResponse>> {
    tracing::debug!("Begin authentication");

    let Some(email) = req.email.as_deref().filter(|email| !email.is_empty()) else {
        let (challenge, auth_state) = state.passkey_manager.start_discoverable_authentication()?;
        let session = state
            .session_manager
            .store_discoverable_state(&state.db, req.return_to.clone(), &auth_state)
            .await?;
        return Ok(Json(BeginAuthenticationResponse {
            options: challenge,
            session_id: session.session_id,
        }));
    };

    // Start the authentication ceremony
    let (account_id, challenge, auth_state) = state
        .passkey_manager
        .start_authentication(&state.db, email)
        .await?;

    // Store the authentication state for the finish step
    let session = state
        .session_manager
        .store_authentication_state(&state.db, account_id, req.return_to.clone(), &auth_state)
        .await?;

    tracing::info!(
        %account_id,
        "Authentication challenge created"
    );

    Ok(Json(BeginAuthenticationResponse {
        options: challenge,
        session_id: session.session_id,
    }))
}

/// Request to finish passkey authentication
#[derive(utoipa::ToSchema, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinishAuthenticationRequest {
    /// Session ID from the begin step
    #[schema(value_type = Uuid)]
    pub session_id: SessionId,
    /// WebAuthn authentication credential from the authenticator
    #[schema(value_type = Object)]
    pub credential: PublicKeyCredential,
}

/// Response after successful authentication
#[derive(utoipa::ToSchema, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FinishAuthenticationResponse {
    /// Whether authentication was successful
    pub success: bool,
    /// Id of the authenticated account
    pub account_id: AccountId,
    /// Email address of the authenticated account
    pub email: String,
    /// Return URL to redirect to after successful authentication
    pub return_to: String,
}

/// Finish passkey authentication
///
/// Verifies the authenticator's credential and sets the session cookie.
#[utoipa::path(
    post,
    path = "/auth/finish",
    tag = "passkey ceremonies",
    request_body = FinishAuthenticationRequest,
    responses(
        (status = 200, description = "Signed in. Sets the session cookie", body = FinishAuthenticationResponse),
        (status = 401, description = "The credential is not accepted", body = OAuthErrorResponse),
        (status = 404, description = "The ceremony expired or does not exist", body = OAuthErrorResponse),
        (status = 422, description = "The body could not be read. This answer is plain text"),
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn finish_authentication(
    State(state): State<AppState>,
    jar: PrivateCookieJar<Key>,
    Json(req): Json<FinishAuthenticationRequest>,
) -> Result<impl IntoResponse> {
    tracing::debug!("Finish authentication");

    // Load the authentication state
    let (session, auth_state) = state
        .session_manager
        .load_authentication_state(&state.db, req.session_id)
        .await?;

    // Complete the authentication ceremony
    let account = match auth_state {
        AuthenticationState::Account(auth_state) => {
            let account_id = session.account_id.ok_or_else(|| {
                Error::internal("authentication session for an account has no account")
            })?;
            state
                .passkey_manager
                .finish_authentication(&state.db, account_id, &req.credential, auth_state)
                .await?
        }
        AuthenticationState::Discoverable(auth_state) => {
            state
                .passkey_manager
                .finish_discoverable_authentication(&state.db, &req.credential, auth_state)
                .await?
        }
    };

    // Clean up the authentication state
    state
        .session_manager
        .delete_authentication_state(&state.db, req.session_id)
        .await?;

    // Create the session cookie (see `cookie` for how long it lasts)
    let jar = jar.add(cookie(
        account.id,
        state.db.clock().now(),
        state.access.secure_cookies,
    ));

    tracing::info!(
        account_id = %account.id,
        "Authentication completed successfully"
    );

    let response_body = FinishAuthenticationResponse {
        success: true,
        account_id: account.id,
        email: account.email,
        return_to: relative_redirect(session.return_to.as_deref(), "/account/@me").into_owned(),
    };

    Ok((jar, Json(response_body)))
}

// ============================================================================
// Logout
// ============================================================================

/// Sign out
///
/// Clears the session cookie.
#[utoipa::path(
    post,
    path = "/logout",
    tag = "passkey ceremonies",
    security(("session" = [])),
    responses(
        (status = 204, description = "Signed out"),
        (status = 401, description = "Not signed in", body = OAuthErrorResponse),
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn logout(user: AuthenticatedUser) -> impl IntoResponse {
    (user.logout(), http::StatusCode::NO_CONTENT)
}

// ============================================================================
// Register via API
// ============================================================================

/// Register a password account
///
/// The JSON form of the registration page, for a link which creates a password
/// account. Does not sign anyone in.
#[utoipa::path(
    post,
    path = "/register/{token}",
    tag = "registration",
    params(("token" = Uuid, Path, description = "Registration link token")),
    request_body = RegistrationRequest,
    responses(
        (status = 201, description = "The account was created", body = RegistrationResponse),
        (status = 400, description = "The request is not valid, or the email does not match the link", body = OAuthErrorResponse),
        (status = 401, description = "The link or code is not accepted, or passwords are disabled", body = OAuthErrorResponse),
        (status = 429, description = "The link has had too many wrong codes", body = OAuthErrorResponse),
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn register(
    State(state): State<AppState>,
    path: Result<Path<RegistrationToken>, PathRejection>,
    body: Result<Json<RegistrationRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<RegistrationResponse>)> {
    let token = path_params(path)?;
    let registration = json_body(body)?;
    tracing::debug!("Finish registration");

    let link = load_link(&state.db, token).await?;
    if !link
        .new_account_email()
        .is_some_and(|email| email == normalize_email(&registration.email))
    {
        return Err(Error::invalid_request("Email does not match"));
    }

    // Complete the registration ceremony
    let account = state
        .registration_manager
        .finish_password_registration(
            &state.db,
            token,
            registration.code.as_ref(),
            &registration.password,
        )
        .await?;

    tracing::info!(
        account_id = %account.id,
        "Registration completed successfully"
    );

    Ok((
        StatusCode::CREATED,
        Json(RegistrationResponse {
            account: account.id,
            email: account.email,
        }),
    ))
}

// ============================================================================
// Account Administration
// ============================================================================

/// A registration link, with the address where it is completed.
fn link_response(state: &AppState, link: RegistrationLinkInfo) -> LinkResponse {
    let url = format!(
        "{}/register/{}",
        state.config.server.origin,
        link.token.reveal()
    );
    LinkResponse { link, url }
}

fn account_not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, "not_found", "account not found")
}

/// Whether this could be an address: something on each side of an `@`, and no spaces.
fn is_email(email: &str) -> bool {
    !email.contains(char::is_whitespace)
        && email
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && !domain.is_empty())
}

/// Create an account
///
/// Creates a registration link for a new account. The account exists once the link
/// is completed. The link is mailed to the address unless `notify` is false.
/// An API token may not create an administrator.
#[utoipa::path(
    post,
    path = "/accounts",
    tag = "accounts",
    request_body = CreateAccountRequest,
    security(("session" = []), ("local_token" = ["bastion:admin:accounts"]), ("api_token" = ["bastion:admin:accounts"])),
    responses(
        (status = 201, description = "The registration link", body = LinkResponse),
        (status = 400, description = "The request is not valid", body = OAuthErrorResponse),
        (status = 409, description = "An account has this email", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn create_account_registration(
    State(state): State<AppState>,
    admin: AccountsAdmin,
    body: Result<Json<CreateAccountRequest>, JsonRejection>,
) -> Result<Response> {
    let request = json_body(body)?;
    if request.admin {
        admin.refuse_api_token()?;
    }
    let email = normalize_email(&request.email);
    if !is_email(&email) {
        return Err(Error::invalid_request("email is not an email address"));
    }
    if state.db.accounts().email_exists(&email).await? {
        return Ok(error_response(
            StatusCode::CONFLICT,
            "conflict",
            "an account with this email exists",
        ));
    }

    let access = crate::oauth::account_grants::fit_all(&state.db, &request.grants).await?;

    let manager = &state.registration_manager;
    let link = if request.admin {
        manager.new_admin_account(&state.db, &email).await?
    } else {
        manager.new_account(&state.db, &email).await?
    };

    // The account does not exist until the link is completed, and its id is the one the link
    // names, so the person claims what they were invited to have by completing it.
    let by = admin.caller().to_string();
    for (client_id, access) in &access {
        state
            .db
            .account_grants()
            .set(link.account, client_id, access, &by)
            .await?;
    }

    if request.notify {
        state
            .mail_manager
            .registration(&link.email, &link, &state.config.server.origin)
            .await?;
    }

    Ok((StatusCode::CREATED, Json(link_response(&state, link))).into_response())
}

/// List accounts
#[utoipa::path(
    get,
    path = "/accounts",
    tag = "accounts",
    security(("session" = []), ("local_token" = ["bastion:admin:accounts"]), ("api_token" = ["bastion:admin:accounts"])),
    responses(
        (status = 200, description = "Every account", body = Vec<AccountInfo>),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn list_accounts(State(state): State<AppState>, _: AccountsAdmin) -> Result<Response> {
    let accounts = state
        .account_manager
        .list_accounts(&state.db)
        .await?
        .into_iter()
        .map(|a| a.info())
        .collect::<Vec<_>>();
    Ok(Json(accounts).into_response())
}

/// Get an account
#[utoipa::path(
    get,
    path = "/accounts/{id}",
    tag = "accounts",
    params(("id" = Uuid, Path, description = "Account id")),
    security(("session" = []), ("local_token" = ["bastion:admin:accounts"]), ("api_token" = ["bastion:admin:accounts"])),
    responses(
        (status = 200, description = "The account", body = AccountInfo),
        (status = 400, description = "Not an account id", body = OAuthErrorResponse),
        (status = 404, description = "No such account", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn get_account(
    State(state): State<AppState>,
    _: AccountsAdmin,
    path: Result<Path<AccountId>, PathRejection>,
) -> Result<Response> {
    let id = path_params(path)?;
    match state.db.accounts().get_by_id(id).await? {
        Some(account) => Ok(Json(account.info()).into_response()),
        None => Ok(account_not_found()),
    }
}

/// The response to a change of an account.
fn administered(outcome: Administered) -> Response {
    match outcome {
        Administered::Done => StatusCode::NO_CONTENT.into_response(),
        Administered::NotFound => account_not_found(),
        Administered::LastAdmin => error_response(
            StatusCode::CONFLICT,
            "conflict",
            "there must be an active administrator",
        ),
    }
}

/// Apply `change` to the account named by the path.
async fn change_account(
    state: &AppState,
    caller: &Caller,
    action: AuditAction,
    path: Result<Path<AccountId>, PathRejection>,
    change: fn(&mut Account),
) -> Result<Response> {
    let id = path_params(path)?;
    let outcome = state.db.accounts().administer(id, change).await?;
    tracing::info!(account_id = %id, ?outcome, "Administering account");
    if matches!(outcome, Administered::Done) {
        state
            .audit(caller, action, state.account_label(id).await, None)
            .await;
    }
    Ok(administered(outcome))
}

/// Enable an account
#[utoipa::path(
    post,
    path = "/accounts/{id}/enable",
    tag = "accounts",
    params(("id" = Uuid, Path, description = "Account id")),
    security(("session" = []), ("local_token" = ["bastion:admin:accounts"]), ("api_token" = ["bastion:admin:accounts"])),
    responses(
        (status = 204, description = "Done"),
        (status = 400, description = "Not an account id, or a session request which is not JSON", body = OAuthErrorResponse),
        (status = 404, description = "No such account", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn enable_account(
    State(state): State<AppState>,
    admin: AccountsAdmin,
    path: Result<Path<AccountId>, PathRejection>,
) -> Result<Response> {
    change_account(
        &state,
        admin.caller(),
        AuditAction::AccountEnable,
        path,
        |account| account.status = AccountStatus::Active,
    )
    .await
}

/// Disable an account
///
/// Its sessions and tokens stop working until it is enabled again.
#[utoipa::path(
    post,
    path = "/accounts/{id}/disable",
    tag = "accounts",
    params(("id" = Uuid, Path, description = "Account id")),
    security(("session" = []), ("local_token" = ["bastion:admin:accounts"]), ("api_token" = ["bastion:admin:accounts"])),
    responses(
        (status = 204, description = "Done"),
        (status = 400, description = "Not an account id, or a session request which is not JSON", body = OAuthErrorResponse),
        (status = 404, description = "No such account", body = OAuthErrorResponse),
        (status = 409, description = "It would leave no active administrator", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn disable_account(
    State(state): State<AppState>,
    admin: AccountsAdmin,
    path: Result<Path<AccountId>, PathRejection>,
) -> Result<Response> {
    change_account(
        &state,
        admin.caller(),
        AuditAction::AccountDisable,
        path,
        |account| account.status = AccountStatus::Disabled,
    )
    .await
}

/// Make an account an administrator
///
/// An API token may not do this.
#[utoipa::path(
    post,
    path = "/accounts/{id}/promote",
    tag = "accounts",
    params(("id" = Uuid, Path, description = "Account id")),
    security(("session" = []), ("local_token" = ["bastion:admin:accounts"])),
    responses(
        (status = 204, description = "Done"),
        (status = 400, description = "Not an account id, or a session request which is not JSON", body = OAuthErrorResponse),
        (status = 404, description = "No such account", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn promote_account(
    State(state): State<AppState>,
    admin: AccountsAdmin,
    path: Result<Path<AccountId>, PathRejection>,
) -> Result<Response> {
    admin.refuse_api_token()?;
    change_account(
        &state,
        admin.caller(),
        AuditAction::AccountPromote,
        path,
        |account| account.admin = true,
    )
    .await
}

/// Remove an account's administrator rights
#[utoipa::path(
    post,
    path = "/accounts/{id}/demote",
    tag = "accounts",
    params(("id" = Uuid, Path, description = "Account id")),
    security(("session" = []), ("local_token" = ["bastion:admin:accounts"]), ("api_token" = ["bastion:admin:accounts"])),
    responses(
        (status = 204, description = "Done"),
        (status = 400, description = "Not an account id, or a session request which is not JSON", body = OAuthErrorResponse),
        (status = 404, description = "No such account", body = OAuthErrorResponse),
        (status = 409, description = "It would leave no active administrator", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn demote_account(
    State(state): State<AppState>,
    admin: AccountsAdmin,
    path: Result<Path<AccountId>, PathRejection>,
) -> Result<Response> {
    change_account(
        &state,
        admin.caller(),
        AuditAction::AccountDemote,
        path,
        |account| account.admin = false,
    )
    .await
}

/// Delete an account
///
/// Deletes its passkeys and authorizations with it.
#[utoipa::path(
    delete,
    path = "/accounts/{id}",
    tag = "accounts",
    params(("id" = Uuid, Path, description = "Account id")),
    security(("session" = []), ("local_token" = ["bastion:admin:accounts"]), ("api_token" = ["bastion:admin:accounts"])),
    responses(
        (status = 204, description = "Done"),
        (status = 400, description = "Not an account id, or a session request which is not JSON", body = OAuthErrorResponse),
        (status = 404, description = "No such account", body = OAuthErrorResponse),
        (status = 409, description = "It would leave no active administrator", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
pub async fn delete_account(
    State(state): State<AppState>,
    admin: AccountsAdmin,
    path: Result<Path<AccountId>, PathRejection>,
) -> Result<Response> {
    let id = path_params(path)?;
    let label = state.account_label(id).await;
    let outcome = state.db.accounts().remove(id).await?;
    tracing::info!(account_id = %id, ?outcome, "Deleting account");
    if matches!(outcome, Administered::Done) {
        state
            .audit(admin.caller(), AuditAction::AccountDelete, label, None)
            .await;
    }
    Ok(administered(outcome))
}

/// Reset a credential
///
/// Creates a link which replaces the account's passkey or password. The link is
/// mailed to the account unless `notify` is false. An API token may not reset an
/// administrator.
#[utoipa::path(
    post,
    path = "/accounts/{id}/reset",
    tag = "accounts",
    params(("id" = Uuid, Path, description = "Account id")),
    request_body = ResetAccountRequest,
    security(("session" = []), ("local_token" = ["bastion:admin:accounts"]), ("api_token" = ["bastion:admin:accounts"])),
    responses(
        (status = 201, description = "The reset link", body = LinkResponse),
        (status = 400, description = "The request is not valid, or passwords are disabled", body = OAuthErrorResponse),
        (status = 404, description = "No such account", body = OAuthErrorResponse),
        crate::openapi::AccessErrors,
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn reset_account_credential(
    State(state): State<AppState>,
    admin: AccountsAdmin,
    path: Result<Path<AccountId>, PathRejection>,
    body: Result<Json<ResetAccountRequest>, JsonRejection>,
) -> Result<Response> {
    let id = path_params(path)?;
    let request = json_body(body)?;
    let Some(account) = state.db.accounts().get_by_id(id).await? else {
        return Ok(account_not_found());
    };
    // Whoever holds the link takes over the account.
    if account.admin {
        admin.refuse_api_token()?;
    }

    let manager = &state.registration_manager;
    let origin = &state.config.server.origin;
    let link = match request.credential {
        Credential::Passkey => {
            let link = manager.reset_account(&state.db, id).await?;
            if request.notify {
                state
                    .mail_manager
                    .reset_passkey(&link.email, &link, origin)
                    .await?;
            }
            link
        }
        Credential::Password => {
            // The link could never be used.
            if !state.config.registration.allow_password_accounts {
                return Err(Error::invalid_request("passwords are disabled"));
            }
            let link = manager.reset_password(&state.db, id).await?;
            if request.notify {
                state
                    .mail_manager
                    .reset_password(&link.email, &link, origin)
                    .await?;
            }
            link
        }
    };

    state
        .audit(
            admin.caller(),
            AuditAction::CredentialReset,
            link.email.clone(),
            Some(match request.credential {
                Credential::Passkey => "passkey".into(),
                Credential::Password => "password".into(),
            }),
        )
        .await;

    Ok((StatusCode::CREATED, Json(link_response(&state, link))).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::middleware::{LOCAL_AUDIENCE, LOCAL_SUBJECT};
    use crate::config::Config;
    use crate::passwords::GenerateSecret as _;
    use crate::passwords::Password;
    use crate::testing::TestApp;
    use axum_test::{TestRequest, TestResponse, TestServer};
    use http::Method;
    use serde_json::{Value, json};
    use uuid::Uuid;

    #[test]
    fn test_request_serialization() {
        let req = BeginRegistrationRequest {
            token: Uuid::now_v7().into(),
            code: Some(Passcode::generate()),
            passkey: "my passkey".to_string(),
            return_to: None,
        };

        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("token"));
        assert!(json.contains("code"));
    }

    /// The bodies `register.js` and `login.js` send, with every binary field
    /// as an unpadded base64url string.
    #[test]
    fn ceremony_credentials_are_read_from_base64url_strings() {
        let registration: FinishRegistrationRequest = serde_json::from_value(json!({
            "token": Uuid::now_v7(),
            "credential": {
                "id": "-_8",
                "rawId": "-_8",
                "response": { "attestationObject": "-_8", "clientDataJSON": "-_8" },
                "type": "public-key",
            },
        }))
        .expect("registration credential");
        assert_eq!(registration.credential.raw_id, [0xfb, 0xff]);

        let authentication: FinishAuthenticationRequest = serde_json::from_value(json!({
            "sessionId": Uuid::now_v7(),
            "credential": {
                "id": "-_8",
                "rawId": "-_8",
                "response": {
                    "authenticatorData": "-_8",
                    "clientDataJSON": "-_8",
                    "signature": "-_8",
                    "userHandle": null,
                },
                "type": "public-key",
            },
        }))
        .expect("authentication credential");
        assert_eq!(authentication.credential.raw_id, [0xfb, 0xff]);
    }

    #[test]
    fn test_response_serialization() {
        let resp = FinishRegistrationResponse {
            success: true,
            account_id: AccountId::generate(),
            email: "test@example.com".to_string(),
            return_to: "/account/@me".to_string(),
        };

        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("success"));
        assert!(json.contains("test@example.com"));
    }

    #[tokio::test]
    async fn registration_takes_the_emailed_code_as_code() {
        let app = TestApp::builder()
            .configure(|config| config.registration.allow_insecure = false)
            .build()
            .await;
        let server = TestServer::new(app.router.clone()).expect("test server");
        let email = "carol@example.com";
        let link = app
            .state
            .registration_manager
            .new_account(&app.state.db, email)
            .await
            .expect("create registration link");
        let path = format!("/api/register/{}", link.token.reveal());
        let code = link.code.expect("a code");
        let mut body = json!({ "email": email, "password": "a-good-password" });

        let missing = server.post(&path).json(&body).await;
        assert_eq!(missing.status_code(), http::StatusCode::UNAUTHORIZED);

        body["code"] = serde_json::to_value(&code).expect("serialize code");
        let response = server.post(&path).json(&body).await;
        assert_eq!(
            response.status_code(),
            http::StatusCode::CREATED,
            "{}",
            response.text()
        );
        assert_eq!(response.json::<Value>()["email"], email);
    }

    #[tokio::test]
    async fn registration_is_refused_when_password_accounts_are_disabled() {
        let app = TestApp::builder()
            .configure(|config| config.registration.allow_password_accounts = false)
            .build()
            .await;
        let server = TestServer::new(app.router.clone()).expect("test server");
        let email = "carol@example.com";
        let link = app
            .state
            .registration_manager
            .new_account(&app.state.db, email)
            .await
            .expect("create registration link");

        let response = server
            .post(&format!("/api/register/{}", link.token.reveal()))
            .json(&json!({ "email": email, "password": "a-good-password" }))
            .await;

        assert_eq!(response.status_code(), http::StatusCode::UNAUTHORIZED);
        let exists = app.state.db.accounts().email_exists(email).await;
        assert!(!exists.expect("read accounts"));
    }

    // ------------------------------------------------------------------------
    // Account administration (API.md, section 4)
    // ------------------------------------------------------------------------

    const SCOPE: &str = "bastion:admin:accounts";
    const PASSWORD: &str = "pw-123456789";
    const ROOT: &str = "root@example.com";

    struct Fixture {
        app: TestApp,
        server: TestServer,
    }

    impl Fixture {
        async fn new() -> Self {
            Self::with(|_| {}).await
        }

        async fn with(configure: impl FnOnce(&mut Config)) -> Self {
            let app = TestApp::builder().configure(configure).build().await;
            let mut server = TestServer::new(app.router.clone()).expect("test server");
            server.save_cookies();
            Self { app, server }
        }

        async fn token(&self, subject: &str, audience: &str, scope: &str) -> String {
            self.app
                .state
                .token_manager
                .generate_token_pair(
                    &self.app.state.db,
                    subject.into(),
                    audience.into(),
                    Some(scope.parse().expect("valid scope")),
                )
                .await
                .expect("sign tokens")
                .access_token
                .revealed()
                .to_owned()
        }

        /// A request from a local script, holding the scope these endpoints need.
        async fn script(&self, method: Method, path: &str) -> TestRequest {
            let token = self.token(LOCAL_SUBJECT, LOCAL_AUDIENCE, SCOPE).await;
            self.server.method(method, path).authorization_bearer(token)
        }

        async fn account(&self, email: &str, admin: bool) -> Account {
            self.app.seed_account(email, PASSWORD, admin).await
        }

        async fn sign_in(&mut self, email: &str) {
            let cookie = self.app.login(email, PASSWORD).await;
            self.server.add_cookie(cookie);
        }

        async fn stored(&self, id: AccountId) -> Option<Account> {
            let accounts = self.app.state.db.accounts();
            accounts.get_by_id(id).await.expect("read account")
        }

        /// The text of each message sent to this address.
        async fn mail_to(&self, email: &str) -> Vec<String> {
            let outbox = self.app.state.db.outbox();
            let sent = outbox.list(Some(email)).await.expect("read outbox");
            sent.into_iter().map(|message| message.text).collect()
        }

        /// Complete a registration link by choosing a password.
        async fn complete(&self, link: &Value, email: &str, password: &str) {
            let token = link["token"].as_str().expect("a token");
            let account: AccountId = serde_json::from_value(link["account"].clone()).unwrap();
            let code: Option<Passcode> = serde_json::from_value(link["code"].clone()).unwrap();
            self.app
                .state
                .registration_manager
                .finish_password_registration(
                    &self.app.state.db,
                    token.parse::<Uuid>().expect("a uuid").into(),
                    code.as_ref(),
                    &Password::from(password.to_string()),
                )
                .await
                .unwrap_or_else(|error| panic!("{email} {account}: {error}"));
        }
    }

    #[track_caller]
    fn assert_error(response: &TestResponse, status: http::StatusCode, error: &str) {
        assert_eq!(response.status_code(), status, "{}", response.text());
        assert_eq!(response.json::<Value>()["error"], error);
    }

    #[track_caller]
    fn assert_status(response: &TestResponse, status: http::StatusCode) {
        assert_eq!(response.status_code(), status, "{}", response.text());
    }

    /// Every administration endpoint, as a request about `id` which succeeds for an
    /// administrator when made in this order.
    fn endpoints(id: AccountId) -> Vec<(Method, String, Option<Value>, http::StatusCode)> {
        use http::StatusCode as Status;

        let one = format!("/api/accounts/{id}");
        let action = |name: &str| {
            (
                Method::POST,
                format!("{one}/{name}"),
                None,
                Status::NO_CONTENT,
            )
        };
        vec![
            (Method::GET, "/api/accounts".into(), None, Status::OK),
            (
                Method::POST,
                "/api/accounts".into(),
                Some(json!({ "email": "new@example.com" })),
                Status::CREATED,
            ),
            (Method::GET, one.clone(), None, Status::OK),
            action("disable"),
            action("enable"),
            action("promote"),
            action("demote"),
            (
                Method::POST,
                format!("{one}/reset"),
                Some(json!({ "credential": "passkey" })),
                Status::CREATED,
            ),
            (Method::DELETE, one.clone(), None, Status::NO_CONTENT),
        ]
    }

    /// Assert that every endpoint refuses a request carrying `credential`, and that
    /// nothing changes.
    async fn assert_all_refused(
        fx: &Fixture,
        status: http::StatusCode,
        credential: impl Fn(TestRequest) -> TestRequest,
    ) {
        let target = fx.account("target@example.com", false).await;
        let accounts = fx.app.state.db.accounts();
        let before = format!("{:?}", accounts.list().await.unwrap());

        for (method, path, body, _) in endpoints(target.id) {
            let request = credential(fx.server.method(method.clone(), &path));
            let response = request.json(&body).await;

            assert_eq!(response.status_code(), status, "{method} {path}");
            assert!(response.json::<Value>()["error"].is_string());
        }

        assert_eq!(format!("{:?}", accounts.list().await.unwrap()), before);
        assert!(fx.mail_to("new@example.com").await.is_empty());
        assert!(fx.mail_to("target@example.com").await.is_empty());
    }

    #[tokio::test]
    async fn administration_needs_a_credential() {
        let fx = Fixture::new().await;

        assert_all_refused(&fx, http::StatusCode::UNAUTHORIZED, |r| r).await;
    }

    #[tokio::test]
    async fn administration_is_refused_to_an_ordinary_session() {
        let mut fx = Fixture::new().await;
        fx.account("someone@example.com", false).await;
        fx.sign_in("someone@example.com").await;

        assert_all_refused(&fx, http::StatusCode::FORBIDDEN, |r| r).await;
    }

    #[tokio::test]
    async fn administration_is_refused_to_a_users_token_whatever_its_scope() {
        let fx = Fixture::new().await;
        let admin = fx.account(ROOT, true).await;
        let token = fx.token(&admin.id.to_string(), "app", SCOPE).await;

        assert_all_refused(&fx, http::StatusCode::FORBIDDEN, |r| {
            r.authorization_bearer(&token)
        })
        .await;
    }

    #[tokio::test]
    async fn administration_needs_the_accounts_scope() {
        let fx = Fixture::new().await;
        let token = fx
            .token(LOCAL_SUBJECT, LOCAL_AUDIENCE, "bastion:admin:clients")
            .await;

        assert_all_refused(&fx, http::StatusCode::FORBIDDEN, |r| {
            r.authorization_bearer(&token)
        })
        .await;
    }

    #[tokio::test]
    async fn a_local_token_with_the_scope_may_call_every_endpoint() {
        let fx = Fixture::new().await;
        // So that demoting the target leaves an administrator.
        fx.account(ROOT, true).await;
        let target = fx.account("target@example.com", false).await;

        for (method, path, body, status) in endpoints(target.id) {
            let mut request = fx.script(method, &path).await;
            if let Some(body) = body {
                request = request.json(&body);
            }
            assert_status(&request.await, status);
        }
    }

    #[tokio::test]
    async fn an_administrators_session_may_call_every_endpoint() {
        let mut fx = Fixture::new().await;
        fx.account(ROOT, true).await;
        fx.sign_in(ROOT).await;
        let target = fx.account("target@example.com", false).await;

        for (method, path, body, status) in endpoints(target.id) {
            let request = fx.server.method(method, &path);
            let response = match body {
                Some(body) => request.json(&body),
                None => request.content_type("application/json"),
            }
            .await;
            assert_status(&response, status);
        }
    }

    #[tokio::test]
    async fn a_session_may_only_change_accounts_with_a_json_content_type() {
        let mut fx = Fixture::new().await;
        fx.account(ROOT, true).await;
        fx.sign_in(ROOT).await;
        let target = fx.account("target@example.com", false).await;

        for (method, path, ..) in endpoints(target.id) {
            if method == Method::GET {
                continue;
            }
            let response = fx.server.method(method, &path).await;
            assert_error(&response, http::StatusCode::BAD_REQUEST, "invalid_request");
        }

        assert!(fx.stored(target.id).await.is_some());
    }

    #[tokio::test]
    async fn an_unknown_account_is_404_everywhere() {
        let fx = Fixture::new().await;

        for (method, path, body, _) in endpoints(AccountId::generate()).into_iter().skip(2) {
            let mut request = fx.script(method, &path).await;
            if let Some(body) = body {
                request = request.json(&body);
            }
            assert_error(&request.await, http::StatusCode::NOT_FOUND, "not_found");
        }
    }

    #[tokio::test]
    async fn a_malformed_account_id_is_a_json_400() {
        let fx = Fixture::new().await;
        let id = AccountId::generate();

        for (method, path, ..) in endpoints(id).into_iter().skip(2) {
            let path = path.replace(&id.to_string(), "nonsense");
            let response = fx
                .script(method, &path)
                .await
                .json(&json!({ "credential": "passkey" }))
                .await;
            assert_error(&response, http::StatusCode::BAD_REQUEST, "invalid_request");
        }
    }

    // POST /api/accounts

    #[tokio::test]
    async fn creating_an_account_is_201_with_a_link_which_is_mailed() {
        let fx = Fixture::new().await;

        let response = fx
            .script(Method::POST, "/api/accounts")
            .await
            .json(&json!({ "email": " New@Example.com " }))
            .await;

        assert_status(&response, http::StatusCode::CREATED);
        let link: Value = response.json();
        let token = link["token"].as_str().expect("a token");
        let origin = &fx.app.state.config.server.origin;
        // Insecure registration, so no code.
        assert_eq!(
            link,
            json!({
                "account": link["account"],
                "email": "new@example.com",
                "token": token,
                "url": format!("{origin}/register/{token}"),
            })
        );
        let mail = fx.mail_to("new@example.com").await;
        assert_eq!(mail.len(), 1);
        assert!(mail[0].contains(token), "{}", mail[0]);

        fx.complete(&link, "new@example.com", PASSWORD).await;
        let id: AccountId = serde_json::from_value(link["account"].clone()).unwrap();
        assert!(!fx.stored(id).await.expect("created").admin);
    }

    #[tokio::test]
    async fn the_link_has_a_code_unless_registration_is_insecure() {
        let fx = Fixture::with(|config| config.registration.allow_insecure = false).await;

        let response = fx
            .script(Method::POST, "/api/accounts")
            .await
            .json(&json!({ "email": "new@example.com" }))
            .await;

        assert_status(&response, http::StatusCode::CREATED);
        assert!(response.json::<Value>()["code"].is_string());
    }

    #[tokio::test]
    async fn no_mail_is_sent_when_notify_is_false() {
        let fx = Fixture::new().await;

        let response = fx
            .script(Method::POST, "/api/accounts")
            .await
            .json(&json!({ "email": "new@example.com", "notify": false }))
            .await;

        assert_status(&response, http::StatusCode::CREATED);
        assert!(fx.mail_to("new@example.com").await.is_empty());
    }

    /// An administrator's link always has a code, even with insecure registration,
    /// and completing it makes an administrator.
    #[tokio::test]
    async fn an_administrators_link_makes_an_administrator() {
        let fx = Fixture::new().await;

        let response = fx
            .script(Method::POST, "/api/accounts")
            .await
            .json(&json!({ "email": ROOT, "admin": true }))
            .await;

        assert_status(&response, http::StatusCode::CREATED);
        let link: Value = response.json();
        assert!(link["code"].is_string(), "{link}");
        fx.complete(&link, ROOT, PASSWORD).await;
        let id: AccountId = serde_json::from_value(link["account"].clone()).unwrap();
        assert!(fx.stored(id).await.expect("created").admin);
    }

    #[tokio::test]
    async fn creating_an_account_with_a_taken_email_is_409() {
        let fx = Fixture::new().await;
        fx.account("taken@example.com", false).await;

        for admin in [false, true] {
            let response = fx
                .script(Method::POST, "/api/accounts")
                .await
                .json(&json!({ "email": "Taken@Example.com", "admin": admin }))
                .await;
            assert_error(&response, http::StatusCode::CONFLICT, "conflict");
        }

        assert!(fx.mail_to("taken@example.com").await.is_empty());
    }

    #[tokio::test]
    async fn a_bad_account_request_is_a_json_400() {
        let fx = Fixture::new().await;

        for body in [
            json!({}),
            json!({ "email": "" }),
            json!({ "email": "nobody" }),
            json!({ "email": "@example.com" }),
            json!({ "email": "two words@example.com" }),
            json!({ "email": "a@example.com", "admin": "yes" }),
        ] {
            let response = fx
                .script(Method::POST, "/api/accounts")
                .await
                .json(&body)
                .await;
            assert_error(&response, http::StatusCode::BAD_REQUEST, "invalid_request");
        }
    }

    // GET /api/accounts and /api/accounts/{id}

    #[tokio::test]
    async fn accounts_are_listed_and_inspected_without_secrets() {
        let fx = Fixture::new().await;
        let bob = fx.account("bob@example.com", false).await;
        let alice = fx.account("alice@example.com", true).await;
        let expected = |account: &Account| {
            json!({
                "id": account.id,
                "email": account.email,
                "admin": account.admin,
                "status": "active",
                "passkeys": [],
                "password": true,
            })
        };

        let list = fx.script(Method::GET, "/api/accounts").await.await;
        assert_status(&list, http::StatusCode::OK);
        assert_eq!(
            list.json::<Value>(),
            json!([expected(&alice), expected(&bob)])
        );

        let one = fx
            .script(Method::GET, &format!("/api/accounts/{}", bob.id))
            .await
            .await;
        assert_status(&one, http::StatusCode::OK);
        assert_eq!(one.json::<Value>(), expected(&bob));
    }

    // enable, disable, promote, demote

    #[tokio::test]
    async fn disabling_stops_an_accounts_credentials_until_it_is_enabled() {
        let mut fx = Fixture::new().await;
        let secret = fx
            .app
            .register_client("app", "app.example.com", "App", true)
            .await
            .expect("a secret");
        let account = fx.account("someone@example.com", false).await;
        fx.sign_in("someone@example.com").await;
        let token = fx.token(&account.id.to_string(), "app", "openid").await;
        let path = format!("/api/accounts/{}", account.id);

        for (action, works) in [("disable", false), ("enable", true)] {
            // Twice, since asking again for the same state is fine.
            for _ in 0..2 {
                let response = fx
                    .script(Method::POST, &format!("{path}/{action}"))
                    .await
                    .await;
                assert_status(&response, http::StatusCode::NO_CONTENT);
            }

            let session = fx.server.get("/api/account/@me/info").await;
            assert_eq!(session.status_code().is_success(), works, "session");

            let userinfo = fx
                .server
                .get("/api/oauth/userinfo")
                .authorization_bearer(&token)
                .await;
            assert_eq!(userinfo.status_code().is_success(), works, "userinfo");
            assert_eq!(introspects_active(&fx, &secret, &token).await, works);
        }
    }

    /// Whether the client `app` is told that `token` is active.
    async fn introspects_active(fx: &Fixture, secret: &str, token: &str) -> bool {
        let response = fx
            .server
            .post("/api/oauth/introspect")
            .form(&[
                ("client_id", "app"),
                ("client_secret", secret),
                ("token", token),
            ])
            .await;
        assert_status(&response, http::StatusCode::OK);
        response.json::<Value>()["active"]
            .as_bool()
            .expect("active")
    }

    #[tokio::test]
    async fn accounts_are_promoted_and_demoted() {
        let fx = Fixture::new().await;
        fx.account(ROOT, true).await;
        let account = fx.account("someone@example.com", false).await;

        for (action, admin) in [("promote", true), ("demote", false)] {
            let path = format!("/api/accounts/{}/{action}", account.id);
            assert_status(
                &fx.script(Method::POST, &path).await.await,
                http::StatusCode::NO_CONTENT,
            );
            assert_eq!(fx.stored(account.id).await.expect("stored").admin, admin);
        }
    }

    #[tokio::test]
    async fn the_last_active_administrator_cannot_be_removed() {
        let fx = Fixture::new().await;
        let root = fx.account(ROOT, true).await;
        // A disabled administrator is no help to anyone.
        let mut other = fx.account("other@example.com", true).await;
        other.status = AccountStatus::Disabled;
        fx.app.state.db.accounts().save(&other).await.unwrap();
        let path = format!("/api/accounts/{}", root.id);

        for (method, path) in [
            (Method::POST, format!("{path}/demote")),
            (Method::POST, format!("{path}/disable")),
            (Method::DELETE, path.clone()),
        ] {
            let response = fx.script(method, &path).await.await;
            assert_error(&response, http::StatusCode::CONFLICT, "conflict");
        }

        let stored = fx.stored(root.id).await.expect("still there");
        assert!(stored.admin && stored.is_active());

        // With a second one, it can.
        let enable = format!("/api/accounts/{}/enable", other.id);
        fx.script(Method::POST, &enable).await.await;
        let demoted = fx
            .script(Method::POST, &format!("{path}/demote"))
            .await
            .await;
        assert_status(&demoted, http::StatusCode::NO_CONTENT);
    }

    // DELETE /api/accounts/{id}

    #[tokio::test]
    async fn deleting_an_account_removes_its_authorizations_and_stops_its_tokens() {
        let fx = Fixture::new().await;
        let secret = fx
            .app
            .register_client("app", "app.example.com", "App", true)
            .await
            .expect("a secret");
        let account = fx.account("someone@example.com", false).await;
        let kept = fx.account("kept@example.com", false).await;
        let authorizations = fx.app.state.db.authorizations();
        authorizations
            .grant(account.id, "app", &Default::default(), &[])
            .await
            .expect("grant");
        let token = fx.token(&account.id.to_string(), "app", "openid").await;
        assert!(introspects_active(&fx, &secret, &token).await);
        let path = format!("/api/accounts/{}", account.id);

        let response = fx.script(Method::DELETE, &path).await.await;

        assert_status(&response, http::StatusCode::NO_CONTENT);
        assert_eq!(response.text(), "");
        assert!(fx.stored(account.id).await.is_none());
        assert!(fx.stored(kept.id).await.is_some());
        assert!(authorizations.list(account.id).await.unwrap().is_empty());
        assert!(!introspects_active(&fx, &secret, &token).await);
        let again = fx.script(Method::DELETE, &path).await.await;
        assert_error(&again, http::StatusCode::NOT_FOUND, "not_found");
    }

    // POST /api/accounts/{id}/reset

    #[tokio::test]
    async fn a_password_reset_link_replaces_the_password() {
        let fx = Fixture::new().await;
        let account = fx.account("someone@example.com", false).await;
        let path = format!("/api/accounts/{}/reset", account.id);

        let response = fx
            .script(Method::POST, &path)
            .await
            .json(&json!({ "credential": "password" }))
            .await;

        assert_status(&response, http::StatusCode::CREATED);
        let link: Value = response.json();
        assert_eq!(link["account"], json!(account.id));
        assert!(link.get("code").is_none(), "insecure registration");
        assert_eq!(fx.mail_to(&account.email).await.len(), 1);

        fx.complete(&link, &account.email, "a-new-password").await;
        let stored = fx.stored(account.id).await.expect("stored");
        let new = Password::from("a-new-password".to_string());
        assert!(stored.verify_password(&new).await.is_ok());
    }

    #[tokio::test]
    async fn a_passkey_reset_link_always_has_a_code() {
        let fx = Fixture::new().await;
        let account = fx.account("someone@example.com", false).await;
        let path = format!("/api/accounts/{}/reset", account.id);

        let response = fx
            .script(Method::POST, &path)
            .await
            .json(&json!({ "credential": "passkey", "notify": false }))
            .await;

        assert_status(&response, http::StatusCode::CREATED);
        assert!(response.json::<Value>()["code"].is_string());
        assert!(fx.mail_to(&account.email).await.is_empty());
    }

    #[tokio::test]
    async fn a_reset_must_name_a_credential_the_server_allows() {
        let fx = Fixture::with(|config| config.registration.allow_password_accounts = false).await;
        let account = Account::new("someone@example.com".into());
        fx.app.state.db.accounts().save(&account).await.unwrap();
        let path = format!("/api/accounts/{}/reset", account.id);

        for body in [
            json!({}),
            json!({ "credential": "totp" }),
            json!({ "credential": "password" }),
        ] {
            let response = fx.script(Method::POST, &path).await.json(&body).await;
            assert_error(&response, http::StatusCode::BAD_REQUEST, "invalid_request");
        }

        assert!(fx.mail_to(&account.email).await.is_empty());
    }

    // POST /api/register/{token}

    #[tokio::test]
    async fn registering_is_201_once() {
        let fx = Fixture::new().await;
        let email = "carol@example.com";
        let manager = &fx.app.state.registration_manager;
        let link = manager.new_account(&fx.app.state.db, email).await.unwrap();
        let path = format!("/api/register/{}", link.token.reveal());
        let body = json!({ "email": email, "password": PASSWORD });

        let response = fx.server.post(&path).json(&body).await;

        assert_status(&response, http::StatusCode::CREATED);
        assert_eq!(
            response.json::<Value>(),
            json!({ "account": link.account, "email": email })
        );
        assert!(response.maybe_header(http::header::SET_COOKIE).is_none());
        let again = fx.server.post(&path).json(&body).await;
        assert_error(&again, http::StatusCode::UNAUTHORIZED, "access_denied");
    }

    #[tokio::test]
    async fn a_malformed_registration_is_a_json_400() {
        let fx = Fixture::new().await;
        let unknown = format!("/api/register/{}", Uuid::now_v7());
        let body = json!({ "email": "carol@example.com", "password": PASSWORD });

        for (path, body) in [
            ("/api/register/nonsense", body),
            (unknown.as_str(), json!({ "email": "carol@example.com" })),
        ] {
            let response = fx.server.post(path).json(&body).await;
            assert_error(&response, http::StatusCode::BAD_REQUEST, "invalid_request");
        }
    }
}

//! API endpoint handlers for WebAuthn ceremonies

use crate::auth::middleware::{AuthenticatedUser, cookie};
use crate::auth::registration::load_link;
use crate::error::{Error, Result};
use crate::models::AccountId;
use crate::models::account::normalize_email;
use crate::passwords::{Passcode, Password};
use crate::server::AppState;
use axum::extract::Path;
use axum::response::Response;
use axum::{Json, extract::State, response::IntoResponse};
use axum_extra::extract::{PrivateCookieJar, cookie::Key};

use oath_redirect::{self, relative_redirect};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use webauthn_rs::prelude::*;

// ============================================================================
// Registration Ceremony
// ============================================================================

/// Request to begin passkey registration
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BeginRegistrationRequest {
    /// Registration token from the invitation link
    pub token: Uuid,
    /// Temporary password from the invitation
    pub code: Passcode,
    /// Name for the passkey
    pub passkey: String,
    /// Where to redirect the user after successful registration
    #[serde(default)]
    pub return_to: Option<String>,
}

/// Response containing the WebAuthn challenge
#[derive(Debug, Serialize)]
pub struct BeginRegistrationResponse {
    /// WebAuthn creation challenge options
    pub options: CreationChallengeResponse,
}

/// Begin passkey registration ceremony
///
/// This endpoint validates the registration token and temporary password,
/// then returns a WebAuthn challenge for the user to complete with their
/// authenticator.
#[tracing::instrument(skip(state, req))]
pub async fn begin_registration(
    State(state): State<AppState>,
    Json(req): Json<BeginRegistrationRequest>,
) -> Result<Json<BeginRegistrationResponse>> {
    tracing::info!(token = %req.token, "Begin registration");

    // Start the registration ceremony
    let (account_id, challenge, registration_state) = state
        .passkey_manager
        .start_token_registration(&state.db, req.token, &req.code)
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
        token = %req.token,
        session_id = %session.session_id,
        account_id = %session.account_id,
        "Registration challenge created"
    );

    Ok(Json(BeginRegistrationResponse { options: challenge }))
}

/// Request to finish passkey registration
#[derive(Debug, Deserialize)]
pub struct FinishRegistrationRequest {
    /// Registration token
    pub token: Uuid,
    /// WebAuthn registration credential from the authenticator
    pub credential: RegisterPublicKeyCredential,
}

/// Response after successful registration
#[derive(Debug, Serialize)]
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

/// Finish passkey registration ceremony
///
/// This endpoint verifies the credential returned by the authenticator
/// and creates the account if valid.
#[tracing::instrument(skip(state, req))]
pub async fn finish_registration(
    State(state): State<AppState>,
    Json(req): Json<FinishRegistrationRequest>,
) -> Result<Json<FinishRegistrationResponse>> {
    tracing::info!(token = %req.token, "Finish registration");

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
        token = %req.token,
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
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BeginAuthenticationRequest {
    /// Email address of the account
    pub email: String,

    /// Return URL to redirect to after successful authentication
    #[serde(default)]
    pub return_to: Option<String>,
}

/// Response containing the WebAuthn challenge
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BeginAuthenticationResponse {
    /// WebAuthn authentication challenge options
    pub options: RequestChallengeResponse,
    /// Session ID for the finish step
    pub session_id: Uuid,
}

/// Begin passkey authentication ceremony
///
/// This endpoint returns a WebAuthn challenge for the user to complete
/// with their authenticator.
#[tracing::instrument(skip_all)]
pub async fn begin_authentication(
    State(state): State<AppState>,
    Json(req): Json<BeginAuthenticationRequest>,
) -> Result<Json<BeginAuthenticationResponse>> {
    tracing::info!(email = %req.email, "Begin authentication");

    // Start the authentication ceremony
    let (account_id, challenge, auth_state) = state
        .passkey_manager
        .start_authentication(&state.db, &req.email)
        .await?;

    // Store the authentication state for the finish step
    let session = state
        .session_manager
        .store_authentication_state(&state.db, account_id, req.return_to.clone(), &auth_state)
        .await?;

    tracing::info!(
        %account_id,
        session_id = %&session.session_id,
        "Authentication challenge created"
    );

    Ok(Json(BeginAuthenticationResponse {
        options: challenge,
        session_id: session.session_id,
    }))
}

/// Request to finish passkey authentication
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinishAuthenticationRequest {
    /// Session ID from the begin step
    pub session_id: Uuid,
    /// WebAuthn authentication credential from the authenticator
    pub credential: PublicKeyCredential,
}

/// Response after successful authentication
#[derive(Debug, Serialize)]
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

/// Finish passkey authentication ceremony
///
/// This endpoint verifies the credential returned by the authenticator
/// and creates a session if valid.
#[tracing::instrument(skip_all)]
pub async fn finish_authentication(
    State(state): State<AppState>,
    jar: PrivateCookieJar<Key>,
    Json(req): Json<FinishAuthenticationRequest>,
) -> Result<impl IntoResponse> {
    tracing::info!(session_id = %req.session_id, "Finish authentication");

    // Load the authentication state
    let (session, auth_state) = state
        .session_manager
        .load_authentication_state(&state.db, req.session_id)
        .await?;

    // Complete the authentication ceremony
    let account = state
        .passkey_manager
        .finish_authentication(&state.db, session.account_id, &req.credential, auth_state)
        .await?;

    // Clean up the authentication state
    state
        .session_manager
        .delete_authentication_state(&state.db, req.session_id)
        .await?;

    // Create session cookie (use refresh token TTL for session duration)
    let jar = jar.add(cookie(account.id));

    tracing::info!(
        account_id = %account.id,
        session_id = %req.session_id,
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

/// Logout endpoint
///
/// Clears the session cookie.
#[tracing::instrument(skip_all)]
pub async fn logout(user: AuthenticatedUser) -> impl IntoResponse {
    (user.logout(), http::StatusCode::NO_CONTENT)
}

// ============================================================================
// Register via API
// ============================================================================

/// Request body for the registration endpoint.
#[derive(Debug, Deserialize)]
pub struct RegistrationRequest {
    pub email: String,
    /// The emailed code, for a link that needs one.
    pub code: Option<Passcode>,
    pub password: Password,
}

#[derive(Debug, Serialize)]
pub struct RegistrationResponse {
    pub account: AccountId,
    pub email: String,
}

#[tracing::instrument(skip(state, registration))]
pub async fn register(
    State(state): State<AppState>,
    Path(token): Path<Uuid>,
    Json(registration): Json<RegistrationRequest>,
) -> Result<Response> {
    tracing::info!(%token, "Finish registration");
    let link = load_link(&state.db, token).await?;
    if !link
        .new_account_email()
        .is_some_and(|email| email == normalize_email(&registration.email))
    {
        return Err(Error::invalid_request("Email does not match".to_string()));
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
        token = %token,
        account_id = %account.id,
        "Registration completed successfully"
    );

    Ok(Json(RegistrationResponse {
        account: account.id,
        email: account.email,
    })
    .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestApp;
    use axum_test::TestServer;
    use serde_json::{Value, json};

    #[test]
    fn test_request_serialization() {
        let req = BeginRegistrationRequest {
            token: Uuid::now_v7(),
            code: Passcode::generate(),
            passkey: "my passkey".to_string(),
            return_to: None,
        };

        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("token"));
        assert!(json.contains("code"));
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
        let path = format!("/api/register/{}", link.token);
        let code = link.code.expect("a code");
        let mut body = json!({ "email": email, "password": "a-good-password" });

        let missing = server.post(&path).json(&body).await;
        assert_eq!(missing.status_code(), http::StatusCode::UNAUTHORIZED);

        body["code"] = serde_json::to_value(&code).expect("serialize code");
        let response = server.post(&path).json(&body).await;
        assert_eq!(
            response.status_code(),
            http::StatusCode::OK,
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
            .post(&format!("/api/register/{}", link.token))
            .json(&json!({ "email": email, "password": "a-good-password" }))
            .await;

        assert_eq!(response.status_code(), http::StatusCode::UNAUTHORIZED);
        let exists = app.state.db.accounts().email_exists(email).await;
        assert!(!exists.expect("read accounts"));
    }
}

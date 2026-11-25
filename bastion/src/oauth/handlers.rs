//! OAuth2 endpoint handlers

use crate::auth::middleware::{
    ActorKind, AuthenticatedActor, AuthenticatedClient, AuthenticatedUser,
};
use crate::error::{Error, OAuthError, OAuthErrorKind, Result};
use crate::models::{Account, AuthorizationGrant, OAuthClient, RequestInfo};
use crate::oauth::authorize::{
    AuthorizationCodeGrantRequest, AuthorizationRequest, GrantType, RefreshTokenGrantRequest,
    TokenExchangeGrantRequest, TokenRequest, TokenType,
};
use crate::oauth::flows::GrantParameters;
use crate::redirect::encode_redirect;
use crate::server::AppState;
use axum::extract::OriginalUri;
use axum::{
    Form, Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use base64::Engine;
use http::Uri;
use jaws::key::JsonWebKey;
use oath_pkce::{PkceChallenge, PkceMethod, PkceVerifier};
use oath_types::{Scope, ScopeSet};
use serde::{Deserialize, Serialize};

// ============================================================================
// Authorization Endpoint
// ============================================================================

/// OAuth2 authorization endpoint
///
/// Handles the authorization code flow. The user must be authenticated
/// before accessing this endpoint.
#[tracing::instrument(skip(state, user))]
pub async fn authorize(
    State(state): State<AppState>,
    user: Option<AuthenticatedUser>,
    OriginalUri(uri): OriginalUri,
    Query(req): Query<AuthorizationRequest>,
) -> Result<Response> {
    let Some(user) = user else {
        let return_to = encode_redirect(uri);
        return Ok(Redirect::to(&format!("/login?return_to={return_to}")).into_response());
    };

    tracing::info!(
        account_id = %user.id,
        client_id = %req.client_id,
        "Authorization request"
    );

    // Validate the authorization request
    if let Err(error_msg) = req.validate() {
        tracing::warn!(error = %error_msg, "Invalid authorization request");
        return Ok((StatusCode::BAD_REQUEST, error_msg).into_response());
    }

    // Check if client is already authorized
    let is_authorized = match state
        .oauth_manager
        .is_client_authorized(&state.db, user.id, &req.client_id)
        .await
    {
        Ok(is_authorized) => is_authorized,
        Err(error) => {
            let error_url =
                req.build_error_url(error.oauth_error_code(), Some(&error.user_description()));
            return Ok(Redirect::to(&error_url).into_response());
        }
    };

    if !is_authorized {
        // Create authorization for this client
        match state
            .oauth_manager
            .authorize_client(
                &state.db,
                user.id,
                req.client_id.clone(),
                &req.scope.clone().unwrap_or_default(),
            )
            .await
        {
            Ok(_) => {}
            Err(error) => {
                let error_url =
                    req.build_error_url(error.oauth_error_code(), Some(&error.user_description()));
                return Ok(Redirect::to(&error_url).into_response());
            }
        }
    }

    // Generate authorization code
    let code = match state
        .oauth_manager
        .create_authorization_code(
            &state.db,
            user.id,
            req.client_id.clone(),
            req.redirect_uri
                .parse()
                .map_err(|_| Error::invalid_request("redirect uri is not a uri"))?,
            GrantParameters {
                scope: req.scope.clone(),
                nonce: req.nonce.clone(),
                code_challenge: req.code_challenge.clone(),
                code_challenge_method: req.code_challenge_method.clone(),
            },
        )
        .await
    {
        Ok(code) => code,
        Err(error) => {
            let error_url =
                req.build_error_url(error.oauth_error_code(), Some(&error.user_description()));
            return Ok(Redirect::to(&error_url).into_response());
        }
    };

    // Build redirect URL with authorization code
    let redirect_url = req.build_response_url(&code);

    tracing::info!(redirect_uri = %redirect_url, "Authorization granted");

    Ok(Redirect::to(&redirect_url).into_response())
}

// ============================================================================
// Token Endpoint
// ============================================================================

/// Token response as per OAuth2 spec
#[derive(Debug, Serialize)]
pub struct TokenResponse {
    /// Access token
    pub access_token: String,
    /// Token type (always "Bearer")
    pub token_type: String,
    /// Expiration time in seconds
    pub expires_in: u64,
    /// Refresh token
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// OIDC ID token (present when the `openid` scope was granted)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    /// Scopes granted
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Issued token type
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_token_type: Option<String>,
}

/// OAuth2 token endpoint
///
/// Exchanges authorization code or refresh token for access tokens.
#[tracing::instrument(skip(state, headers, req))]
pub async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(req): Form<TokenRequest>,
) -> Result<Json<TokenResponse>> {
    tracing::info!(
        client_id = tracing::field::Empty,
        grant_type = %req.grant_type,
        "Token request"
    );

    if let Some(client_id) = &req.client_id {
        tracing::Span::current().record("client_id", tracing::field::display(client_id));
    }

    // Extract any presented client secret (Basic header or form body)
    let presented_secret = extract_client_secret(&headers, &req)?;

    // Validate the token request
    let grant_type = req.validate().map_err(Error::invalid_request)?;

    match grant_type {
        GrantType::AuthorizationCode(auth) => {
            handle_authorization_code_grant(&state, auth, presented_secret).await
        }
        GrantType::RefreshToken(refresh) => {
            handle_refresh_token_grant(&state, refresh, presented_secret).await
        }
        GrantType::TokenExchange(exchange) => {
            handle_token_exchange_grant(&state, RequestInfo::default(), exchange).await
        }
        _ => Err(Error::invalid_request(format!(
            "Unsupported grant_type: {}",
            grant_type
        ))),
    }
}

/// Authenticate the client. Confidential clients must present a valid secret; public
/// clients (no stored secret) are not required to. Fails with `invalid_client`.
fn authenticate_client(client: &OAuthClient, presented_secret: Option<&str>) -> Result<()> {
    if client.is_confidential() {
        match presented_secret {
            Some(secret) if client.verify_secret(secret) => Ok(()),
            _ => Err(OAuthError::builder(OAuthErrorKind::InvalidClient)
                .client_id(&client.client_id)
                .context("invalid or missing client secret")
                .build()
                .into()),
        }
    } else {
        Ok(())
    }
}

/// Verify PKCE for a grant. A stored challenge must be satisfied by `code_verifier`;
/// public clients are required to have used PKCE, confidential clients may omit it.
fn verify_pkce_for_grant(
    client: &OAuthClient,
    grant: &AuthorizationGrant,
    code_verifier: Option<&str>,
) -> Result<()> {
    match &grant.code_challenge {
        Some(challenge) => {
            let verifier = code_verifier.ok_or_else(|| {
                Error::invalid_request("code_verifier is required for this authorization code")
            })?;

            let verifier = PkceVerifier::new(verifier.to_owned()).map_err(|e| {
                tracing::debug!("invalid code_verifier: {e}");
                Error::invalid_request("code_verifier is required for this authorization code")
            })?;

            let method = grant
                .code_challenge_method
                .as_deref()
                .map(|m| {
                    m.parse::<PkceMethod>().map_err(|_| {
                        tracing::debug!("invalid code_challenge_method: {m}");
                        Error::invalid_request(
                            "code_verifier is required for this authorization code",
                        )
                    })
                })
                .transpose()?
                .unwrap_or_default();

            let challenge = PkceChallenge::new(method, challenge);

            if verifier.verify(&challenge) {
                Ok(())
            } else {
                Err(OAuthError::builder(OAuthErrorKind::InvalidGrant)
                    .client_id(&client.client_id)
                    .context("PKCE verification failed")
                    .build()
                    .into())
            }
        }
        None if client.is_confidential() => Ok(()),
        None => Err(OAuthError::builder(OAuthErrorKind::InvalidGrant)
            .client_id(&client.client_id)
            .context("PKCE is required for public clients")
            .build()
            .into()),
    }
}

/// Extract a presented client secret from the `Authorization: Basic` header
/// (client_secret_basic) or the request body (client_secret_post).
fn extract_client_secret(headers: &HeaderMap, req: &TokenRequest) -> Result<Option<String>> {
    if let Some(value) = headers.get(axum::http::header::AUTHORIZATION) {
        let value = value
            .to_str()
            .map_err(|_| Error::invalid_request("invalid Authorization header"))?;
        if let Some(b64) = value.strip_prefix("Basic ") {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|_| Error::invalid_request("invalid Basic credentials"))?;
            let decoded = String::from_utf8(decoded)
                .map_err(|_| Error::invalid_request("invalid Basic credentials"))?;
            let (id, secret) = decoded
                .split_once(':')
                .ok_or_else(|| Error::invalid_request("invalid Basic credentials"))?;
            // RFC 6749 §2.3.1: client_id and secret are form-url-encoded in Basic auth.
            let id = urlencoding::decode(id)
                .map_err(|_| Error::invalid_request("invalid Basic credentials"))?;

            if req
                .client_id
                .as_deref()
                .is_none_or(|client_id| id != client_id)
            {
                return Err(Error::invalid_request("client_id mismatch in Basic auth"));
            }
            let secret = urlencoding::decode(secret)
                .map_err(|_| Error::invalid_request("invalid Basic credentials"))?;
            return Ok(Some(secret.into_owned()));
        }
    }
    Ok(req.client_secret.clone())
}

/// Build an ID token when the granted scope contains `openid`; otherwise `None`.
fn build_id_token(
    state: &AppState,
    scope: Option<&ScopeSet>,
    sub: &str,
    client_id: &str,
    account: &Account,
    nonce: Option<String>,
) -> Result<Option<String>> {
    let scopes = scope.cloned().unwrap_or_default();
    if !scopes.has(&Scope::OPENID) {
        return Ok(None);
    }
    let (email, email_verified) = if scopes.has(&Scope::EMAIL) {
        // Accounts are invite/registration-link gated, so treat email as verified.
        (Some(account.email.clone()), Some(true))
    } else {
        (None, None)
    };
    let id_token = state.token_manager.generate_id_token(
        sub.to_string(),
        client_id.to_string(),
        nonce,
        None, // auth_time is not tracked yet
        email,
        email_verified,
    )?;
    Ok(Some(id_token))
}

/// Handle authorization_code grant type
async fn handle_authorization_code_grant(
    state: &AppState,
    req: AuthorizationCodeGrantRequest,
    presented_secret: Option<String>,
) -> Result<Json<TokenResponse>> {
    if req.code.is_empty() {
        return Err(Error::invalid_request(
            "code is required for authorization_code grant",
        ));
    }

    if req.redirect_uri.is_empty() {
        return Err(Error::invalid_request(
            "redirect_uri is required for authorization_code grant",
        ));
    }

    // Look up and authenticate the client
    let client = state
        .oauth_manager
        .client(&state.db, &req.client_id)
        .await?;
    authenticate_client(&client, presented_secret.as_deref())?;

    // Exchange authorization code for grant
    let grant = state
        .oauth_manager
        .exchange_authorization_code(&state.db, &req.code, &req.client_id)
        .await?;

    // Verify redirect_uri matches
    let grant_redirect_uri: Uri = grant
        .redirect_uri
        .parse()
        .map_err(|_| Error::internal("Stored redirect URI is not a URI"))?;
    let redirect_uri: Uri = req
        .redirect_uri
        .parse()
        .map_err(|_| Error::invalid_request("Request redirect URI is not a URI"))?;

    if !(grant_redirect_uri
        .host()
        .zip(redirect_uri.host())
        .is_none_or(|(g_host, r_host)| g_host == r_host)
        && grant_redirect_uri.path() == redirect_uri.path())
    {
        tracing::warn!(
            "redirect_uri mismatch: grant={} vs request={}",
            grant.redirect_uri,
            redirect_uri
        );
        return Err(Error::invalid_request("redirect_uri mismatch"));
    }

    // Verify PKCE (required for public clients)
    verify_pkce_for_grant(&client, &grant, req.code_verifier.as_deref())?;

    // Load the account to resolve the stable subject (UUID) and confirm it is active
    let account = state
        .account_manager
        .load_account(&state.db, grant.account_id)
        .await?;
    if !account.is_active() {
        return Err(OAuthError::builder(OAuthErrorKind::InvalidGrant)
            .client_id(&req.client_id)
            .context("account is not active")
            .build()
            .into());
    }
    let sub = account.id.to_string();

    // Generate access + refresh tokens
    let token_pair = state.token_manager.generate_token_pair(
        sub.clone(),
        grant.client_id.clone(),
        grant.scope.clone(),
    )?;

    // Issue an ID token when the openid scope was granted
    let id_token = build_id_token(
        state,
        grant.scope.as_ref(),
        &sub,
        &grant.client_id,
        &account,
        grant.nonce.clone(),
    )?;

    tracing::info!("Authorization code exchanged for tokens");

    Ok(Json(TokenResponse {
        access_token: token_pair.access_token,
        token_type: "Bearer".to_string(),
        expires_in: token_pair.expires_in,
        refresh_token: Some(token_pair.refresh_token),
        id_token,
        scope: grant.scope.as_ref().map(ToString::to_string),
        issued_token_type: None,
    }))
}

/// Handle refresh_token grant type
async fn handle_refresh_token_grant(
    state: &AppState,
    req: RefreshTokenGrantRequest,
    presented_secret: Option<String>,
) -> Result<Json<TokenResponse>> {
    if req.refresh_token.is_empty() {
        return Err(Error::invalid_request(
            "refresh_token is required for refresh_token grant",
        ));
    };

    // Verify and extract claims from refresh token
    let claims = state
        .token_manager
        .verify_token(&req.refresh_token, &state.db)
        .await?;

    // Verify it's a refresh token
    if !claims.is_refresh_token() {
        return Err(OAuthError::builder(OAuthErrorKind::InvalidTokenType)
            .client_id(&claims.aud)
            .context("expected refresh token, got access token")
            .build()
            .into());
    }

    // Look up and authenticate the client
    let client = state.oauth_manager.client(&state.db, &claims.aud).await?;
    authenticate_client(&client, presented_secret.as_deref())?;

    // Reload the account the token was issued to, to confirm it is still active.
    // The token names it by id, so a token issued to an account that was deleted
    // does not reach a new account that took over its email.
    let account_id = claims.account_id().ok_or_else(|| {
        OAuthError::builder(OAuthErrorKind::InvalidGrant)
            .client_id(&claims.aud)
            .context("refresh token subject is not an account")
            .build()
    })?;
    let account = state
        .account_manager
        .load_account(&state.db, account_id)
        .await?;
    if !account.is_active() {
        return Err(OAuthError::builder(OAuthErrorKind::InvalidGrant)
            .client_id(&claims.aud)
            .context("account is not active")
            .build()
            .into());
    }
    let sub = account.id.to_string();

    // Generate new token pair
    let token_pair = state.token_manager.generate_token_pair(
        sub.clone(),
        claims.aud.clone(),
        claims.scope.clone(),
    )?;

    // Re-issue an ID token when openid scope is present (no nonce on refresh)
    let id_token = build_id_token(
        state,
        claims.scope.as_ref(),
        &sub,
        &claims.aud,
        &account,
        None,
    )?;

    tracing::info!("Refresh token exchanged for new tokens");

    Ok(Json(TokenResponse {
        access_token: token_pair.access_token,
        token_type: "Bearer".to_string(),
        expires_in: token_pair.expires_in,
        refresh_token: Some(token_pair.refresh_token),
        id_token,
        scope: claims.scope.as_ref().map(ToString::to_string),
        issued_token_type: None,
    }))
}

/// Handle the RFC 8693 token-exchange grant (trusted publishing).
///
/// `resource` names the client the token is for, which is its audience. The
/// trusted publisher that vouches for the caller is the one of that client whose
/// claims the subject token satisfies. The optional `audience` only asserts the same
/// thing as `resource` (see
/// [`crate::oauth::trust::TrustedPublisherManager::mint_publisher_token`]).
///
/// Malformed requests are `invalid_request`: those errors depend only on what the
/// caller sent, so they can be specific. Everything after that evaluates server
/// state (does the client trust this token) and is refused with a
/// bare `invalid_grant`, so the response does not reveal which check failed. The
/// reason is logged; see [`reject_exchange`].
async fn handle_token_exchange_grant(
    state: &AppState,
    request: RequestInfo,
    exchange: TokenExchangeGrantRequest,
) -> Result<Json<TokenResponse>> {
    if exchange.subject_token.is_empty() {
        return Err(Error::invalid_request("subject_token is required"));
    }

    if !matches!(
        exchange.subject_token_type,
        TokenType::Jwt | TokenType::IdToken
    ) {
        return Err(Error::invalid_request("subject_token_type must be JWT"));
    }

    // The resource is the client the token is for (RFC 8707). Which publisher
    // vouches for the caller is found from the token itself.
    let Some(resource) = exchange.resource.as_deref() else {
        return Err(Error::invalid_request("resource is required"));
    };

    let minted = state
        .trusted_publisher_manager
        .mint_publisher_token(
            &state.db,
            &state.token_manager,
            resource,
            &exchange.subject_token,
            exchange.audience.as_deref(),
            exchange.scope.as_ref(),
            request,
        )
        .await?;

    Ok(Json(TokenResponse {
        access_token: minted.token,
        token_type: "Bearer".to_string(),
        expires_in: minted.lifetime.as_secs(),
        refresh_token: None,
        id_token: None,
        scope: Some(minted.scope.to_string()),
        issued_token_type: Some(TokenType::AccessToken.to_string()),
    }))
}

// ============================================================================
// Token Revocation Endpoint
// ============================================================================

/// Token revocation request
#[derive(Debug, Deserialize)]
pub struct RevokeRequest {
    /// Token to revoke
    pub token: String,
    /// Token type hint (access_token or refresh_token)
    #[serde(default)]
    #[allow(dead_code)]
    pub token_type_hint: Option<String>,
}

/// OAuth2 token revocation endpoint
///
/// Revokes an access or refresh token.
#[tracing::instrument(skip(state, req))]
pub async fn revoke(
    State(state): State<AppState>,
    Form(req): Form<RevokeRequest>,
) -> Result<StatusCode> {
    tracing::info!("Token revocation request");

    // Verify the token to extract claims
    match state
        .token_manager
        .verify_token(&req.token, &state.db)
        .await
    {
        Ok(claims) => {
            state
                .token_manager
                .revoke_token(&state.db, claims.jti)
                .await?;
            tracing::info!(jti = %claims.jti, "Token revoked");
            Ok(StatusCode::OK)
        }
        Err(_) => {
            // Token is invalid or expired - per OAuth2 spec, still return 200
            tracing::debug!("Token already invalid or expired");
            Ok(StatusCode::OK)
        }
    }
}

// ============================================================================
// Introspect Endpoint
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct TokenQuery {
    token: String,
    #[allow(unused)]
    token_type_hint: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TokenInformation {
    active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exp: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    iat: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nbf: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    aud: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    iss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    jti: Option<String>,
}

impl TokenInformation {
    pub fn inactive() -> Self {
        Self {
            active: false,
            scope: None,
            client_id: None,
            username: None,
            token_type: None,
            exp: None,
            iat: None,
            nbf: None,
            sub: None,
            aud: None,
            iss: None,
            jti: None,
        }
    }
}

/// OAuth 2.0 Token Introspection (RFC 7662).
///
/// The caller is a client, authenticated with its secret (RFC 7662 §2.1): a
/// resource server asking about a token it was sent. A client may only learn about
/// tokens issued *to it*, that is, whose audience is its own `client_id`. Any
/// other token, whatever its state, is reported as inactive, as is a token that
/// is invalid, expired or revoked, so the answer reveals nothing about tokens the
/// client has no business with.
#[tracing::instrument(skip_all, fields(client_id = %client.client_id))]
pub async fn introspect(
    State(state): State<AppState>,
    client: AuthenticatedClient,
    Form(request): Form<TokenQuery>,
) -> Result<Json<TokenInformation>> {
    let claims = match state
        .token_manager
        .verify_token(&request.token, &state.db)
        .await
    {
        Ok(claims) if claims.aud == client.client_id => claims,
        Ok(claims) => {
            tracing::warn!(
                jti = %claims.jti,
                audience = %claims.aud,
                "Client asked about a token that is not for it"
            );
            return Ok(Json(TokenInformation::inactive()));
        }
        Err(_) => return Ok(Json(TokenInformation::inactive())),
    };

    let (parts, claims) = claims.into_parts();

    Ok(Json(TokenInformation {
        active: true,
        scope: claims.scope.as_ref().map(ToString::to_string),
        client_id: Some(claims.aud.clone()),
        username: None,
        token_type: None,
        exp: Some(parts.exp.as_second() as u64),
        iat: Some(parts.iat.as_second() as u64),
        nbf: parts.nbf.map(|nbf| nbf.as_second() as u64),
        sub: Some(claims.sub),
        aud: Some(claims.aud),
        iss: Some(parts.iss),
        jti: Some(claims.jti.to_string()),
    }))
}

// ============================================================================
// Audience Endpoint
// ============================================================================

#[derive(Debug, Serialize)]
pub struct AudienceResponse {
    audience: String,
}

#[tracing::instrument(skip_all)]
pub async fn audience(State(state): State<AppState>) -> Result<Json<AudienceResponse>> {
    Ok(Json(AudienceResponse {
        audience: state.trusted_publisher_manager.audience().into(),
    }))
}

// ============================================================================
// JWKS Endpoint
// ============================================================================

/// JWK (JSON Web Key) response
#[derive(Debug, Serialize)]
pub struct JwksResponse {
    /// Array of JWKs
    pub keys: Vec<JsonWebKey>,
}

/// JWKS (JSON Web Key Set) endpoint
///
/// Returns the public keys used to verify JWT signatures.
#[tracing::instrument(skip(state))]
pub async fn jwks(State(state): State<AppState>) -> Result<Json<JwksResponse>> {
    let jwk = state.token_manager.get_jwk()?;

    Ok(Json(JwksResponse { keys: vec![jwk] }))
}

// ============================================================================
// UserInfo Endpoint
// ============================================================================

/// OIDC UserInfo response
#[derive(Debug, Serialize)]
pub struct UserInfoResponse {
    /// Subject — the stable account identifier (UUID), matching the ID token `sub`
    pub sub: String,
    /// End-user's email (when the `email` scope was granted)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Whether the email is verified
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
}

/// OIDC UserInfo endpoint
///
/// Returns claims about the authenticated end-user. Requires a Bearer access token
/// that was granted the `openid` scope, held by a person: a workload's token has
/// no user to describe. Per RFC 6750, authentication failures return `401` and
/// insufficient scope returns `403`, each with a `WWW-Authenticate` header (added
/// by [`crate::server::render_errors`]).
#[tracing::instrument(skip(state, actor))]
pub async fn userinfo(
    State(state): State<AppState>,
    actor: AuthenticatedActor,
) -> Result<Json<UserInfoResponse>> {
    if actor.kind != ActorKind::User {
        return Err(Error::unauthorized());
    }
    actor.require_scope(&Scope::OPENID)?;

    // The extractor has checked that the account is active; load it for its email.
    let account = state
        .account_manager
        .load_account(&state.db, actor.id)
        .await?;

    let (email, email_verified) = if actor.scope.has(&Scope::EMAIL) {
        (Some(account.email.clone()), Some(true))
    } else {
        (None, None)
    };

    Ok(Json(UserInfoResponse {
        sub: account.id.to_string(),
        email,
        email_verified,
    }))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::passwords::Password;
    use sha2::Digest;

    fn public_client() -> OAuthClient {
        OAuthClient::new("pub".into(), "app.example.com".into(), "Public".into())
    }

    fn confidential_client(secret: &Password) -> OAuthClient {
        OAuthClient::new_confidential(
            "conf".into(),
            "app.example.com".into(),
            "Conf".into(),
            secret,
        )
        .unwrap()
    }

    fn grant_for(client_id: &str) -> AuthorizationGrant {
        AuthorizationGrant::new(
            "code".into(),
            uuid::Uuid::now_v7(),
            client_id.into(),
            "https://app.example.com/cb".into(),
            Duration::from_mins(10),
        )
    }

    #[test]
    fn test_authenticate_public_client() {
        let client = public_client();
        // Public clients need no secret
        assert!(authenticate_client(&client, None).is_ok());
        assert!(authenticate_client(&client, Some("anything")).is_ok());
    }

    #[test]
    fn test_authenticate_confidential_client() {
        let secret = Password::generate();
        let presented = secret.as_ref().to_string();
        let client = confidential_client(&secret);
        assert!(authenticate_client(&client, Some(&presented)).is_ok());
        assert!(authenticate_client(&client, Some("wrong")).is_err());
        assert!(authenticate_client(&client, None).is_err());
    }

    #[test]
    fn test_pkce_required_for_public_clients() {
        let client = public_client();
        let mut grant = grant_for("pub");

        // No challenge -> a public client is rejected
        assert!(verify_pkce_for_grant(&client, &grant, None).is_err());

        // With an S256 challenge the verifier must match
        let verifier = "verifier-string-must-be-long-enough-1234567890";
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(sha2::Sha256::digest(verifier.as_bytes()));
        grant.code_challenge = Some(challenge);
        grant.code_challenge_method = Some("S256".into());
        assert!(verify_pkce_for_grant(&client, &grant, Some(verifier)).is_ok());
        assert!(verify_pkce_for_grant(&client, &grant, Some("nope")).is_err());
        assert!(verify_pkce_for_grant(&client, &grant, None).is_err());
    }

    #[test]
    fn test_pkce_optional_for_confidential_without_challenge() {
        let secret = Password::generate();
        let client = confidential_client(&secret);
        let grant = grant_for("conf");
        assert!(verify_pkce_for_grant(&client, &grant, None).is_ok());
    }

    #[test]
    fn test_extract_client_secret_post_and_basic() {
        let base = TokenRequest {
            client_id: Some("conf".into()),
            client_secret: Some("formsecret".into()),
            ..Default::default()
        };

        // client_secret_post (form body)
        let headers = HeaderMap::new();
        assert_eq!(
            extract_client_secret(&headers, &base).unwrap().as_deref(),
            Some("formsecret")
        );

        // client_secret_basic (Authorization header)
        let mut headers = HeaderMap::new();
        let creds = base64::engine::general_purpose::STANDARD.encode("conf:basicsecret");
        headers.insert(
            axum::http::header::AUTHORIZATION,
            axum::http::HeaderValue::from_str(&format!("Basic {creds}")).unwrap(),
        );
        let req = TokenRequest {
            client_secret: None,
            ..base.clone()
        };
        assert_eq!(
            extract_client_secret(&headers, &req).unwrap().as_deref(),
            Some("basicsecret")
        );

        // Basic client_id mismatch is rejected
        let req = TokenRequest {
            client_id: Some("other".into()),
            client_secret: None,
            ..base
        };
        assert!(extract_client_secret(&headers, &req).is_err());
    }

    #[test]
    fn test_token_response_serialization() {
        let response = TokenResponse {
            access_token: "access123".to_string(),
            token_type: "Bearer".to_string(),
            expires_in: 3600,
            refresh_token: Some("refresh123".to_string()),
            id_token: Some("id123".to_string()),
            scope: Some("openid".to_string()),
            issued_token_type: Some("urn:ietf:params:oauth:token-type:access_token".to_string()),
        };

        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("access_token"));
        assert!(json.contains("Bearer"));
        assert!(json.contains("refresh_token"));
    }

    #[test]
    fn test_revoke_request_deserialization() {
        let json = r#"{"token":"abc123"}"#;
        let req: RevokeRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.token, "abc123");
        assert!(req.token_type_hint.is_none());
    }
}

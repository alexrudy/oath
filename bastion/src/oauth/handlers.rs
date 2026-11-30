//! OAuth2 endpoint handlers

use crate::auth::middleware::{AuthenticatedUser, Principal};
use crate::error::{Error, OAuthError, Result};
use crate::models::{Account, AccountId, AuthorizationGrant, OAuthClient, RequestInfo, TokenId};
use crate::oauth::access::{
    AuthenticatedOAuthActor, AuthenticatedOAuthClient, ValidatedOAuthClient,
};
use crate::oauth::flows::GrantParameters;
use crate::scope::BastionScopeSet as _;
use crate::server::AppState;
use axum::extract::OriginalUri;
use axum::extract::rejection::FormRejection;
use axum::{
    Form, Json,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use http::Uri;
use jaws::key::{Identified, PublicWebKey};
use oath_pkce::{PkceChallenge, PkceMethod, PkceVerifier};
use oath_redirect::encode_redirect;
use oath_types::grant::{
    AuthorizationCodeRequest, AuthorizationRequest, ClientCredentials, GrantRequest,
    RefreshRequest, TokenExchangeGrantRequest, TokenRequest, TokenRequestError,
};
use oath_types::oidc::UserInfo;
use oath_types::token::{
    ClaimInformation, OAuthErrorCode, TokenInformation, TokenKind, TokenQuery, TokenResponse,
    TokenType,
};
use oath_types::{Scope, ScopeSet};

use serde::{Deserialize, Serialize};

// ============================================================================
// Authorization Endpoint
// ============================================================================

/// OAuth2 authorization endpoint
///
/// Handles the authorization code flow. The user must be authenticated
/// before accessing this endpoint.
#[tracing::instrument(skip(state, user, uri))]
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

    // Never redirect to a URI that isn't the client's, not even with an error.
    if let Err(error) = state
        .oauth_manager
        .validate_redirect(&state.db, &req.client_id, &req.redirect_uri)
        .await
    {
        tracing::warn!(%error, client_id = %req.client_id, "Refused authorization request");
        return Ok((StatusCode::BAD_REQUEST, error.public_description()).into_response());
    }

    // Checked once the redirect is known to be the client's, so it can be told.
    if let Some(reserved) = req.scope.as_ref().and_then(|scopes| scopes.reserved()) {
        tracing::warn!(%reserved, client_id = %req.client_id, "Reserved scope requested");
        let error_url = req.build_error_url(&OAuthErrorCode::InvalidScope, Some("invalid scope"));
        return Ok(Redirect::to(&error_url).into_response());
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
                req.build_error_url(&error.oauth_error_code(), Some(&error.user_description()));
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
                    req.build_error_url(&error.oauth_error_code(), Some(&error.user_description()));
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
                req.build_error_url(&error.oauth_error_code(), Some(&error.user_description()));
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

/// OAuth2 token endpoint
///
/// Exchanges authorization code or refresh token for access tokens.
#[tracing::instrument(skip_all, fields(grant_type = tracing::field::Empty, client_id = tracing::field::Empty))]
pub async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    extracted: Result<Form<TokenRequest>, FormRejection>,
) -> Result<Json<TokenResponse>> {
    let req = match extracted {
        Ok(Form(req)) => req,
        Err(err) => {
            tracing::trace!("Invalid token request: {:?}", err);
            return Err(Error::unauthorized());
        }
    };

    let span = tracing::Span::current();
    span.record("grant_type", tracing::field::display(&req.grant_type));
    if let Some(client_id) = req.client_id.as_deref() {
        span.record("client_id", tracing::field::display(client_id));
    }

    tracing::info!("Token request");

    // Validate the token request
    let grant_request = req.validate().map_err(|error| match error {
        TokenRequestError::UnsupportedGrantType(grant_type) => {
            tracing::debug!(%grant_type, "Unsupported grant type");
            OAuthError::builder(OAuthErrorCode::UnsupportedGrantType)
                .context(format!("unsupported grant type {grant_type}"))
                .build()
                .into()
        }
        TokenRequestError::Invalid(message) => Error::invalid_request(message),
    })?;

    // Extract any presented client secret (Basic header or form body)
    let credentials = ClientCredentials::extract_any(&headers)
        .map_err(|err| {
            tracing::trace!("Invalid client credentials: {err}");
            Error::invalid_request("Client credentials not found".to_string())
        })?
        .inspect(|creds| {
            tracing::trace!("Client credentials extracted: {creds:?}");
        })
        .or_else(|| grant_request.client_credentials().cloned());

    let presented_secret = credentials
        .as_ref()
        .and_then(|c| c.client_secret.as_deref());

    match grant_request {
        GrantRequest::AuthorizationCode(mut auth) => {
            // The client may have identified itself only in the Authorization header.
            if let Some(credentials) = credentials.clone() {
                auth.client_credentials = Some(credentials);
            }
            handle_authorization_code_grant(&state, auth, presented_secret).await
        }
        GrantRequest::Refresh(refresh) => {
            handle_refresh_token_grant(&state, refresh, presented_secret).await
        }
        GrantRequest::TokenExchange(exchange) => {
            handle_token_exchange_grant(&state, RequestInfo::default(), exchange).await
        }
        _ => Err(Error::invalid_request(format!(
            "Unsupported grant_type: {}",
            grant_request.grant_type()
        ))),
    }
}

/// Authenticate the client. Confidential clients must present a valid secret; public
/// clients (no stored secret) are not required to. Fails with `invalid_client`.
fn authenticate_client(client: &OAuthClient, presented_secret: Option<&str>) -> Result<()> {
    if client.is_confidential() {
        match presented_secret {
            Some(secret) if client.verify_secret(secret) => Ok(()),
            _ => Err(OAuthError::builder(OAuthErrorCode::InvalidClient)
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
    code_verifier: Option<&PkceVerifier>,
) -> Result<()> {
    match &grant.code_challenge {
        Some(challenge) => {
            let verifier = code_verifier.ok_or_else(|| {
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
                Err(OAuthError::builder(OAuthErrorCode::InvalidGrant)
                    .client_id(&client.client_id)
                    .context("PKCE verification failed")
                    .build()
                    .into())
            }
        }
        None if client.is_confidential() => Ok(()),
        None => Err(OAuthError::builder(OAuthErrorCode::InvalidGrant)
            .client_id(&client.client_id)
            .context("PKCE is required for public clients")
            .build()
            .into()),
    }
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
    req: AuthorizationCodeRequest,
    presented_secret: Option<&str>,
) -> Result<Json<TokenResponse>> {
    if req.code.is_empty() {
        return Err(Error::invalid_request(
            "code is required for authorization_code grant",
        ));
    }

    let Some(redirect_uri) = req.redirect_uri else {
        return Err(Error::invalid_request(
            "redirect_uri is required for authorization_code grant",
        ));
    };

    let Some(client_creds) = req.client_credentials else {
        return Err(Error::invalid_request(
            "client credentials are required for authorization_code grant",
        ));
    };

    // Look up and authenticate the client
    let client = state
        .oauth_manager
        .client(&state.db, &client_creds.client_id)
        .await?;
    authenticate_client(&client, presented_secret)?;

    // Exchange authorization code for grant
    let grant = state
        .oauth_manager
        .exchange_authorization_code(&state.db, &req.code, &client_creds.client_id)
        .await?;

    // Verify redirect_uri matches
    let grant_redirect_uri: Uri = grant
        .redirect_uri
        .parse()
        .map_err(|_| Error::internal("Stored redirect URI is not a URI"))?;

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
        // RFC 6749 section 5.2: the code was issued for a different redirection URI.
        return Err(OAuthError::builder(OAuthErrorCode::InvalidGrant)
            .client_id(&client_creds.client_id)
            .context("redirect_uri does not match the authorization request")
            .build()
            .into());
    }

    // Verify PKCE (required for public clients)
    verify_pkce_for_grant(&client, &grant, req.code_verifier.as_ref())?;

    // Load the account to resolve the stable subject (UUID) and confirm it is active
    let account = state
        .account_manager
        .load_account(&state.db, grant.account_id)
        .await?;
    if !account.is_active() {
        return Err(OAuthError::builder(OAuthErrorCode::InvalidGrant)
            .client_id(&client_creds.client_id)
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
    let expires_in = token_pair.access_token.expires_in().map(|d| d.as_secs());

    Ok(Json(TokenResponse {
        access_token: token_pair.access_token.into_inner(),
        token_type: TokenType::Bearer,
        expires_in,
        refresh_token: token_pair.refresh_token.map(|t| t.into_inner()),
        id_token,
        scope: grant.scope,
        issued_token_type: None,
    }))
}

/// Handle refresh_token grant type
async fn handle_refresh_token_grant(
    state: &AppState,
    req: RefreshRequest,
    presented_secret: Option<&str>,
) -> Result<Json<TokenResponse>> {
    if req.refresh_token.revealed().is_empty() {
        return Err(Error::invalid_request(
            "refresh_token is required for refresh_token grant",
        ));
    };

    // Verify and extract claims from refresh token
    let claims: oath_types::token::TokenClaims<oath_types::token::OAuthClaims> = state
        .token_manager
        .verify_token(req.refresh_token.revealed(), &state.db)
        .await
        .map_err(|error| match error {
            // RFC 6749 section 5.2: a refresh token that is expired, revoked, or not ours
            // is an invalid grant. (`verify_token` also serves bearer tokens, where it is
            // a plain JWT failure.)
            Error::OAuth(ref oauth) if *oauth.kind() == OAuthErrorCode::JwtError => {
                OAuthError::builder(OAuthErrorCode::InvalidGrant)
                    .context("refresh token is not valid")
                    .build()
                    .into()
            }
            other => other,
        })?;

    // Verify it's a refresh token
    if !claims.is_refresh_token() {
        return Err(OAuthError::builder(OAuthErrorCode::InvalidTokenType)
            .client_id(&claims.aud)
            .context("expected refresh token, got access token")
            .build()
            .into());
    }

    let Some(ati) = claims.access_token_identifier else {
        return Err(OAuthError::builder(OAuthErrorCode::InvalidGrant)
            .client_id(&claims.aud)
            .context("access token identifier is missing")
            .build()
            .into());
    };

    // Look up and authenticate the client
    let client = state.oauth_manager.client(&state.db, &claims.aud).await?;
    authenticate_client(&client, presented_secret)?;

    // Reload the account the token was issued to, to confirm it is still active.
    // The token names it by id, so a token issued to an account that was deleted
    // does not reach a new account that took over its email.
    let account_id = claims.account_id().map(AccountId::new).ok_or_else(|| {
        OAuthError::builder(OAuthErrorCode::InvalidGrant)
            .client_id(&claims.aud)
            .context("refresh token subject is not an account")
            .build()
    })?;
    let account = state
        .account_manager
        .load_account(&state.db, account_id)
        .await?;
    if !account.is_active() {
        return Err(OAuthError::builder(OAuthErrorCode::InvalidGrant)
            .client_id(&claims.aud)
            .context("account is not active")
            .build()
            .into());
    }
    let sub = account.id.to_string();

    let scope = match (claims.scope.as_ref(), req.scope.as_ref()) {
        (Some(claimed), Some(requested)) => {
            if !claimed.permits_scope_set(requested) {
                return Err(OAuthError::builder(OAuthErrorCode::InvalidScope)
                    .client_id(&claims.aud)
                    .context("scope not permitted")
                    .build()
                    .into());
            }
            Some(requested)
        }
        _ => claims.scope.as_ref(),
    };

    // Generate new token pair
    let token_pair =
        state
            .token_manager
            .generate_token_pair(sub.clone(), claims.aud.clone(), scope.cloned())?;

    // Re-issue an ID token when openid scope is present (no nonce on refresh)
    let id_token = build_id_token(
        state,
        claims.scope.as_ref(),
        &sub,
        &claims.aud,
        &account,
        None,
    )?;

    // Revoke the old refresh token and access token;
    state
        .token_manager
        .revoke_tokens(&state.db, &[TokenId::new(ati), TokenId::new(claims.jti)])
        .await?;

    tracing::info!("Refresh token exchanged for new tokens");
    let expires_in = token_pair.access_token.expires_in().map(|d| d.as_secs());
    Ok(Json(TokenResponse {
        access_token: token_pair.access_token.into_inner(),
        token_type: TokenType::Bearer,
        expires_in,
        refresh_token: token_pair.refresh_token.map(|t| t.into_inner()),
        id_token,
        scope: claims.scope.clone(),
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
/// reason is logged; see [`reject_exchange`](crate::oauth::trust::reject_exchange).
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
        TokenKind::Generic | TokenKind::IdToken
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
        token_type: TokenType::Bearer,
        expires_in: Some(minted.lifetime.as_secs()),
        refresh_token: None,
        id_token: None,
        scope: Some(minted.scope),
        issued_token_type: Some(TokenKind::AccessToken),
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
    ValidatedOAuthClient(client, req): ValidatedOAuthClient<RevokeRequest>,
) -> Result<StatusCode> {
    tracing::info!("Token revocation request");

    // Verify the token to extract claims
    match state
        .token_manager
        .verify_token(&req.token, &state.db)
        .await
    {
        Ok(claims) if claims.aud != client.client_id => {
            // RFC 7009 section 2.1: only the client a token was issued to may revoke it.
            tracing::warn!(
                jti = %claims.jti,
                audience = %claims.aud,
                client_id = %client.client_id,
                "Client tried to revoke a token that is not its own"
            );
            Err(OAuthError::builder(OAuthErrorCode::InvalidGrant)
                .client_id(&client.client_id)
                .context("token was not issued to this client")
                .build()
                .into())
        }
        Ok(claims) => {
            if let Some(ati) = claims.access_token_identifier {
                state
                    .token_manager
                    .revoke_tokens(&state.db, &[TokenId::new(claims.jti), TokenId::new(ati)])
                    .await?;
            } else {
                state
                    .token_manager
                    .revoke_token(&state.db, TokenId::new(claims.jti))
                    .await?;
            }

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

/// OAuth 2.0 Token Introspection (RFC 7662).
///
/// The caller is a client, authenticated with its secret (RFC 7662 §2.1): a
/// resource server asking about a token it was sent. A client may only learn about
/// tokens issued *to it*, that is, whose audience is its own `client_id`. Any
/// other token, whatever its state, is reported as inactive, as is a token that
/// is invalid, expired or revoked, so the answer reveals nothing about tokens the
/// client has no business with.
#[tracing::instrument(skip_all, fields(client_id = client.client_id))]
pub async fn introspect(
    State(state): State<AppState>,
    AuthenticatedOAuthClient(client, request): AuthenticatedOAuthClient<TokenQuery>,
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
        token: ClaimInformation {
            scope: claims.scope.clone(),
            client_id: Some(claims.aud.clone()),
            username: None,
            token_type: None,
            exp: Some(parts.exp),
            iat: Some(parts.iat),
            nbf: parts.nbf,
            sub: Some(claims.sub),
            aud: Some(claims.aud.clone().into()),
            iss: Some(parts.iss),
            jti: Some(claims.jti.to_string()),
        },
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
    pub keys: Vec<Identified<PublicWebKey>>,
}

/// JWKS (JSON Web Key Set) endpoint
///
/// Returns the public keys used to verify JWT signatures.
#[tracing::instrument(skip(state))]
pub async fn jwks(State(state): State<AppState>) -> Result<Json<JwksResponse>> {
    let jwk = state.token_manager.get_jwk();

    Ok(Json(JwksResponse { keys: vec![jwk] }))
}

// ============================================================================
// UserInfo Endpoint
// ============================================================================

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
    AuthenticatedOAuthActor(actor, _): AuthenticatedOAuthActor<()>,
) -> Result<Json<UserInfo>> {
    let Principal::User(account_id) = actor.principal else {
        return Err(Error::unauthorized());
    };
    actor.require_scope(&Scope::OPENID)?;

    // The extractor has checked that the account is active; load it for its email.
    let account = state
        .account_manager
        .load_account(&state.db, account_id)
        .await?;

    let (email, email_verified) = if actor.scope.has(&Scope::EMAIL) {
        (Some(account.email.clone()), Some(true))
    } else {
        (None, None)
    };

    Ok(Json(UserInfo {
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
    use base64::Engine as _;
    use oath_types::token::TokenKind;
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
            AccountId::generate(),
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
        assert!(
            verify_pkce_for_grant(&client, &grant, Some(&PkceVerifier::new(verifier).unwrap()))
                .is_ok()
        );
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
    fn test_token_response_serialization() {
        let response = TokenResponse {
            access_token: "access123".into(),
            token_type: TokenType::Bearer,
            expires_in: Some(3600),
            refresh_token: Some("refresh123".into()),
            id_token: Some("id123".to_string()),
            scope: Some("openid".parse().unwrap()),
            issued_token_type: Some(TokenKind::AccessToken),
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

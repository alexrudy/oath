//! OAuth2 endpoint handlers

use crate::auth::middleware::Principal;
use crate::error::{Error, OAuthError, Result};
use crate::models::device::display_user_code;
use crate::models::{
    Account, AccountId, AuthorizationGrant, DeviceStatus, OAuthClient, RequestInfo, TokenId,
};
use crate::oauth::access::{
    AuthenticatedOAuthActor, AuthenticatedOAuthClient, ValidatedOAuthClient,
};
use crate::oauth::client_tokens;
use crate::oauth::resource;
use crate::oauth::trust::MintedToken;
use crate::server::AppState;
use axum::extract::RawForm;
use axum::extract::rejection::RawFormRejection;
use axum::response::IntoResponse;
use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, header},
};
use bastion_api::CLIENT_TOKEN_PREFIX;
use bastion_web::measure;
use bastion_web::oauth::token::Access;
use http::Uri;
use jaws::key::{Identified, PublicWebKey};
use jiff::Timestamp;
use oath_pkce::{PkceChallenge, PkceMethod, PkceVerifier};
use oath_types::grant::{
    AuthorizationCodeRequest, ClientCredentials, ClientCredentialsRequest,
    DeviceAuthorizationRequest, DeviceAuthorizationResponse, DeviceCodeRequest, GrantRequest,
    RefreshRequest, TokenExchangeGrantRequest, TokenRequest, TokenRequestError,
};
use oath_types::oidc::UserInfo;
use oath_types::token::{
    ClaimInformation, IdentityClaims, OAuthErrorCode, TokenInformation, TokenKind, TokenQuery,
    TokenResponse, TokenType,
};
use oath_types::token::{OAuthClaims, OAuthErrorResponse};
use oath_types::{Scope, ScopeSet};
use secret::Secret;

use serde::{Deserialize, Serialize};

// ============================================================================
// Token Endpoint
// ============================================================================

/// Token endpoint
///
/// The grant types are `authorization_code`, `refresh_token`, `client_credentials`,
/// `urn:ietf:params:oauth:grant-type:device_code` (RFC 8628) and
/// `urn:ietf:params:oauth:grant-type:token-exchange` (trusted publishing). Which
/// fields are needed depends on the grant type:
///
/// * `authorization_code`: `code`, `redirect_uri`, `client_id`, and `code_verifier`
///   if the authorization request used PKCE.
/// * `refresh_token`: `refresh_token`, and optionally a narrower `scope`, for this access
///   token alone: the next refresh may ask for the whole scope again.
/// * `client_credentials`: only for a confidential client which was registered with
///   `service_scopes`. Optionally a narrower `scope`. The token is the client's own, with
///   no refresh token or ID token.
/// * device code: `device_code` and `client_id`, as the device authorization endpoint
///   returned them. While the person has not answered, the error is
///   `authorization_pending`. A device which polls sooner than its `interval` is told
///   `slow_down` and must wait 5 seconds longer from then on. A person who refuses
///   makes it `access_denied`, and a code which ran out of time `expired_token`.
/// * token exchange: `subject_token`, `subject_token_type` and `resource` (the
///   client the token is for), and optionally `audience` and `scope`. If the subject token
///   matches several of the client's publishers, `scope` is needed to choose one.
///
/// Any grant but token exchange may also carry `resource` (RFC 8707), once for each resource
/// server the access token is for. They become its `aud`, and each must be on the client's
/// list: one the client may not have is `invalid_target`. A code, device code or refresh token
/// which was given for resources gives access tokens for those only, or for some of them if
/// the request names fewer. A later refresh may name the others.
///
/// A confidential client authenticates with HTTP Basic or with `client_id` and
/// `client_secret` in the form. Token exchange needs no client authentication.
#[utoipa::path(
    post,
    path = "/oauth/token",
    tag = "oauth",
    request_body(content = TokenRequest, content_type = "application/x-www-form-urlencoded"),
    security((), ("client_basic" = [])),
    responses(
        (status = 200, description = "The tokens", body = TokenResponse),
        (status = 400, description = "The form could not be read, or the request or grant is not valid", body = OAuthErrorResponse),
        (status = 401, description = "The client did not authenticate", body = OAuthErrorResponse),
    ),
)]
#[tracing::instrument(skip_all, fields(grant_type = tracing::field::Empty, client_id = tracing::field::Empty))]
pub async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    extracted: Result<RawForm, RawFormRejection>,
) -> Result<impl IntoResponse> {
    let mut grant = "unknown";
    let answer = token_response(&state, headers, extracted, &mut grant).await;
    measure::token_request(grant, answer.as_ref().err());
    answer.map(no_store)
}

/// Tokens and the codes which lead to them must not be kept by a cache (RFC 6749 section
/// 5.1, which RFC 8628 section 3.2 applies to the device authorization response too).
fn no_store<T: IntoResponse>(body: T) -> impl IntoResponse {
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        body,
    )
}

/// Answer a token request. Sets `grant` to the kind of grant, once that is known.
async fn token_response(
    state: &AppState,
    headers: HeaderMap,
    extracted: Result<RawForm, RawFormRejection>,
    grant: &mut &'static str,
) -> Result<Json<TokenResponse>> {
    // `resource` may repeat (RFC 8707), which a struct cannot read: it is read apart.
    let (mut req, resources) =
        match extracted
            .map_err(|err| format!("{err:?}"))
            .and_then(|RawForm(form)| {
                resource::read_form::<TokenRequest>(&form).map_err(|err| err.to_string())
            }) {
            Ok(read) => read,
            Err(err) => {
                tracing::trace!("Invalid token request: {err}");
                return Err(Error::invalid_request("the request is not a valid form"));
            }
        };
    // Token exchange names a client with a single `resource`. Every other grant names resource
    // servers, which are read below.
    if matches!(
        req.grant_type.as_str(),
        "urn:ietf:params:oauth:grant-type:token-exchange" | "token-exchange"
    ) {
        req.resource = resource::single(resources.clone())?;
    }

    let span = tracing::Span::current();
    span.record("grant_type", tracing::field::display(&req.grant_type));
    if let Some(client_id) = req.client_id.as_deref() {
        span.record("client_id", tracing::field::display(client_id));
    }

    tracing::debug!("Token request");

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
    *grant = match &grant_request {
        GrantRequest::AuthorizationCode(_) => "authorization_code",
        GrantRequest::ClientCredentials(_) => "client_credentials",
        GrantRequest::Refresh(_) => "refresh_token",
        GrantRequest::DeviceCode(_) => "device_code",
        GrantRequest::TokenExchange(_) => "token_exchange",
    };

    // The token exchange grant names a client with `resource`. Every other grant names
    // resource servers (RFC 8707), which are URIs.
    let resources = match grant_request {
        GrantRequest::TokenExchange(_) => Vec::new(),
        _ => resource::many(resources)?,
    };

    // Extract any presented client secret (Basic header or form body)
    let credentials = ClientCredentials::extract_any(&headers)
        .map_err(|err| {
            tracing::trace!("Invalid client credentials: {err}");
            Error::invalid_request("Client credentials not found".to_string())
        })?
        .inspect(|creds| {
            tracing::trace!(
                client_id = %creds.client_id,
                has_secret = creds.client_secret.is_some(),
                "Client credentials extracted"
            );
        })
        .or_else(|| grant_request.client_credentials().cloned());

    let presented_secret = credentials
        .as_ref()
        .and_then(|c| c.client_secret.as_ref().map(Secret::revealed));

    match grant_request {
        GrantRequest::AuthorizationCode(mut auth) => {
            // The client may have identified itself only in the Authorization header.
            if let Some(credentials) = credentials.clone() {
                auth.client_credentials = Some(credentials);
            }
            handle_authorization_code_grant(state, auth, presented_secret, resources).await
        }
        GrantRequest::ClientCredentials(request) => {
            handle_client_credentials_grant(state, request, credentials, resources).await
        }
        GrantRequest::Refresh(refresh) => {
            handle_refresh_token_grant(state, refresh, presented_secret, resources).await
        }
        GrantRequest::DeviceCode(request) => {
            handle_device_code_grant(state, request, credentials, resources).await
        }
        GrantRequest::TokenExchange(exchange) => {
            handle_token_exchange_grant(state, RequestInfo::default(), exchange).await
        }
    }
}

/// Authenticate the client. Confidential clients must present a valid secret; public
/// clients (no stored secret) are not required to. Fails with `invalid_client`.
async fn authenticate_client(client: &OAuthClient, presented_secret: Option<&str>) -> Result<()> {
    if client.is_confidential() {
        let verified = match presented_secret {
            Some(secret) => client.verify_secret(secret).await,
            None => false,
        };
        if verified {
            Ok(())
        } else {
            Err(OAuthError::builder(OAuthErrorCode::InvalidClient)
                .client_id(&client.client_id)
                .context("invalid or missing client secret")
                .build()
                .into())
        }
    } else {
        Ok(())
    }
}

/// Verify PKCE for a grant. A stored challenge must be satisfied by `code_verifier`;
/// public clients are required to have used PKCE, confidential clients may omit it. A
/// verifier for a grant with no challenge is refused, for any client.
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
        None if code_verifier.is_some() => Err(OAuthError::builder(OAuthErrorCode::InvalidGrant)
            .client_id(&client.client_id)
            .context("code_verifier was sent, but the authorization request had no code_challenge")
            .build()
            .into()),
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
    auth_time: Option<Timestamp>,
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
    let id_token = state.token_manager.generate_id_token(IdentityClaims {
        sub: sub.to_string(),
        aud: client_id.to_string().into(),
        auth_time: auth_time.map(Timestamp::as_second),
        nonce,
        email,
        email_verified,
        name: profile_name(&scopes, account),
        ..Default::default()
    })?;
    Ok(Some(id_token))
}

/// The `name` claim: the account's display name, if `profile` was granted.
fn profile_name(scopes: &ScopeSet, account: &Account) -> Option<String> {
    if !scopes.has(&Scope::PROFILE) {
        return None;
    }
    account.display_name.clone()
}

/// Handle authorization_code grant type
async fn handle_authorization_code_grant(
    state: &AppState,
    req: AuthorizationCodeRequest,
    presented_secret: Option<&str>,
    requested_resources: Vec<String>,
) -> Result<Json<TokenResponse>> {
    if req.code.revealed().is_empty() {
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
    let client = state.clients.client(&client_creds.client_id).await?;
    authenticate_client(&client, presented_secret).await?;

    // Exchange authorization code for grant
    let grant = state
        .oauth_manager
        .exchange_authorization_code(&state.db, &req.code.clone().into(), &client_creds.client_id)
        .await?;

    // Verify redirect_uri is identical to the one in the authorization request. `Uri` compares
    // its scheme and host case-insensitively, so compare the strings: both sides were parsed
    // and printed the same way, so the same request string always matches.
    let grant_redirect_uri: Uri = grant
        .redirect_uri
        .parse()
        .map_err(|_| Error::internal("Stored redirect URI is not a URI"))?;

    if grant_redirect_uri.to_string() != redirect_uri.to_string() {
        tracing::debug!(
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

    // The access token is for the resources the code was given for. A request may name them
    // again, or only some of them. The refresh token is for them all.
    let resources = resource::agree(&client, &grant.resources, &requested_resources)?;

    // Generate access + refresh tokens
    let token_pair = state
        .token_manager
        .generate_authorized_token_pair(
            &state.db,
            account.id,
            grant.client_id.clone(),
            Access {
                scope: grant.scope.clone(),
                resources: resources.clone(),
            },
            Access {
                scope: grant.scope.clone(),
                resources: resource::kept(grant.resources.clone(), &resources),
            },
        )
        .await?
        .ok_or_else(|| {
            OAuthError::builder(OAuthErrorCode::InvalidGrant)
                .client_id(&client_creds.client_id)
                .context("authorization has been removed")
                .build()
        })?;

    // Issue an ID token when the openid scope was granted
    let id_token = build_id_token(
        state,
        grant.scope.as_ref(),
        &sub,
        &grant.client_id,
        &account,
        grant.nonce.clone(),
        grant.auth_time,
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

/// Device authorization endpoint
///
/// A device which cannot take a browser asks here (RFC 8628 section 3.1) and shows the
/// person the `user_code` and `verification_uri` it gets back. The person signs in at the
/// `verification_uri` on another device and enters the code. Meanwhile the device polls the
/// token endpoint with the `device_code`, no more often than `interval` seconds.
///
/// A confidential client authenticates with HTTP Basic or with `client_id` and
/// `client_secret` in the form. A public client sends only `client_id`. The optional
/// `scope` is what the device asks for, as in an authorization request.
#[utoipa::path(
    post,
    path = "/oauth/device_authorization",
    tag = "oauth",
    request_body(content = DeviceAuthorizationRequest, content_type = "application/x-www-form-urlencoded"),
    security((), ("client_basic" = [])),
    responses(
        (status = 200, description = "The codes for the device and the person", body = DeviceAuthorizationResponse),
        (status = 400, description = "The request is not valid", body = OAuthErrorResponse),
        (status = 401, description = "The client did not authenticate", body = OAuthErrorResponse),
    ),
)]
#[tracing::instrument(skip_all, fields(client_id = tracing::field::Empty))]
pub async fn device_authorization(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse> {
    // Read the form by hand: a confidential client which authenticates with HTTP Basic and
    // asks for no scope has nothing to send, and `Form` refuses a request which has no
    // form content type.
    let (req, resources): (DeviceAuthorizationRequest, _) =
        resource::read_form(&body).map_err(|err| {
            tracing::trace!("Invalid device authorization request: {err}");
            Error::invalid_request("the request is not a valid form")
        })?;
    let resources = resource::many(resources)?;

    let credentials = ClientCredentials::extract_any(&headers)
        .map_err(|err| {
            tracing::trace!("Invalid client credentials: {err}");
            Error::invalid_request("Client credentials not found".to_string())
        })?
        .or_else(|| {
            req.client_id.clone().map(|client_id| ClientCredentials {
                client_id,
                client_secret: req.client_secret.clone(),
            })
        })
        .ok_or_else(|| Error::invalid_request("client_id is required"))?;
    tracing::Span::current().record("client_id", tracing::field::display(&credentials.client_id));

    let client = state.clients.client(&credentials.client_id).await?;
    authenticate_client(
        &client,
        credentials.client_secret.as_ref().map(Secret::revealed),
    )
    .await?;

    let started = state
        .oauth_manager
        .start_device_authorization(&state.db, &client.client_id, req.scope, resources)
        .await?;

    let verification_uri = format!("{}/device", state.config.oauth.issuer.trim_end_matches('/'));
    let user_code = display_user_code(&started.user_code);
    Ok(no_store(Json(DeviceAuthorizationResponse {
        device_code: started.device_code.reveal().to_owned().into(),
        verification_uri_complete: Some(format!("{verification_uri}?user_code={user_code}")),
        user_code,
        verification_uri,
        expires_in: started.expires_in.as_secs(),
        interval: started.interval.as_secs(),
    })))
}

/// Handle the device code grant (RFC 8628 section 3.4).
///
/// The client authenticates first, so that only the client the code was issued to can
/// spend it. Then the poll either learns what the person decided or is told why not.
async fn handle_device_code_grant(
    state: &AppState,
    req: DeviceCodeRequest,
    credentials: Option<ClientCredentials>,
    requested_resources: Vec<String>,
) -> Result<Json<TokenResponse>> {
    let Some(credentials) = credentials else {
        return Err(Error::invalid_request(
            "client_id is required for the device_code grant",
        ));
    };
    if req.device_code.revealed().is_empty() {
        return Err(Error::invalid_request(
            "device_code is required for the device_code grant",
        ));
    }

    let client = state.clients.client(&credentials.client_id).await?;
    authenticate_client(
        &client,
        credentials.client_secret.as_ref().map(Secret::revealed),
    )
    .await?;
    // Permission may have been taken away since the codes were issued.
    if !client.may_use_device_flow() {
        return Err(OAuthError::builder(OAuthErrorCode::UnauthorizedClient)
            .client_id(&client.client_id)
            .context("the client may not use the device flow")
            .build()
            .into());
    }

    let grant = state
        .oauth_manager
        .poll_device_request(
            &state.db,
            &req.device_code.clone().into(),
            &client.client_id,
        )
        .await?;
    let DeviceStatus::Approved(account_id) = grant.status else {
        return Err(Error::internal("a collected device grant was not approved"));
    };

    let account = state
        .account_manager
        .load_account(&state.db, account_id)
        .await?;
    if !account.is_active() {
        return Err(OAuthError::builder(OAuthErrorCode::InvalidGrant)
            .client_id(&client.client_id)
            .context("account is not active")
            .build()
            .into());
    }
    let sub = account.id.to_string();

    let resources = resource::agree(&client, &grant.resources, &requested_resources)?;
    let token_pair = state
        .token_manager
        .generate_authorized_token_pair(
            &state.db,
            account.id,
            client.client_id.clone(),
            Access {
                scope: grant.scope.clone(),
                resources: resources.clone(),
            },
            Access {
                scope: grant.scope.clone(),
                resources: resource::kept(grant.resources.clone(), &resources),
            },
        )
        .await?
        .ok_or_else(|| {
            OAuthError::builder(OAuthErrorCode::InvalidGrant)
                .client_id(&client.client_id)
                .context("authorization has been removed")
                .build()
        })?;

    // A device has no redirect to carry a nonce, so the ID token has none. Nor does it say when
    // the person who approved the device signed in, which is not recorded.
    let id_token = build_id_token(
        state,
        grant.scope.as_ref(),
        &sub,
        &client.client_id,
        &account,
        None,
        None,
    )?;

    tracing::info!(client_id = %client.client_id, "Device code exchanged for tokens");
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

/// Handle the client credentials grant (RFC 6749 section 4.4).
///
/// The client acts for itself, so there is no person to consent: what it may have is the
/// `service_scopes` an administrator registered it with, and a request may only narrow
/// that. The token's subject is `client:<id>` and its audience is the client, as for a
/// trusted publisher's token. It has no refresh token: the client asks again.
async fn handle_client_credentials_grant(
    state: &AppState,
    req: ClientCredentialsRequest,
    credentials: Option<ClientCredentials>,
    resources: Vec<String>,
) -> Result<Json<TokenResponse>> {
    let Some(credentials) = credentials else {
        return Err(Error::invalid_request(
            "client credentials are required for client_credentials grant",
        ));
    };

    // A client that does not exist is refused like one with the wrong secret, and a
    // public client cannot prove who it is.
    let client = state.clients.client(&credentials.client_id).await?;
    if !client.is_confidential() {
        return Err(OAuthError::builder(OAuthErrorCode::InvalidClient)
            .client_id(&client.client_id)
            .context("the client credentials grant needs a confidential client")
            .build()
            .into());
    }
    authenticate_client(
        &client,
        credentials.client_secret.as_ref().map(Secret::revealed),
    )
    .await?;

    if client.service_scopes.is_empty() {
        return Err(OAuthError::builder(OAuthErrorCode::UnauthorizedClient)
            .client_id(&client.client_id)
            .context("the client may not use the client credentials grant")
            .build()
            .into());
    }

    let scope = match req.scope {
        Some(requested) if client.service_scopes.permits_scope_set(&requested) => requested,
        Some(requested) => {
            tracing::info!(
                client_id = %client.client_id,
                %requested,
                permitted = %client.service_scopes,
                "Client asked for more than its service scopes"
            );
            return Err(OAuthError::builder(OAuthErrorCode::InvalidScope)
                .client_id(&client.client_id)
                .context("scope not permitted")
                .build()
                .into());
        }
        None => client.service_scopes.clone(),
    };

    resource::permit(&client, &resources)?;

    let claims = oath_types::token::OAuthClaims::access_token(
        OAuthClient::subject(&client.client_id),
        client.client_id.clone(),
        Some(scope.clone()),
    )
    .for_resources(resources);
    let claims = state
        .token_manager
        .prepare_claims(TokenKind::AccessToken, claims);
    let expires_in = Some(claims.exp)
        .and_then(|exp| exp.duration_since(claims.iat).try_into().ok())
        .map(|d: std::time::Duration| d.as_secs());
    let access_token = state.token_manager.issue(&state.db, claims).await?;

    tracing::info!(client_id = %client.client_id, %scope, "Client credentials token issued");
    Ok(Json(TokenResponse {
        access_token: access_token.into(),
        token_type: TokenType::Bearer,
        expires_in,
        refresh_token: None,
        id_token: None,
        scope: Some(scope),
        issued_token_type: None,
    }))
}

/// Handle refresh_token grant type
async fn handle_refresh_token_grant(
    state: &AppState,
    req: RefreshRequest,
    presented_secret: Option<&str>,
    requested_resources: Vec<String>,
) -> Result<Json<TokenResponse>> {
    if req.refresh_token.revealed().is_empty() {
        return Err(Error::invalid_request(
            "refresh_token is required for refresh_token grant",
        ));
    };

    // Verify and extract claims from refresh token. Whether it has been spent is
    // decided when it is rotated, once the client has authenticated.
    let claims = state
        .token_manager
        .decode_token::<OAuthClaims>(req.refresh_token.revealed())
        .map_err(|error| match error {
            // RFC 6749 section 5.2: a refresh token that is expired or not ours is an
            // invalid grant. (`decode_token` also serves bearer tokens, where it is a
            // plain JWT failure.)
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
            .client_id(claims.client())
            .context("expected refresh token, got access token")
            .build()
            .into());
    }

    // Look up and authenticate the client. A refresh token's audience is the client, and the
    // claim names it plainly.
    let client_id = claims.client().to_owned();
    let client = state.clients.client(&client_id).await?;
    authenticate_client(&client, presented_secret).await?;

    // Reload the account the token was issued to, to confirm it is still active.
    // The token names it by id, so a token issued to an account that was deleted
    // does not reach a new account that took over its email.
    let account_id = claims.account_id().map(AccountId::new).ok_or_else(|| {
        OAuthError::builder(OAuthErrorCode::InvalidGrant)
            .client_id(&client_id)
            .context("refresh token subject is not an account")
            .build()
    })?;
    let account = state
        .account_manager
        .load_account(&state.db, account_id)
        .await?;
    if !account.is_active() {
        return Err(OAuthError::builder(OAuthErrorCode::InvalidGrant)
            .client_id(&client_id)
            .context("account is not active")
            .build()
            .into());
    }
    let sub = account.id.to_string();

    let scope = match (claims.scope.as_ref(), req.scope.as_ref()) {
        (Some(claimed), Some(requested)) => {
            if !claimed.permits_scope_set(requested) {
                return Err(OAuthError::builder(OAuthErrorCode::InvalidScope)
                    .client_id(&client_id)
                    .context("scope not permitted")
                    .build()
                    .into());
            }
            Some(requested)
        }
        _ => claims.scope.as_ref(),
    };

    // The new access token is for the resources of the grant. A request may name them again,
    // or only some of them. The new refresh token is for what the old one was, all the same.
    let resources = resource::agree(&client, &claims.resources(), &requested_resources)?;

    // Spend the old refresh token for a new pair
    let token_pair = state
        .token_manager
        .rotate_token_pair(
            &state.db,
            TokenId::new(claims.jti),
            sub.clone(),
            client_id.clone(),
            Access {
                scope: scope.cloned(),
                resources: resources.clone(),
            },
            Access {
                scope: claims.scope.clone(),
                resources: resource::kept(claims.resources(), &resources),
            },
        )
        .await?;

    // Re-issue an ID token when openid scope is present (no nonce on refresh). `auth_time` is
    // left out, since a refresh token does not carry it.
    let id_token = build_id_token(state, scope, &sub, &client_id, &account, None, None)?;

    tracing::info!("Refresh token exchanged for new tokens");
    let expires_in = token_pair.access_token.expires_in().map(|d| d.as_secs());
    Ok(Json(TokenResponse {
        access_token: token_pair.access_token.into_inner(),
        token_type: TokenType::Bearer,
        expires_in,
        refresh_token: token_pair.refresh_token.map(|t| t.into_inner()),
        id_token,
        scope: scope.cloned(),
        issued_token_type: None,
    }))
}

/// Handle the RFC 8693 token-exchange grant. `subject_token_type` says what is exchanged: a JWT
/// of an external issuer (trusted publishing), or as an access token, a client token (see
/// [`client_tokens::exchange`]). Neither falls back to the other.
///
/// `resource` names the client the token is for, which is its audience. For a JWT, the
/// trusted publisher that vouches for the caller is the one of that client whose
/// claims the subject token satisfies. If it satisfies those of several, `scope` chooses
/// the one which allows what it asks for. The optional `audience` only asserts the same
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
    if exchange.subject_token.revealed().is_empty() {
        return Err(Error::invalid_request("subject_token is required"));
    }

    // The only access token which can be exchanged is a client token, which shows by its prefix.
    let is_client_token = match exchange.subject_token_type {
        TokenKind::Generic | TokenKind::IdToken => false,
        TokenKind::AccessToken
            if exchange
                .subject_token
                .revealed()
                .starts_with(CLIENT_TOKEN_PREFIX) =>
        {
            true
        }
        TokenKind::AccessToken | TokenKind::RefreshToken => {
            return Err(Error::invalid_request(
                "subject_token_type must be JWT, or access_token for a client token",
            ));
        }
    };

    // The resource is the client the token is for (RFC 8707).
    let Some(resource) = exchange.resource.as_deref() else {
        return Err(Error::invalid_request("resource is required"));
    };

    if is_client_token {
        let minted = client_tokens::exchange(
            &state.config.client_tokens,
            &state.db,
            &state.clients,
            &state.token_manager,
            client_tokens::Exchange {
                client_id: resource,
                token: exchange.subject_token.revealed(),
                audience: exchange.audience.as_deref(),
                scope: exchange.scope.as_ref(),
            },
        )
        .await?;
        return Ok(Json(exchanged(minted)));
    }

    // Which publisher vouches for the caller is found from the token itself.
    let minted = state
        .trusted_publisher_manager
        .mint_publisher_token(
            &state.db,
            &state.token_manager,
            resource,
            exchange.subject_token.revealed(),
            exchange.audience.as_deref(),
            exchange.scope.as_ref(),
            request,
        )
        .await?;

    Ok(Json(exchanged(minted)))
}

/// The answer to an exchange.
fn exchanged(minted: MintedToken) -> TokenResponse {
    TokenResponse {
        access_token: minted.token,
        token_type: TokenType::Bearer,
        expires_in: Some(minted.lifetime.as_secs()),
        refresh_token: None,
        id_token: None,
        scope: Some(minted.scope),
        issued_token_type: Some(TokenKind::AccessToken),
    }
}

// ============================================================================
// Token Revocation Endpoint
// ============================================================================

/// Token revocation request
#[derive(utoipa::ToSchema, Debug, Deserialize)]
pub struct RevokeRequest {
    /// Token to revoke
    #[schema(value_type = String)]
    pub token: Secret,
    /// Token type hint (access_token or refresh_token)
    #[serde(default)]
    #[allow(dead_code)]
    pub token_type_hint: Option<String>,
}

/// Revoke a token
///
/// RFC 7009. A confidential client authenticates with HTTP Basic or in the form; a
/// public client sends its `client_id` in the form. A token which is already
/// invalid is answered with `200`.
#[utoipa::path(
    post,
    path = "/oauth/revoke",
    tag = "oauth",
    request_body(content = RevokeRequest, content_type = "application/x-www-form-urlencoded"),
    security(("client_basic" = [])),
    responses(
        (status = 200, description = "The token is not usable"),
        (status = 400, description = "The form could not be read, or the token was issued to another client", body = OAuthErrorResponse),
        (status = 401, description = "The client is not accepted", body = OAuthErrorResponse),
    ),
)]
#[tracing::instrument(skip_all, fields(client_id = %client.client_id))]
pub async fn revoke(
    State(state): State<AppState>,
    ValidatedOAuthClient(client, req): ValidatedOAuthClient<RevokeRequest>,
) -> Result<StatusCode> {
    tracing::debug!("Token revocation request");

    // Verify the token to extract claims
    match state
        .token_manager
        .verify_token::<OAuthClaims>(req.token.revealed(), &state.db)
        .await
    {
        Ok(claims) if claims.client() != client.client_id => {
            // RFC 7009 section 2.1: only the client a token was issued to may revoke it.
            tracing::warn!(
                jti = %claims.jti,
                issued_to = %claims.client(),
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
            // RFC 7009 section 2.1: revoking a refresh token also ends the access
            // tokens of the same grant.
            let jti = TokenId::new(claims.jti);
            if claims.is_refresh_token() {
                state.token_manager.revoke_grant(&state.db, jti).await?;
            } else {
                state.token_manager.revoke_token(&state.db, jti).await?;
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

/// Introspect a token
///
/// RFC 7662. Only for confidential clients, which authenticate with HTTP Basic or in
/// the form. A client learns only about tokens issued to it: any other token is
/// reported as inactive.
#[utoipa::path(
    post,
    path = "/oauth/introspect",
    tag = "oauth",
    request_body(content = TokenQuery, content_type = "application/x-www-form-urlencoded"),
    security(("client_basic" = [])),
    responses(
        (status = 200, description = "What is known of the token", body = TokenInformation),
        (status = 400, description = "The form could not be read", body = OAuthErrorResponse),
        (status = 401, description = "The client did not authenticate", body = OAuthErrorResponse),
    ),
)]
#[tracing::instrument(skip_all, fields(client_id = client.client_id))]
pub async fn introspect(
    State(state): State<AppState>,
    AuthenticatedOAuthClient(client, request): AuthenticatedOAuthClient<TokenQuery>,
) -> Result<Json<TokenInformation>> {
    let claims = match state
        .token_manager
        .verify_token::<OAuthClaims>(&request.token, &state.db)
        .await
    {
        Ok(claims) if claims.client() == client.client_id => claims,
        Ok(claims) => {
            tracing::warn!(
                jti = %claims.jti,
                issued_to = %claims.client(),
                "Client asked about a token that is not for it"
            );
            return Ok(Json(TokenInformation::inactive()));
        }
        Err(_) => return Ok(Json(TokenInformation::inactive())),
    };

    // A person's token is only good while their account is.
    if let Some(account) = claims.account_id().map(AccountId::new) {
        let account = state.db.accounts().get_by_id(account).await?;
        if !account.is_some_and(|account| account.is_active()) {
            return Ok(Json(TokenInformation::inactive()));
        }
    }

    let (parts, claims) = claims.into_parts();

    Ok(Json(TokenInformation {
        active: true,
        token: ClaimInformation {
            scope: claims.scope.clone(),
            client_id: Some(claims.client().to_owned()),
            username: None,
            token_type: None,
            exp: Some(parts.exp),
            iat: Some(parts.iat),
            nbf: parts.nbf,
            sub: Some(claims.sub),
            aud: Some(claims.aud.clone()),
            iss: Some(parts.iss),
            jti: Some(claims.jti.to_string()),
        },
    }))
}

// ============================================================================
// JWKS Endpoint
// ============================================================================

/// JWK (JSON Web Key) response
#[derive(utoipa::ToSchema, Debug, Serialize)]
pub struct JwksResponse {
    /// Array of JWKs
    #[schema(value_type = Vec<Object>)]
    pub keys: Vec<Identified<PublicWebKey>>,
}

/// JSON Web Key Set
///
/// The public keys which verify the tokens Bastion signs: the current key, and the
/// next and previous keys either side of it in the rotation.
#[utoipa::path(
    get,
    path = "/.well-known/jwks.json",
    tag = "discovery",
    responses(
        (status = 200, description = "The keys", body = JwksResponse),
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn jwks(State(state): State<AppState>) -> Result<Json<JwksResponse>> {
    Ok(Json(JwksResponse {
        keys: state.token_manager.get_jwks(),
    }))
}

// ============================================================================
// UserInfo Endpoint
// ============================================================================

/// OpenID Connect UserInfo
///
/// Claims about the person the access token is for. The token needs the `openid`
/// scope, `email` to include the address, and `profile` to include the display
/// name. A POST may carry the token as
/// `access_token` in a form instead of the `Authorization` header.
#[utoipa::path(
    method(get, post),
    path = "/oauth/userinfo",
    tag = "oauth",
    security(("access_token" = ["openid"])),
    responses(
        (status = 200, description = "The claims", body = UserInfo),
        (status = 401, description = "No access token for a person", body = OAuthErrorResponse),
        (status = 403, description = "The token lacks the `openid` scope", body = OAuthErrorResponse),
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn userinfo(
    State(state): State<AppState>,
    AuthenticatedOAuthActor(actor, _): AuthenticatedOAuthActor<()>,
) -> Result<Json<UserInfo>> {
    let Principal::User(account_id) = actor.principal else {
        return Err(Error::unauthorized());
    };
    actor.require_scope(&Scope::OPENID)?;

    // The extractor has checked that the account is active; load it for its claims.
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
        name: profile_name(&actor.scope, &account),
    }))
}

#[cfg(test)]
mod tests {
    use crate::passwords::GenerateSecret as _;
    use jiff::Timestamp;
    use std::time::Duration;

    use super::*;
    use crate::passwords::Password;
    use base64::Engine as _;
    use oath_types::token::TokenKind;
    use sha2::Digest;

    fn public_client() -> OAuthClient {
        OAuthClient::new("pub".into(), "app.example.com".into(), "Public".into())
    }

    async fn confidential_client(secret: &Password) -> OAuthClient {
        OAuthClient::new_confidential(
            "conf".into(),
            "app.example.com".into(),
            "Conf".into(),
            secret,
        )
        .await
        .unwrap()
    }

    fn grant_for(client_id: &str) -> AuthorizationGrant {
        AuthorizationGrant::new(
            "code".to_string().into(),
            AccountId::generate(),
            client_id.into(),
            "https://app.example.com/cb".into(),
            Duration::from_mins(10),
            Timestamp::now(),
        )
    }

    #[tokio::test]
    async fn test_authenticate_public_client() {
        let client = public_client();
        // Public clients need no secret
        assert!(authenticate_client(&client, None).await.is_ok());
        assert!(authenticate_client(&client, Some("anything")).await.is_ok());
    }

    #[tokio::test]
    async fn test_authenticate_confidential_client() {
        let secret = Password::generate();
        let presented = secret.as_ref().to_string();
        let client = confidential_client(&secret).await;
        assert!(authenticate_client(&client, Some(&presented)).await.is_ok());
        assert!(authenticate_client(&client, Some("wrong")).await.is_err());
        assert!(authenticate_client(&client, None).await.is_err());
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

    #[tokio::test]
    async fn test_pkce_optional_for_confidential_without_challenge() {
        let secret = Password::generate();
        let client = confidential_client(&secret).await;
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
        assert_eq!(req.token.revealed(), "abc123");
        assert!(req.token_type_hint.is_none());
    }
}

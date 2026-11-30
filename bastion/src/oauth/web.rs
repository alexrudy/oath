//! OAuth client management web handlers
//! HTML page handlers

use crate::auth::middleware::{AdminUser, AuthenticatedUser};
use crate::csrf::{CsrfHeader, CsrfToken};
use crate::error::{Error, Result};
use crate::models::authorization::OAuthClient;
use crate::models::{TrustedIssuer, TrustedPublisher};
use crate::scope::BastionScopeSet;
use crate::server::AppState;
use crate::views::{
    AuthorizeView, ClaimRule, ClientSecretView, ClientView, ClientsView, EditPublisherView,
    ErrorView, LIFETIME_PARSER, LIFETIME_PRINTER, PublisherFields, RegisterClientView,
    RegisterPublisherView, ScopeInfo,
};
use axum::body::Bytes;
use axum::extract::Query;
use axum::response::{IntoResponse, Response};
use axum::{
    Form, Json,
    extract::{Path, State},
    http::StatusCode,
    response::{Html, Redirect},
};
use jiff::Timestamp;
use oath_types::ScopeSet;
use oath_types::grant::AuthorizationRequest;
use oath_types::token::OAuthErrorCode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;
use uuid::Uuid;

use crate::oauth::flows::GrantParameters;

/// Page for registering a new OAuth Client
pub async fn register_client_page(
    State(state): State<AppState>,
    csrf: CsrfToken,
    user: AdminUser,
) -> Result<Html<String>> {
    state.templates.view(&RegisterClientView {
        error: None,
        csrf: csrf.generate(),
        user: &user,
    })
}

/// Page for listing OAuth clients
pub async fn clients_page(
    State(state): State<AppState>,
    csrf: CsrfToken,
    user: AdminUser,
) -> Result<Html<String>> {
    let clients = state.db.clients().list().await?;

    state.templates.view(&ClientsView {
        clients,
        user: &user,
        page: "clients",
        csrf: csrf.generate(),
    })
}

/// HTMX handler to revoke OAuth clients
#[tracing::instrument(skip(state, _user, _hdr))]
pub async fn hx_revoke_client(
    State(state): State<AppState>,
    _hdr: CsrfHeader,
    _user: AdminUser,
    Path(client_id): Path<String>,
) -> Result<StatusCode> {
    if !state
        .oauth_manager
        .delete_client(&state.db, &client_id)
        .await?
    {
        return Ok(StatusCode::NOT_FOUND);
    }

    // Return OK to indicate success and that htmx should delete the row
    Ok(StatusCode::OK)
}

// ============================================================================
// Register Client Endpoints
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct RegisterClientRequest {
    client_id: String,
    domain: String,
    name: String,
    #[serde(default)]
    confidential: bool,
    #[serde(default)]
    csrf: Option<String>,
}

/// Response returned after registering a client (the secret is shown only once).
#[derive(Debug, Serialize)]
pub struct RegisterClientResponse {
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
}

/// Register an OAuth client (administrators only).
///
/// A client is an identity: users authorize it, publishers mint tokens for it, and
/// it authenticates with its secret. So only an administrator registers one, and an
/// id that is taken is refused, never replaced.
#[tracing::instrument(skip(state, req))]
pub async fn register_client(
    State(state): State<AppState>,
    user: AdminUser,
    Json(req): Json<RegisterClientRequest>,
) -> Result<(StatusCode, Json<RegisterClientResponse>)> {
    tracing::info!(account_id = %user.id(),
    client_id = %req.client_id,
    "Registering client {}", req.client_id);
    let secret = state
        .oauth_manager
        .register_client(
            &state.db,
            &req.client_id,
            &req.domain,
            &req.name,
            req.confidential,
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(RegisterClientResponse {
            client_id: req.client_id,
            client_secret: secret.map(|s| s.as_ref().to_string()),
        }),
    ))
}

pub async fn register_client_form(
    State(state): State<AppState>,
    user: AdminUser,
    csrf: CsrfToken,
    Form(req): Form<RegisterClientRequest>,
) -> Result<Response> {
    if let Some(token) = &req.csrf {
        csrf.verify(token)?;
    }

    tracing::info!(account_id = %user.id(),
    client_id = %req.client_id,
    "Registering client {}", req.client_id);
    let secret = state
        .oauth_manager
        .register_client(
            &state.db,
            &req.client_id,
            &req.domain,
            &req.name,
            req.confidential,
        )
        .await?;

    match secret {
        // Confidential client: show the generated secret once.
        Some(secret) => {
            let html = state.templates.view(&ClientSecretView {
                client_id: &req.client_id,
                client_secret: secret.as_ref(),
                user: &user,
            })?;
            Ok(html.into_response())
        }
        None => Ok(Redirect::to("/clients").into_response()),
    }
}

// ============================================================================
// View Client Endpoints
// ============================================================================

pub async fn client_page(
    State(state): State<AppState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path(id): Path<String>,
) -> Result<Response> {
    let client = match client_or_not_found(&state, &user, &id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };

    let publishers = state.db.trusted_publishers().for_client(&id).await?;

    let view = state.templates.view(&ClientView {
        client: &client,
        publishers,
        user: &user,
        page: "client",
        csrf: csrf.generate(),
    })?;

    Ok(view.into_response())
}

// ============================================================================
// Trusted Publisher Endpoints
// ============================================================================

/// The longest lifetime, in minutes, a trusted publisher's tokens may have.
const MAX_PUBLISHER_LIFETIME: Duration = Duration::from_hours(24);

/// The lifetime, in minutes, a new publisher's form starts with.
const DEFAULT_PUBLISHER_LIFETIME: Duration = Duration::from_mins(15);

fn missing_value(key: &str) -> Error {
    Error::invalid_request(format!("Missing {key}"))
}

#[derive(Debug, Clone)]
pub struct EditPublisherForm {
    pub issuer: String,

    /// Claims the OIDC token must carry
    pub claims: Vec<ClaimRule>,

    /// Space separated scopes the minted token carries.
    pub scope: Vec<String>,

    /// Lifetime of the minted token.
    pub lifetime: String,

    pub csrf: String,
}

impl EditPublisherForm {
    fn fields(&self) -> PublisherFields {
        PublisherFields {
            issuer: self.issuer.clone(),
            claims: self.claims.clone(),
            scope: self.scope.clone(),
            lifetime: self.lifetime.clone(),
        }
    }

    /// Parse a form from a query string.
    fn parse(source: &[u8]) -> Result<Self> {
        let mut parts = form_urlencoded::parse(source).into_owned();

        let mut issuer = None;
        let mut claims = Vec::new();
        let mut scope = Vec::new();
        let mut lifetime = None;
        let mut csrf = None;

        fn ensure_key(key: &str, part: Option<(String, String)>) -> Result<String> {
            match part {
                Some((k, v)) if k == key => Ok(v),
                _ => Err(missing_value(key)),
            }
        }

        while let Some((key, value)) = parts.next() {
            match key.as_ref() {
                "issuer" => issuer = Some(value),
                "claim-key" => {
                    let claim_key = value;
                    let claim_value = ensure_key("claim-value", parts.next())?;
                    claims.push(ClaimRule::new(claim_key, claim_value));
                }
                "scope" => scope.push(value),
                "lifetime" => lifetime = Some(value),
                "csrf" => csrf = Some(value),
                _ => {}
            }
        }

        Ok(Self {
            issuer: issuer.ok_or_else(|| missing_value("issuer"))?,
            claims,
            scope,
            lifetime: lifetime.ok_or_else(|| missing_value("lifetime"))?,
            csrf: csrf.ok_or_else(|| missing_value("csrf"))?,
        })
    }

    /// Check the form against the configured issuers, returning a message fit
    /// for the user when it is not acceptable.
    fn process(&self, state: &AppState) -> Result<PublisherValues, String> {
        let issuer: TrustedIssuer = self
            .issuer
            .parse()
            .map_err(|_| format!("Unknown issuer {:?}", self.issuer))?;
        let issuer_config = state
            .config
            .trusted
            .issuers
            .get(&issuer)
            .ok_or_else(|| format!("The issuer {issuer} is not enabled on this server"))?;

        let mut claims = BTreeMap::new();
        for claim in &self.claims {
            let (name, value) = (claim.key.trim(), claim.value.trim());
            if name.is_empty() || value.is_empty() {
                return Err(format!("Claim {name}={value} must have a name and a value"));
            }
            if claims.insert(name.to_owned(), value.to_owned()).is_some() {
                return Err(format!("The claim {name} is given more than once"));
            }
        }

        if claims.is_empty() && issuer_config.claims.is_empty() {
            return Err(
                "At least one claim is required, or any token from the issuer \
                        would be trusted"
                    .into(),
            );
        }

        let mut scopes = ScopeSet::default();
        for scope in &self.scope {
            scopes.push(
                scope
                    .parse()
                    .map_err(|error| format!("Invalid scope: {error}"))?,
            );
        }

        if let Some(reserved) = scopes.reserved() {
            return Err(format!("Reserved scope {reserved} is not allowed").into());
        }

        let lifetime = LIFETIME_PARSER
            .parse_unsigned_duration(&self.lifetime)
            .map_err(|error| format!("Invalid lifetime: {error}"))?;

        if lifetime > MAX_PUBLISHER_LIFETIME {
            return Err(format!(
                "Lifetime must be less than or equal to {}",
                LIFETIME_PRINTER.unsigned_duration_to_string(&MAX_PUBLISHER_LIFETIME)
            ));
        }

        Ok(PublisherValues {
            issuer,
            claims,
            scopes,
            lifetime,
        })
    }
}

#[derive(Debug, Clone)]
pub struct PublisherValues {
    /// The OIDC service that issued the token.
    pub issuer: TrustedIssuer,

    /// The claims that must be found in the OIDC token for it to be this
    /// publisher's.
    pub claims: BTreeMap<String, String>,

    /// The scopes of the trusted token that will be minted. Bastion does not
    /// interpret them: they are the vocabulary of the client that consumes the
    /// token. See [`crate::db::scope`].
    pub scopes: ScopeSet,

    /// The lifetime of the trusted token
    /// that will be minted.
    pub lifetime: Duration,
}

/// The issuers a publisher may trust: those this server is configured for.
fn enabled_issuers(state: &AppState) -> Vec<String> {
    let mut issuers: Vec<String> = state
        .config
        .trusted
        .issuers
        .keys()
        .map(|issuer| issuer.to_string())
        .collect();
    issuers.sort();
    issuers
}

/// A client that is not found, as an HTML page.
fn client_not_found(state: &AppState, user: &AdminUser, description: String) -> Result<Response> {
    let html = state.templates.view(&ErrorView {
        error: "Client Not Found".into(),
        error_description: Some(description.into()),
        user: Some(&user.user),
    })?;
    Ok((StatusCode::NOT_FOUND, html).into_response())
}

/// A publisher that is not found, as an HTML page.
fn publisher_not_found(state: &AppState, user: &AdminUser) -> Result<Response> {
    let html = state.templates.view(&ErrorView {
        error: "Publisher Not Found".into(),
        error_description: Some("No such trusted publisher for this client.".into()),
        user: Some(&user.user),
    })?;
    Ok((StatusCode::NOT_FOUND, html).into_response())
}

/// Look up a client, or the 404 page to send instead.
async fn client_or_not_found(
    state: &AppState,
    user: &AdminUser,
    client_id: &str,
) -> Result<std::result::Result<OAuthClient, Response>> {
    match state.oauth_manager.client(&state.db, client_id).await {
        Ok(client) => Ok(Ok(client)),
        Err(Error::OAuth(error)) if matches!(error.kind(), OAuthErrorCode::InvalidClient) => {
            tracing::debug!("Invalid client: {:?}", error.kind());
            Ok(Err(client_not_found(state, user, error.to_string())?))
        }
        Err(error) => Err(error),
    }
}

/// Look up a publisher which belongs to `client_id`.
async fn publisher_of_client(
    state: &AppState,
    client_id: &str,
    publisher_id: &str,
) -> Result<Option<TrustedPublisher>> {
    let Ok(id) = publisher_id.parse::<Uuid>() else {
        return Ok(None);
    };
    Ok(state
        .db
        .trusted_publishers()
        .get(id)
        .await?
        .filter(|publisher| publisher.client_id == client_id))
}

/// Page for registering a trusted publisher for a client
pub async fn register_publisher(
    State(state): State<AppState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path(client_id): Path<String>,
) -> Result<Response> {
    let client = match client_or_not_found(&state, &user, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };

    let issuers = enabled_issuers(&state);
    let html = state.templates.view(&RegisterPublisherView {
        client: &client,
        fields: PublisherFields {
            issuer: issuers.first().cloned().unwrap_or_default(),
            lifetime: LIFETIME_PRINTER.unsigned_duration_to_string(&DEFAULT_PUBLISHER_LIFETIME),
            ..Default::default()
        },
        issuers,
        error: None,
        csrf: csrf.generate(),
        user: &user,
        page: "client",
    })?;

    Ok(html.into_response())
}

pub async fn register_publisher_form(
    State(state): State<AppState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path(client_id): Path<String>,
    form: Bytes,
) -> Result<Response> {
    let client = match client_or_not_found(&state, &user, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };

    let form = match EditPublisherForm::parse(&form) {
        Ok(form) => form,
        Err(bad_request) => return Ok(bad_request.into_response()),
    };

    csrf.verify(&form.csrf)?;

    let PublisherValues {
        issuer,
        claims,
        scopes,
        lifetime,
    } = match form.process(&state) {
        Ok(parsed) => parsed,
        Err(message) => {
            let html = state.templates.view(&RegisterPublisherView {
                client: &client,
                fields: form.fields(),
                issuers: enabled_issuers(&state),
                error: Some(message.into()),
                csrf: csrf.generate(),
                user: &user,
                page: "client",
            })?;
            return Ok((StatusCode::BAD_REQUEST, html).into_response());
        }
    };

    let publisher = TrustedPublisher {
        id: Uuid::now_v7(),
        issuer,
        client_id: client.client_id.clone(),
        claims,
        scopes,
        lifetime,
        created_at: Timestamp::now(),
    };
    tracing::info!(account_id = %user.id(), client_id = %client.client_id,
        publisher = %publisher.id, "Registering trusted publisher");
    state.db.trusted_publishers().store(&publisher).await?;

    Ok(Redirect::to(&format!("/clients/{}/", client.client_id)).into_response())
}

/// Page for editing a trusted publisher
pub async fn edit_publisher(
    State(state): State<AppState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path((client_id, publisher_id)): Path<(String, String)>,
) -> Result<Response> {
    let client = match client_or_not_found(&state, &user, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };
    let Some(publisher) = publisher_of_client(&state, &client_id, &publisher_id).await? else {
        return publisher_not_found(&state, &user);
    };

    let html = state.templates.view(&EditPublisherView {
        client: &client,
        fields: PublisherFields::from(&publisher),
        publisher: &publisher,
        issuers: enabled_issuers(&state),
        error: None,
        user: &user,
        csrf: csrf.generate(),
        page: "client",
    })?;

    Ok(html.into_response())
}

pub async fn edit_publisher_form(
    State(state): State<AppState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path((client_id, publisher_id)): Path<(String, String)>,
    form: Bytes,
) -> Result<Response> {
    let client = match client_or_not_found(&state, &user, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };

    let form = match EditPublisherForm::parse(&form) {
        Ok(form) => form,
        Err(bad_request) => return Ok(bad_request.into_response()),
    };

    csrf.verify(&form.csrf)?;

    let Some(publisher) = publisher_of_client(&state, &client_id, &publisher_id).await? else {
        return publisher_not_found(&state, &user);
    };

    let PublisherValues {
        issuer,
        claims,
        scopes,
        lifetime,
    } = match form.process(&state) {
        Ok(parsed) => parsed,
        Err(message) => {
            let html = state.templates.view(&EditPublisherView {
                client: &client,
                fields: form.fields(),
                publisher: &publisher,
                issuers: enabled_issuers(&state),
                error: Some(message.into()),
                user: &user,
                csrf: csrf.generate(),
                page: "client",
            })?;
            return Ok((StatusCode::BAD_REQUEST, html).into_response());
        }
    };

    let updated = TrustedPublisher {
        issuer,
        claims,
        scopes,
        lifetime,
        ..publisher
    };
    tracing::info!(account_id = %user.id(), client_id = %client_id,
        publisher = %updated.id, "Updating trusted publisher");
    state.db.trusted_publishers().store(&updated).await?;

    Ok(Redirect::to(&format!("/clients/{client_id}/")).into_response())
}

/// HTMX handler to delete a trusted publisher
#[tracing::instrument(skip(state, user, _hdr))]
pub async fn hx_delete_publisher(
    State(state): State<AppState>,
    _hdr: CsrfHeader,
    user: AdminUser,
    Path((client_id, publisher_id)): Path<(String, String)>,
) -> Result<StatusCode> {
    let Some(publisher) = publisher_of_client(&state, &client_id, &publisher_id).await? else {
        return Ok(StatusCode::NOT_FOUND);
    };

    tracing::info!(account_id = %user.id(), client_id = %client_id,
        publisher = %publisher.id, "Deleting trusted publisher");
    state.db.trusted_publishers().delete(publisher.id).await?;

    // Return OK to indicate success and that htmx should delete the row
    Ok(StatusCode::OK)
}

/// Authorization page (OAuth2 consent)
pub async fn authorize_page(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    csrf: CsrfToken,
    Query(params): Query<AuthorizationRequest>,
) -> Result<Response> {
    // Validate the request
    if let Err(e) = params.validate() {
        tracing::debug!(error = %e, "Invalid authorization request");
        let html = state.templates.view(&ErrorView {
            error: "Invalid Request".into(),
            error_description: Some(e.into()),
            user: Some(&user),
        })?;
        return Ok((StatusCode::BAD_REQUEST, html).into_response());
    }

    // An unknown client or unregistered redirect URI is shown here, never redirected to.
    if let Err(error) = state
        .oauth_manager
        .validate_redirect(&state.db, &params.client_id, &params.redirect_uri)
        .await
    {
        tracing::debug!(%error, client_id = %params.client_id, "Refused authorization request");
        let html = state.templates.view(&ErrorView {
            error: "Invalid Request".into(),
            error_description: Some(error.public_description()),
            user: Some(&user),
        })?;
        return Ok((StatusCode::BAD_REQUEST, html).into_response());
    }

    if let Some(reserved) = params.scope.as_ref().and_then(|s| s.reserved()) {
        let html = state.templates.view(&ErrorView {
            error: "Invalid Request".into(),
            error_description: Some(format!("reserved scope requested: {}", reserved).into()),
            user: Some(&user),
        })?;
        return Ok((StatusCode::BAD_REQUEST, html).into_response());
    }

    // Check if already authorized
    let is_authorized = state
        .oauth_manager
        .is_client_authorized(&state.db, user.id, &params.client_id)
        .await
        .inspect_err(|err| tracing::debug!(error = %err, "Failed to check client authorization"))?;

    if is_authorized {
        // Skip consent if already authorized
        tracing::trace!("Client is already authorized, skipping consent");

        let code = state
            .oauth_manager
            .create_authorization_code(
                &state.db,
                user.id,
                params.client_id.clone(),
                params
                    .redirect_uri
                    .parse()
                    .map_err(|_| Error::invalid_request("redirect uri is not a uri"))?,
                GrantParameters {
                    scope: params.scope.clone(),
                    nonce: params.nonce.clone(),
                    code_challenge: params.code_challenge.clone(),
                    code_challenge_method: params.code_challenge_method.clone(),
                },
            )
            .await?;

        let redirect_url = params.build_response_url(&code);
        return Ok(Redirect::to(&redirect_url).into_response());
    }

    // Show authorization page
    let html = state.templates.view(&AuthorizeView {
        user: &user,
        client_id: &params.client_id,
        redirect_uri: &params.redirect_uri,
        state: params.state.as_deref(),
        scope: params.scope.as_ref(),
        scopes: params
            .scope
            .as_ref()
            .map(|scope| scope.iter().map(ScopeInfo::new).collect())
            .unwrap_or_default(),
        nonce: params.nonce.as_deref(),
        code_challenge: params.code_challenge.as_deref(),
        code_challenge_method: params.code_challenge_method.as_deref(),
        csrf: csrf.generate(),
    })?;

    Ok(html.into_response())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthorizeAction {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizeForm {
    client_id: String,
    redirect_uri: String,
    state: Option<String>,
    #[serde(default)]
    scope: Option<ScopeSet>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
    action: AuthorizeAction,
    csrf: String,
}

impl From<AuthorizeForm> for AuthorizationRequest {
    fn from(form: AuthorizeForm) -> Self {
        Self {
            client_id: form.client_id,
            redirect_uri: form.redirect_uri,
            state: form.state,
            response_type: "code".to_string(),
            scope: form.scope,
            nonce: form.nonce,
            code_challenge: form.code_challenge,
            code_challenge_method: form.code_challenge_method,
        }
    }
}

pub async fn authorize_post(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    csrf: CsrfToken,
    Form(authorize): Form<AuthorizeForm>,
) -> Result<Response> {
    // Both answers redirect to the client, so check it first.
    state
        .oauth_manager
        .validate_redirect(&state.db, &authorize.client_id, &authorize.redirect_uri)
        .await?;

    if authorize.action == AuthorizeAction::Allow {
        csrf.verify(&authorize.csrf)?;

        match state
            .oauth_manager
            .authorize_client(
                &state.db,
                user.id,
                authorize.client_id.clone(),
                &authorize.scope.clone().unwrap_or_default(),
            )
            .await
        {
            Ok(_) => {
                let code = state
                    .oauth_manager
                    .create_authorization_code(
                        &state.db,
                        user.id,
                        authorize.client_id.clone(),
                        authorize
                            .redirect_uri
                            .parse()
                            .map_err(|_| Error::invalid_request("redirect uri is not a uri"))?,
                        GrantParameters {
                            scope: authorize.scope.clone(),
                            nonce: authorize.nonce.clone(),
                            code_challenge: authorize.code_challenge.clone(),
                            code_challenge_method: authorize.code_challenge_method.clone(),
                        },
                    )
                    .await?;

                let redirect_url = AuthorizationRequest::from(authorize).build_response_url(&code);
                Ok(Redirect::to(&redirect_url).into_response())
            }
            Err(error) => {
                let error_url = AuthorizationRequest::from(authorize)
                    .build_error_url(&error.oauth_error_code(), Some(&error.user_description()));
                Ok(Redirect::to(&error_url).into_response())
            }
        }
    } else {
        // RFC 6749 section 4.1.2.1: tell the client the user said no.
        let error_url = AuthorizationRequest::from(authorize).build_error_url(
            &OAuthErrorCode::AccessDenied,
            Some("The user denied the request"),
        );
        Ok(Redirect::to(&error_url).into_response())
    }
}

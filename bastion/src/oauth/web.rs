//! HTML page and HTMX handlers for the consent page and OAuth client management
use crate::models::AuditAction;
use bastion_api::RegisterClientRequest;
use secret::Secret;
use std::borrow::Cow;

use axum::Form;
use axum::body::Bytes;
use axum::extract::{FromRef, OriginalUri, Path, Query, RawForm, State};
use axum::response::{Html, Redirect};
use axum::response::{IntoResponse, Response};
use axum_extra::extract::PrivateCookieJar;
use axum_extra::extract::cookie::Key;
use http::StatusCode;

use oath_types::grant::AuthorizationRequest;
use oath_types::token::OAuthErrorCode;
use oath_types::{Scope, ScopeSet};
use serde::{Deserialize, Serialize};

use crate::auth::middleware::{AdminUser, AuthenticatedUser};
use crate::clients::ClientScopes;
use crate::csrf::{CsrfHeader, CsrfToken};
use crate::error::{CommonError, Error, Result};
use crate::models::OAuthClient;
use crate::models::device::display_user_code;
use crate::oauth::flows::{DeviceAnswerError, DeviceLookup, GrantParameters};
use crate::oauth::pages::{client_not_found, client_or_not_found, missing_value};
use crate::oauth::people::PeopleState;
use crate::oauth::prompt::{
    Freshness, Prompt, request_sign_in, sign_in_answered, sign_in_requested,
};
use crate::oauth::publishing::PublishingState;
use crate::scope::{BastionScope as _, BastionScopeSet};
use crate::server::{AppState, login_location};
use crate::views::clients::{
    ClientFields, ClientSecretView, ClientView, ClientsView, RegisterClientView,
};
use crate::views::consent::{
    AuthorizeView, DeviceDoneView, DeviceRequestInfo, DeviceView, ScopeInfo,
};
use crate::views::general::ErrorView;
use crate::views::publishers::PublisherRow;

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
#[tracing::instrument(skip_all, fields(client_id = %client_id))]
pub async fn hx_revoke_client(
    State(state): State<AppState>,
    _hdr: CsrfHeader,
    user: AdminUser,
    Path(client_id): Path<String>,
) -> Result<StatusCode> {
    if !state.clients.delete_client(&client_id).await? {
        return Ok(StatusCode::NOT_FOUND);
    }

    state
        .audit(
            &user.caller(),
            AuditAction::ClientDelete,
            format!("client {client_id}"),
            None,
        )
        .await;

    // Return OK to indicate success and that htmx should delete the row
    Ok(StatusCode::OK)
}

// ============================================================================
// Register Client Endpoints
// ============================================================================

/// The client registration form: a [`RegisterClientRequest`] and the CSRF token.
///
/// It is read from the raw body, as the publisher form is, because `domain` repeats: one
/// input for each redirect domain.
#[derive(Debug)]
pub struct RegisterClientForm {
    client_id: String,
    domains: Vec<String>,
    name: String,
    confidential: bool,
    device: bool,
    service_scopes: ScopeSet,
    resources: Vec<String>,
    csrf: String,
}

impl RegisterClientForm {
    fn parse(source: &[u8]) -> Result<Self> {
        let mut client_id = None;
        let mut domains = Vec::new();
        let mut name = None;
        let mut confidential = false;
        let mut device = false;
        let mut service_scopes = Vec::new();
        let mut resources = Vec::new();
        let mut csrf = None;

        for (key, value) in form_urlencoded::parse(source).into_owned() {
            match key.as_str() {
                "client_id" => client_id = Some(value),
                "resource" => resources.push(value.trim().to_string()),
                "domain" => domains.push(value.trim().to_string()),
                "name" => name = Some(value),
                "confidential" => {
                    confidential = value.parse().map_err(|_| {
                        Error::invalid_request("confidential must be true or false")
                    })?;
                }
                // A checkbox sends `on` when checked and nothing when not.
                "device" => device = matches!(value.as_str(), "on" | "true"),
                "service_scope" => service_scopes.push(value),
                "csrf" => csrf = Some(value),
                _ => {}
            }
        }
        // A row left blank is dropped, not refused.
        domains.retain(|domain| !domain.is_empty());
        resources.retain(|resource| !resource.is_empty());

        Ok(Self {
            client_id: client_id.ok_or_else(|| missing_value("client_id"))?,
            domains,
            name: name.ok_or_else(|| missing_value("name"))?,
            confidential,
            device,
            service_scopes: parse_scopes(&service_scopes)?,
            resources,
            csrf: csrf.ok_or_else(|| missing_value("csrf"))?,
        })
    }
}

/// Scopes, one to an input. An input left blank is skipped.
fn parse_scopes(values: &[String]) -> Result<ScopeSet> {
    let mut scopes = ScopeSet::default();
    for scope in values
        .iter()
        .map(|scope| scope.trim())
        .filter(|s| !s.is_empty())
    {
        scopes.push(
            scope
                .parse()
                .map_err(|error| Error::invalid_request(format!("Invalid scope: {error}")))?,
        );
    }
    Ok(scopes)
}

impl From<RegisterClientForm> for RegisterClientRequest {
    fn from(form: RegisterClientForm) -> Self {
        Self {
            client_id: form.client_id,
            domains: form.domains,
            redirect_uris: Vec::new(),
            name: form.name,
            confidential: form.confidential,
            service_scopes: form.service_scopes,
            resources: form.resources,
            capabilities: if form.device {
                [Scope::BASTION_DEVICE].into_iter().collect()
            } else {
                Default::default()
            },
        }
    }
}

pub async fn register_client_form(
    State(state): State<AppState>,
    user: AdminUser,
    csrf: CsrfToken,
    form: Bytes,
) -> Result<Response> {
    let form = RegisterClientForm::parse(&form)?;
    csrf.verify(&form.csrf)?;
    let req = RegisterClientRequest::from(form);

    tracing::info!(account_id = %user.id(),
    client_id = %req.client_id,
    "Registering client {}", req.client_id);
    let secret = state
        .clients
        .register_service_client(
            &req.client_id,
            &req.domains,
            &req.name,
            req.confidential,
            ClientScopes {
                service: req.service_scopes,
                capabilities: req.capabilities,
                resources: req.resources,
                ..Default::default()
            },
        )
        .await?;

    state
        .audit(
            &user.caller(),
            AuditAction::ClientRegister,
            format!("client {}", req.client_id),
            None,
        )
        .await;

    match secret {
        // Confidential client: show the generated secret once.
        Some(secret) => {
            let html = state.templates.view(&ClientSecretView {
                client_id: &req.client_id,
                client_secret: secret.as_ref(),
                label: "Client Secret",
                heading: "Client Registered",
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
    Path(client_id): Path<String>,
) -> Result<Response> {
    // Read the stored client: a form filled from a stale cache would write it back.
    let Some(client) = state.db.clients().get(&client_id).await? else {
        return client_not_found(&state.templates, &user, "No such client.".into());
    };
    let fields = ClientFields::from(&client);
    render_client(&state, &user, &csrf, &client, fields, None).await
}

/// The client page: its settings as `fields` has them, and its publishers.
async fn render_client(
    state: &AppState,
    user: &AdminUser,
    csrf: &CsrfToken,
    client: &OAuthClient,
    fields: ClientFields,
    error: Option<Cow<'static, str>>,
) -> Result<Response> {
    let publishers = state
        .db
        .trusted_publishers()
        .for_client(&client.client_id)
        .await?;
    let publishers = publishers
        .into_iter()
        .map(|publisher| PublisherRow {
            over_ceiling: client
                .publisher_ceiling
                .as_ref()
                .and_then(|ceiling| publisher.over_ceiling(ceiling)),
            publisher,
        })
        .collect();
    let schema = state.db.grant_schemas().get(&client.client_id).await?;
    let accounts =
        super::account_access_web::rows_for_client(&PeopleState::from_ref(state), client).await?;
    let client_grants =
        super::client_grants_web::rows_for_client(&PublishingState::from_ref(state), client)
            .await?;
    let status = if error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };

    let html = state.templates.view(&ClientView {
        client,
        fields,
        error,
        publishers,
        ceiling: client.publisher_ceiling.clone(),
        schema,
        accounts,
        client_grants,
        user,
        page: "client",
        csrf: csrf.generate(),
    })?;

    Ok((status, html).into_response())
}

// ============================================================================
// Change Client Endpoints
// ============================================================================

/// A form which carries nothing but its CSRF token.
#[derive(Debug, Deserialize)]
pub struct ConfirmForm {
    csrf: String,
}

/// Replace a confidential client's secret, and show the new one once.
#[tracing::instrument(skip_all, fields(client_id = %client_id))]
pub async fn rotate_secret_form(
    State(state): State<AppState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path(client_id): Path<String>,
    Form(form): Form<ConfirmForm>,
) -> Result<Response> {
    csrf.verify(&form.csrf)?;

    if let Err(response) =
        client_or_not_found(&state.clients, &state.templates, &user, &client_id).await?
    {
        return Ok(response);
    }

    tracing::info!(account_id = %user.id(), %client_id, "Rotating client secret");
    let Some(secret) = state.clients.rotate_secret(&client_id).await? else {
        return Err(Error::invalid_request("a public client has no secret"));
    };

    state
        .audit(
            &user.caller(),
            AuditAction::ClientSecretRotate,
            format!("client {client_id}"),
            None,
        )
        .await;

    let html = state.templates.view(&ClientSecretView {
        client_id: &client_id,
        client_secret: secret.as_ref(),
        label: "Client Secret",
        heading: "Secret Rotated",
        user: &user,
    })?;
    Ok(html.into_response())
}

/// Make or rotate a public client's service secret, and show it once.
#[tracing::instrument(skip_all, fields(client_id = %client_id))]
pub async fn service_secret_form(
    State(state): State<AppState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path(client_id): Path<String>,
    Form(form): Form<ConfirmForm>,
) -> Result<Response> {
    csrf.verify(&form.csrf)?;

    if let Err(response) =
        client_or_not_found(&state.clients, &state.templates, &user, &client_id).await?
    {
        return Ok(response);
    }

    tracing::info!(account_id = %user.id(), %client_id, "Setting service secret");
    let Some(secret) = state.clients.set_service_secret(&client_id).await? else {
        return Err(Error::invalid_request("there is no such client"));
    };

    state
        .audit(
            &user.caller(),
            AuditAction::ServiceSecretSet,
            format!("client {client_id}"),
            None,
        )
        .await;

    let html = state.templates.view(&ClientSecretView {
        client_id: &client_id,
        client_secret: secret.as_ref(),
        label: "Service Secret",
        heading: "Service Secret",
        user: &user,
    })?;
    Ok(html.into_response())
}

/// Take away a public client's service secret.
#[tracing::instrument(skip_all, fields(client_id = %client_id))]
pub async fn delete_service_secret_form(
    State(state): State<AppState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path(client_id): Path<String>,
    Form(form): Form<ConfirmForm>,
) -> Result<Response> {
    csrf.verify(&form.csrf)?;

    if let Err(response) =
        client_or_not_found(&state.clients, &state.templates, &user, &client_id).await?
    {
        return Ok(response);
    }

    tracing::info!(account_id = %user.id(), %client_id, "Removing service secret");
    if state.clients.remove_service_secret(&client_id).await? {
        state
            .audit(
                &user.caller(),
                AuditAction::ServiceSecretDelete,
                format!("client {client_id}"),
                None,
            )
            .await;
    }
    Ok(Redirect::to(&format!("/clients/{client_id}/")).into_response())
}

/// The settings form of the client page. Read from the raw body because `domain` repeats.
#[derive(Debug)]
struct ClientSettingsForm {
    fields: ClientFields,
    csrf: String,
}

impl ClientSettingsForm {
    fn parse(source: &[u8]) -> Result<Self> {
        let mut name = None;
        let mut domains = Vec::new();
        let mut redirect_uris = Vec::new();
        let mut service_scopes = Vec::new();
        let mut resources = Vec::new();
        let mut device = false;
        let mut csrf = None;

        for (key, value) in form_urlencoded::parse(source).into_owned() {
            match key.as_str() {
                "name" => name = Some(value),
                "resource" => resources.push(value.trim().to_string()),
                "domain" => domains.push(value.trim().to_string()),
                "redirect_uri" => redirect_uris.push(value.trim().to_string()),
                "service_scope" => service_scopes.push(value),
                // A checkbox sends `on` when checked and nothing when not.
                "device" => device = matches!(value.as_str(), "on" | "true"),
                "csrf" => csrf = Some(value),
                _ => {}
            }
        }
        domains.retain(|domain| !domain.is_empty());
        redirect_uris.retain(|uri| !uri.is_empty());
        resources.retain(|resource| !resource.is_empty());

        Ok(Self {
            fields: ClientFields {
                name: name.ok_or_else(|| missing_value("name"))?,
                domains,
                redirect_uris,
                service_scopes,
                resources,
                device,
            },
            csrf: csrf.ok_or_else(|| missing_value("csrf"))?,
        })
    }
}

/// Save the settings form of the client page.
#[tracing::instrument(skip_all, fields(client_id = %client_id))]
pub async fn client_form(
    State(state): State<AppState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path(client_id): Path<String>,
    form: Bytes,
) -> Result<Response> {
    let form = ClientSettingsForm::parse(&form)?;
    csrf.verify(&form.csrf)?;
    let Some(client) = state.db.clients().get(&client_id).await? else {
        return client_not_found(&state.templates, &user, "No such client.".into());
    };

    tracing::info!(account_id = %user.id(), %client_id, device = form.fields.device,
        "Editing client");
    let outcome = match parse_scopes(&form.fields.service_scopes) {
        Ok(scopes) => {
            state
                .clients
                .update_client(
                    &client_id,
                    &form.fields.domains,
                    &form.fields.redirect_uris,
                    &form.fields.name,
                    scopes,
                    &form.fields.resources,
                )
                .await
        }
        Err(error) => Err(error),
    };

    match outcome {
        Ok(true) => {}
        Ok(false) => return client_not_found(&state.templates, &user, "No such client.".into()),
        // What the administrator typed was refused: show it back with the reason.
        Err(error @ Error::Common(CommonError::InvalidRequest(_))) => {
            let reason = error.public_description();
            return render_client(&state, &user, &csrf, &client, form.fields, Some(reason)).await;
        }
        Err(error) => return Err(error),
    }
    // Only after the rest was accepted, so a refused form changes nothing.
    state
        .clients
        .set_device_flow(&client_id, form.fields.device)
        .await?;
    state
        .audit(
            &user.caller(),
            AuditAction::ClientUpdate,
            format!("client {client_id}"),
            None,
        )
        .await;

    Ok(Redirect::to(&format!("/clients/{client_id}/?saved=1")).into_response())
}

/// Authorization page (OAuth2 consent)
pub async fn authorize_page(
    State(state): State<AppState>,
    user: Option<AuthenticatedUser>,
    csrf: CsrfToken,
    jar: PrivateCookieJar<Key>,
    OriginalUri(uri): OriginalUri,
) -> Result<Response> {
    // The resource may repeat (RFC 8707), which a struct cannot read.
    let query = crate::oauth::resource::read_query::<AuthorizationRequest>(uri.query());

    // As for any page, a signed-out visitor signs in before anything else. A request which has
    // something to say about that is read first.
    let about_sign_in = query
        .as_ref()
        .is_ok_and(|(params, _)| params.prompt.is_some() || params.max_age.is_some());
    if user.is_none() && !about_sign_in {
        return Err(Error::unauthorized());
    }

    let Ok((params, resources)) = query else {
        let html = state.templates.view(&ErrorView {
            error: "Invalid Request".into(),
            error_description: Some("The request could not be read".into()),
            user: user.as_ref(),
        })?;
        return Ok((StatusCode::BAD_REQUEST, html).into_response());
    };

    // Validate the request
    if let Err(e) = params.validate() {
        tracing::debug!(error = %e, "Invalid authorization request");
        let html = state.templates.view(&ErrorView {
            error: "Invalid Request".into(),
            error_description: Some(e.into()),
            user: user.as_ref(),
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
            user: user.as_ref(),
        })?;
        return Ok((StatusCode::BAD_REQUEST, html).into_response());
    }

    let prompt = match Prompt::parse(params.prompt.as_deref()) {
        Ok(prompt) => prompt,
        Err(problem) => {
            tracing::debug!(problem, client_id = %params.client_id, "Refused prompt");
            let error_url = params.build_error_url(&OAuthErrorCode::InvalidRequest, Some(problem));
            return Ok(Redirect::to(&error_url).into_response());
        }
    };

    // Whoever is asked must have signed in, and lately enough for the client.
    let freshness = Freshness {
        login: prompt.login,
        max_age: params.max_age,
    };
    let now = state.db.clock().now();
    let target = uri.path_and_query().map_or("", |target| target.as_str());
    let asked_at = sign_in_requested(&jar, target, now);
    let Some(user) = user.filter(|user| freshness.is_met(user, asked_at, now)) else {
        if prompt.none {
            let error_url = params.build_error_url(&OAuthErrorCode::LoginRequired, None);
            return Ok(Redirect::to(&error_url).into_response());
        }
        let jar = if freshness.is_required() {
            request_sign_in(jar, target, now, state.access.secure_cookies)
        } else {
            jar
        };
        return Ok((jar, Redirect::to(&login_location(&uri))).into_response());
    };

    if let Some(reserved) = params.scope.as_ref().and_then(|s| s.reserved()) {
        tracing::debug!(reserved = %reserved, "Invalid authorization request scopes");
        let error_url = params.build_error_url(&OAuthErrorCode::InvalidScope, None);
        return Ok(Redirect::to(&error_url).into_response());
    }

    // A resource the client may not ask for goes back to it, as a scope it may not ask for does.
    let resources = match crate::oauth::resource::many(resources) {
        Ok(resources) => match state.clients.client(&params.client_id).await {
            Ok(client) => crate::oauth::resource::permit(&client, &resources).map(|()| resources),
            Err(error) => Err(error),
        },
        Err(error) => Err(error),
    };
    let resources = match resources {
        Ok(resources) => resources,
        Err(error) => {
            tracing::debug!(%error, client_id = %params.client_id, "Refused resource");
            let error_url = params.build_error_url(&OAuthErrorCode::InvalidTarget, None);
            return Ok(Redirect::to(&error_url).into_response());
        }
    };

    // Check if everything asked for is already approved
    let is_authorized = state
        .oauth_manager
        .is_client_authorized(
            &state.db,
            user.id,
            &params.client_id,
            params.scope.as_ref(),
            &resources,
        )
        .await
        .inspect_err(|err| tracing::debug!(error = %err, "Failed to check client authorization"))?;

    if is_authorized && !prompt.consent {
        // Skip consent if already authorized
        tracing::trace!(
            "Client is already authorized for these scopes and resources, skipping consent"
        );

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
                    resources: resources.clone(),
                    nonce: params.nonce.clone(),
                    code_challenge: params.code_challenge.clone(),
                    code_challenge_method: params.code_challenge_method.clone(),
                    auth_time: Some(user.authenticated_at()),
                },
            )
            .await?;

        let redirect_url = params.build_response_url(code.reveal());
        return Ok((sign_in_answered(jar), Redirect::to(&redirect_url)).into_response());
    }

    if prompt.none {
        let error_url = params.build_error_url(&OAuthErrorCode::ConsentRequired, None);
        return Ok(Redirect::to(&error_url).into_response());
    }

    // A client which registered itself chose its own name: show it, as unverified.
    let dynamic_name = state
        .db
        .clients()
        .get(&params.client_id)
        .await?
        .filter(|client| client.is_dynamic())
        .map(|client| client.name);

    // Show authorization page
    let html = state.templates.view(&AuthorizeView {
        user: &user,
        client_id: &params.client_id,
        unverified_name: dynamic_name.as_deref(),
        redirect_uri: &params.redirect_uri,
        state: params.state.as_deref(),
        scope: params.scope.as_ref(),
        resources: &resources,
        scopes: params
            .scope
            .as_ref()
            .map(|scope| scope.iter().map(ScopeInfo::new).collect())
            .unwrap_or_default(),
        nonce: params.nonce.as_deref(),
        code_challenge: params.code_challenge.as_deref(),
        code_challenge_method: params.code_challenge_method.as_deref(),
        signed_in_since: freshness
            .is_required()
            .then(|| user.authenticated_at().as_second()),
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
    /// Not read by serde: the parameter repeats, which a struct cannot read.
    #[serde(skip)]
    resources: Vec<String>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
    /// The sign-in the consent page was shown to, if the client asked how lately it was.
    #[serde(default)]
    signed_in_since: Option<i64>,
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
            resource: None,
            nonce: form.nonce,
            code_challenge: form.code_challenge,
            code_challenge_method: form.code_challenge_method,
            prompt: None,
            max_age: None,
        }
    }
}

pub async fn authorize_post(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    csrf: CsrfToken,
    jar: PrivateCookieJar<Key>,
    RawForm(form): RawForm,
) -> Result<Response> {
    // The resource may repeat (RFC 8707), which a struct cannot read.
    let (mut authorize, resources) = crate::oauth::resource::read_form::<AuthorizeForm>(&form)
        .map_err(|error| {
            tracing::debug!(%error, "Invalid authorization form");
            Error::invalid_request("the request is not a valid form")
        })?;
    authorize.resources = crate::oauth::resource::many(resources)?;

    // Both answers redirect to the client, so check it first.
    state
        .oauth_manager
        .validate_redirect(&state.db, &authorize.client_id, &authorize.redirect_uri)
        .await?;

    if authorize.action == AuthorizeAction::Allow {
        csrf.verify(&authorize.csrf)?;

        // The page was shown to a sign-in the client accepts. This may be another session.
        if let Some(since) = authorize.signed_in_since
            && user.authenticated_at().as_second() < since
        {
            tracing::debug!(client_id = %authorize.client_id, "Consent from an older sign-in");
            let error_url = AuthorizationRequest::from(authorize)
                .build_error_url(&OAuthErrorCode::LoginRequired, None);
            return Ok(Redirect::to(&error_url).into_response());
        }

        match state
            .oauth_manager
            .authorize_client(
                &state.db,
                user.id,
                authorize.client_id.clone(),
                &authorize.scope.clone().unwrap_or_default(),
                &authorize.resources,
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
                            resources: authorize.resources.clone(),
                            nonce: authorize.nonce.clone(),
                            code_challenge: authorize.code_challenge.clone(),
                            code_challenge_method: authorize.code_challenge_method.clone(),
                            auth_time: Some(user.authenticated_at()),
                        },
                    )
                    .await?;

                let redirect_url =
                    AuthorizationRequest::from(authorize).build_response_url(code.reveal());
                Ok((sign_in_answered(jar), Redirect::to(&redirect_url)).into_response())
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
        Ok((sign_in_answered(jar), Redirect::to(&error_url)).into_response())
    }
}

// ============================================================================
// Device page (RFC 8628 section 3.3)
// ============================================================================

/// What the device page is asked for: a `user_code`, which a person types or a device's
/// `verification_uri_complete` fills in.
#[derive(Debug, Deserialize)]
pub struct DeviceQuery {
    #[serde(default)]
    user_code: Option<Secret>,
}

/// The device page: where a person enters the code their device shows, and then allows or
/// refuses the device.
///
/// Nothing is granted by arriving here with a code. The person is shown who is asking and
/// what for, and has to answer.
pub async fn device_page(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    csrf: CsrfToken,
    Query(query): Query<DeviceQuery>,
) -> Result<Response> {
    let Some(typed) = query
        .user_code
        .as_ref()
        .map(Secret::revealed)
        .filter(|code| !code.trim().is_empty())
    else {
        let html = state.templates.view(&DeviceView {
            user: &user,
            error: None,
            request: None,
            csrf: csrf.generate(),
        })?;
        return Ok(html.into_response());
    };

    match state
        .oauth_manager
        .device_request(&state.db, user.id, typed)
        .await?
    {
        DeviceLookup::Found(request) => {
            let html = state.templates.view(&DeviceView {
                user: &user,
                error: None,
                request: Some(DeviceRequestInfo {
                    user_code: display_user_code(&request.user_code).into(),
                    client_name: request.client.name,
                    resources: request.resources,
                    scopes: request
                        .scope
                        .iter()
                        .flat_map(|scope| scope.iter().map(ScopeInfo::new))
                        .collect(),
                }),
                csrf: csrf.generate(),
            })?;
            Ok(html.into_response())
        }
        DeviceLookup::Unknown => {
            tracing::debug!(account_id = %user.id, "Unknown or spent device code");
            let html = state.templates.view(&DeviceView {
                user: &user,
                error: Some(NOT_RIGHT),
                request: None,
                csrf: csrf.generate(),
            })?;
            Ok((StatusCode::BAD_REQUEST, html).into_response())
        }
        DeviceLookup::Locked => Ok(too_many_codes(&state, &user)?),
    }
}

const NOT_RIGHT: &str = "That code is not right, or it has expired. Check the code on your device, or start again there.";

/// The page for an account which has guessed wrong too often. It says nothing of whether a
/// code was right, or the lock would tell a guesser what it keeps from them.
fn too_many_codes(state: &AppState, user: &AuthenticatedUser) -> Result<Response> {
    let html = state.templates.view(&ErrorView {
        error: "Too many wrong codes".into(),
        error_description: Some("Wait a few minutes, then try again.".into()),
        user: Some(user),
    })?;
    Ok((StatusCode::TOO_MANY_REQUESTS, html).into_response())
}

/// The person's answer to a device's request.
#[derive(Debug, Deserialize)]
pub struct DeviceForm {
    user_code: Secret,
    action: AuthorizeAction,
    csrf: String,
}

pub async fn device_post(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    csrf: CsrfToken,
    Form(form): Form<DeviceForm>,
) -> Result<Response> {
    csrf.verify(&form.csrf)?;

    let request = match state
        .oauth_manager
        .device_request(&state.db, user.id, form.user_code.revealed())
        .await?
    {
        DeviceLookup::Found(request) => request,
        DeviceLookup::Unknown => return invalid_device_code(&state, &user),
        DeviceLookup::Locked => return too_many_codes(&state, &user),
    };

    let allowed = form.action == AuthorizeAction::Allow;
    match state
        .oauth_manager
        .answer_device_request(&state.db, user.id, form.user_code.revealed(), allowed)
        .await?
    {
        Ok(()) => {
            let html = state.templates.view(&DeviceDoneView {
                user: &user,
                client_name: &request.client.name,
                allowed,
            })?;
            Ok(html.into_response())
        }
        // Somebody else answered between the page and this form.
        Err(DeviceAnswerError::Locked) => too_many_codes(&state, &user),
        Err(_) => invalid_device_code(&state, &user),
    }
}

fn invalid_device_code(state: &AppState, user: &AuthenticatedUser) -> Result<Response> {
    let html = state.templates.view(&ErrorView {
        error: "Invalid Request".into(),
        error_description: Some(
            "That code is not right, or it has expired or been used already".into(),
        ),
        user: Some(user),
    })?;
    Ok((StatusCode::BAD_REQUEST, html).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_client_form_reads_one_domain_per_input_and_skips_blank_rows() {
        let form = RegisterClientForm::parse(
            b"name=App&client_id=app&domain=a.example.com&domain=&domain=+b.example.com+&confidential=true&csrf=t",
        )
        .unwrap();
        let request = RegisterClientRequest::from(form);

        assert_eq!(request.domains, ["a.example.com", "b.example.com"]);
        assert!(request.confidential);
    }

    #[test]
    fn the_client_form_needs_its_fields() {
        RegisterClientForm::parse(b"name=App&domain=a.example.com").unwrap_err();
    }
}

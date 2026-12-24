//! HTML page and HTMX handlers for the consent page and OAuth client management
use crate::models::{AuditAction, PublisherId};
use bastion_api::{ClaimRule, RegisterClientRequest, TrustedTokenInfo};
use secret::Secret;
use std::borrow::Cow;
use std::time::Duration;

use axum::Form;
use axum::body::Bytes;
use axum::extract::{OriginalUri, Path, Query, RawForm, State};
use axum::response::{Html, Redirect};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use jiff::Timestamp;
use oath_grants::{Detail, Grant, Schema};
use oath_types::grant::AuthorizationRequest;
use oath_types::token::OAuthErrorCode;
use oath_types::{Scope, ScopeSet};
use serde::{Deserialize, Serialize};

use crate::auth::middleware::{AdminUser, AuthenticatedUser};
use crate::csrf::{CsrfHeader, CsrfToken};
use crate::error::{CommonError, Error, Result};
use crate::lifetime::{LIFETIME_PARSER, LIFETIME_PRINTER};
use crate::models::OAuthClient;
use crate::models::TrustedPublisher;
use crate::models::device::display_user_code;
use crate::oauth::flows::{ClientScopes, DeviceAnswerError, DeviceLookup, GrantParameters};
use crate::oauth::trust::PublisherValues;
use crate::scope::{BastionScope as _, BastionScopeSet};
use crate::server::AppState;
use crate::views::clients::{
    ClientFields, ClientSecretView, ClientView, ClientsView, RegisterClientView,
};
use crate::views::consent::{
    AuthorizeView, DeviceDoneView, DeviceRequestInfo, DeviceView, ScopeInfo,
};
use crate::views::general::ErrorView;
use crate::views::grants::GrantFields;
use crate::views::publishers::{
    EditPublisherView, PublisherActivityView, PublisherFields, PublisherRow, RegisterPublisherView,
};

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
    if !state
        .oauth_manager
        .delete_client(&state.db, &client_id)
        .await?
    {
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
    csrf: Option<String>,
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
            csrf,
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
    if let Some(token) = &form.csrf {
        csrf.verify(token)?;
    }
    let req = RegisterClientRequest::from(form);

    tracing::info!(account_id = %user.id(),
    client_id = %req.client_id,
    "Registering client {}", req.client_id);
    let secret = state
        .oauth_manager
        .register_service_client(
            &state.db,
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
        return client_not_found(&state, &user, "No such client.".into());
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
    let accounts = super::account_access_web::rows_for_client(state, client).await?;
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

    if let Err(response) = client_or_not_found(&state, &user, &client_id).await? {
        return Ok(response);
    }

    tracing::info!(account_id = %user.id(), %client_id, "Rotating client secret");
    let Some(secret) = state
        .oauth_manager
        .rotate_secret(&state.db, &client_id)
        .await?
    else {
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

    if let Err(response) = client_or_not_found(&state, &user, &client_id).await? {
        return Ok(response);
    }

    tracing::info!(account_id = %user.id(), %client_id, "Setting service secret");
    let Some(secret) = state
        .oauth_manager
        .set_service_secret(&state.db, &client_id)
        .await?
    else {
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

    if let Err(response) = client_or_not_found(&state, &user, &client_id).await? {
        return Ok(response);
    }

    tracing::info!(account_id = %user.id(), %client_id, "Removing service secret");
    if state
        .oauth_manager
        .remove_service_secret(&state.db, &client_id)
        .await?
    {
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
        let mut service_scopes = Vec::new();
        let mut resources = Vec::new();
        let mut device = false;
        let mut csrf = None;

        for (key, value) in form_urlencoded::parse(source).into_owned() {
            match key.as_str() {
                "name" => name = Some(value),
                "resource" => resources.push(value.trim().to_string()),
                "domain" => domains.push(value.trim().to_string()),
                "service_scope" => service_scopes.push(value),
                // A checkbox sends `on` when checked and nothing when not.
                "device" => device = matches!(value.as_str(), "on" | "true"),
                "csrf" => csrf = Some(value),
                _ => {}
            }
        }
        domains.retain(|domain| !domain.is_empty());
        resources.retain(|resource| !resource.is_empty());

        Ok(Self {
            fields: ClientFields {
                name: name.ok_or_else(|| missing_value("name"))?,
                domains,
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
        return client_not_found(&state, &user, "No such client.".into());
    };

    tracing::info!(account_id = %user.id(), %client_id, device = form.fields.device,
        "Editing client");
    let outcome = match parse_scopes(&form.fields.service_scopes) {
        Ok(scopes) => {
            state
                .oauth_manager
                .update_client(
                    &state.db,
                    &client_id,
                    &form.fields.domains,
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
        Ok(false) => return client_not_found(&state, &user, "No such client.".into()),
        // What the administrator typed was refused: show it back with the reason.
        Err(error @ Error::Common(CommonError::InvalidRequest(_))) => {
            let reason = error.public_description();
            return render_client(&state, &user, &csrf, &client, form.fields, Some(reason)).await;
        }
        Err(error) => return Err(error),
    }
    // Only after the rest was accepted, so a refused form changes nothing.
    state
        .oauth_manager
        .set_device_flow(&state.db, &client_id, form.fields.device)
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

// ============================================================================
// Trusted Publisher Endpoints
// ============================================================================

/// The lifetime, in minutes, a new publisher's form starts with.
const DEFAULT_PUBLISHER_LIFETIME: Duration = Duration::from_mins(15);

pub(super) fn missing_value(key: &str) -> Error {
    Error::invalid_request(format!("Missing {key}"))
}

#[derive(Debug, Clone)]
pub struct EditPublisherForm {
    pub issuer: String,

    /// Claims the OIDC token must carry
    pub claims: Vec<ClaimRule>,

    /// Space separated scopes the minted token carries.
    pub scope: Vec<String>,

    /// What the minted token may do.
    pub grants: Vec<GrantFields>,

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
            grants: self.grants.clone(),
            lifetime: self.lifetime.clone(),
        }
    }

    /// Parse a form from a query string.
    fn parse(source: &[u8]) -> Result<Self> {
        let mut parts = form_urlencoded::parse(source).into_owned();

        let mut issuer = None;
        let mut claims = Vec::new();
        let mut scope = Vec::new();
        let mut grants: Vec<GrantFields> = Vec::new();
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
                // A grant is a kind, then its pattern, then each action ticked: the kind starts
                // the next grant, as the form lists them in order.
                "grant-kind" => grants.push(GrantFields {
                    kind: value,
                    ..Default::default()
                }),
                "grant-pattern" => {
                    grants
                        .last_mut()
                        .ok_or_else(|| missing_value("grant-kind"))?
                        .pattern = value
                }
                "grant-action" => grants
                    .last_mut()
                    .ok_or_else(|| missing_value("grant-kind"))?
                    .actions
                    .push(value),
                "lifetime" => lifetime = Some(value),
                "csrf" => csrf = Some(value),
                _ => {}
            }
        }

        Ok(Self {
            issuer: issuer.ok_or_else(|| missing_value("issuer"))?,
            claims,
            scope,
            grants,
            lifetime: lifetime.ok_or_else(|| missing_value("lifetime"))?,
            csrf: csrf.ok_or_else(|| missing_value("csrf"))?,
        })
    }

    /// Check the form, returning a message fit for the user when it is not
    /// acceptable.
    fn process(&self, state: &AppState) -> Result<PublisherValues, String> {
        let mut scopes = ScopeSet::default();
        for scope in &self.scope {
            scopes.push(
                scope
                    .parse()
                    .map_err(|error| format!("Invalid scope: {error}"))?,
            );
        }

        let lifetime = LIFETIME_PARSER
            .parse_unsigned_duration(&self.lifetime)
            .map_err(|error| format!("Invalid lifetime: {error}"))?;

        PublisherValues::new(
            &state.config.trusted,
            &self.issuer,
            &self.claims,
            scopes,
            lifetime,
        )
    }
}

/// Read the grants of a publisher form against the client's schema.
///
/// Without a schema a publisher cannot be given grants, but the grants it already has are
/// kept: the form has no way to show them, so its silence about them is not a request to clear
/// them.
pub(super) fn parse_grants(
    schema: Option<&Schema>,
    rows: &[GrantFields],
    current: &[Detail],
) -> Result<Vec<Detail>, String> {
    // A row with no pattern and no action ticked was never filled in.
    let rows: Vec<&GrantFields> = rows
        .iter()
        .filter(|row| !(row.pattern.trim().is_empty() && row.actions.is_empty()))
        .collect();
    let Some(schema) = schema else {
        if rows.is_empty() {
            return Ok(current.to_vec());
        }
        return Err(
            "This client has no grants schema, so its publishers cannot have grants. \
            Set the schema first."
                .into(),
        );
    };
    rows.into_iter()
        .map(|row| {
            Grant::new(
                schema,
                &row.kind,
                row.pattern.trim(),
                row.actions.iter().map(String::as_str),
            )
            .map(|grant| grant.to_detail(schema))
            .map_err(|error| format!("Invalid grant: {error}"))
        })
        .collect()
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
pub(super) fn client_not_found(
    state: &AppState,
    user: &AdminUser,
    description: String,
) -> Result<Response> {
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
    match state.oauth_manager.client_any(&state.db, client_id).await {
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
    let Ok(id) = publisher_id.parse::<PublisherId>() else {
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
        schema: state.db.grant_schemas().get(&client.client_id).await?,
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

    let schema = state.db.grant_schemas().get(&client.client_id).await?;
    let parsed = form
        .process(&state)
        .and_then(|values| Ok((values, parse_grants(schema.as_ref(), &form.grants, &[])?)));
    let (
        PublisherValues {
            issuer,
            claims,
            scopes,
            lifetime,
        },
        grants,
    ) = match parsed {
        Ok(parsed) => parsed,
        Err(message) => {
            let html = state.templates.view(&RegisterPublisherView {
                client: &client,
                fields: form.fields(),
                issuers: enabled_issuers(&state),
                schema,
                error: Some(message.into()),
                csrf: csrf.generate(),
                user: &user,
                page: "client",
            })?;
            return Ok((StatusCode::BAD_REQUEST, html).into_response());
        }
    };

    let publisher = TrustedPublisher {
        id: PublisherId::generate(),
        issuer,
        client_id: client.client_id.clone(),
        claims,
        scopes,
        grants,
        lifetime,
        created_at: Timestamp::now(),
    };
    tracing::info!(account_id = %user.id(), client_id = %client.client_id,
        publisher = %publisher.id, "Registering trusted publisher");
    state.db.trusted_publishers().store(&publisher).await?;
    state
        .audit(
            &user.caller(),
            AuditAction::PublisherRegister,
            format!("client {}", client.client_id),
            Some(format!("issuer {}", publisher.issuer)),
        )
        .await;

    Ok(Redirect::to(&format!("/clients/{}/?saved=1", client.client_id)).into_response())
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

    let schema = state.db.grant_schemas().get(&client_id).await?;
    let html = state.templates.view(&EditPublisherView {
        client: &client,
        fields: PublisherFields::from(&publisher),
        publisher: &publisher,
        issuers: enabled_issuers(&state),
        schema,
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

    let schema = state.db.grant_schemas().get(&client_id).await?;
    let parsed = form.process(&state).and_then(|values| {
        Ok((
            values,
            parse_grants(schema.as_ref(), &form.grants, &publisher.grants)?,
        ))
    });
    let (
        PublisherValues {
            issuer,
            claims,
            scopes,
            lifetime,
        },
        grants,
    ) = match parsed {
        Ok(parsed) => parsed,
        Err(message) => {
            let html = state.templates.view(&EditPublisherView {
                client: &client,
                fields: form.fields(),
                publisher: &publisher,
                issuers: enabled_issuers(&state),
                schema,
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
        grants,
        lifetime,
        ..publisher
    };
    tracing::info!(account_id = %user.id(), client_id = %client_id,
        publisher = %updated.id, "Updating trusted publisher");
    state.db.trusted_publishers().store(&updated).await?;
    state
        .audit(
            &user.caller(),
            AuditAction::PublisherUpdate,
            format!("client {client_id}"),
            Some(format!("issuer {}", updated.issuer)),
        )
        .await;

    Ok(Redirect::to(&format!("/clients/{client_id}/?saved=1")).into_response())
}

/// The most exchanges the activity page lists.
const ACTIVITY_LIMIT: usize = 100;

/// Page listing the token exchanges a trusted publisher has handled, newest first
pub async fn publisher_activity_page(
    State(state): State<AppState>,
    user: AdminUser,
    Path((client_id, publisher_id)): Path<(String, String)>,
) -> Result<Response> {
    let client = match client_or_not_found(&state, &user, &client_id).await? {
        Ok(client) => client,
        Err(response) => return Ok(response),
    };
    let Some(publisher) = publisher_of_client(&state, &client_id, &publisher_id).await? else {
        return publisher_not_found(&state, &user);
    };

    let mut tokens = state.db.trusted_tokens().list(publisher.id).await?;
    tokens.sort_by_key(|token| std::cmp::Reverse(token.issued_at));
    let total = tokens.len();
    tokens.truncate(ACTIVITY_LIMIT);

    let html = state.templates.view(&PublisherActivityView {
        client: &client,
        publisher: &publisher,
        exchanges: tokens.into_iter().map(TrustedTokenInfo::from).collect(),
        total,
        user: &user,
        page: "client",
    })?;

    Ok(html.into_response())
}

/// HTMX handler to delete a trusted publisher
#[tracing::instrument(skip_all, fields(client_id = %client_id, publisher_id = %publisher_id))]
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
    state
        .audit(
            &user.caller(),
            AuditAction::PublisherDelete,
            format!("client {client_id}"),
            Some(format!("issuer {}", publisher.issuer)),
        )
        .await;

    // Return OK to indicate success and that htmx should delete the row
    Ok(StatusCode::OK)
}

/// Authorization page (OAuth2 consent)
pub async fn authorize_page(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    csrf: CsrfToken,
    OriginalUri(uri): OriginalUri,
) -> Result<Response> {
    // The resource may repeat (RFC 8707), which a struct cannot read.
    let Ok((params, resources)) =
        crate::oauth::resource::read_query::<AuthorizationRequest>(uri.query())
    else {
        let html = state.templates.view(&ErrorView {
            error: "Invalid Request".into(),
            error_description: Some("The request could not be read".into()),
            user: Some(&user),
        })?;
        return Ok((StatusCode::BAD_REQUEST, html).into_response());
    };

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
        tracing::debug!(reserved = %reserved, "Invalid authorization request scopes");
        let error_url = params.build_error_url(&OAuthErrorCode::InvalidScope, None);
        return Ok(Redirect::to(&error_url).into_response());
    }

    // A resource the client may not ask for goes back to it, as a scope it may not ask for does.
    let resources = match crate::oauth::resource::many(resources) {
        Ok(resources) => match state
            .oauth_manager
            .client(&state.db, &params.client_id)
            .await
        {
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
        .is_client_authorized(&state.db, user.id, &params.client_id, params.scope.as_ref())
        .await
        .inspect_err(|err| tracing::debug!(error = %err, "Failed to check client authorization"))?;

    if is_authorized {
        // Skip consent if already authorized
        tracing::trace!("Client is already authorized for these scopes, skipping consent");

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
                },
            )
            .await?;

        let redirect_url = params.build_response_url(code.reveal());
        return Ok(Redirect::to(&redirect_url).into_response());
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
        }
    }
}

pub async fn authorize_post(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    csrf: CsrfToken,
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
                            resources: authorize.resources.clone(),
                            nonce: authorize.nonce.clone(),
                            code_challenge: authorize.code_challenge.clone(),
                            code_challenge_method: authorize.code_challenge_method.clone(),
                        },
                    )
                    .await?;

                let redirect_url =
                    AuthorizationRequest::from(authorize).build_response_url(code.reveal());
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

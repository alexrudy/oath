//! The page of a client's publisher ceiling: what the people who manage the client may
//! configure for its trusted publishers (see `reference/CLIENT_PUBLISHERS.md`).
//!
//! The web form of `/api/clients/{id}/publisher-ceiling`, which shares its checks and its audit.

use std::borrow::Cow;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use bastion_api::{ClaimBound, PublisherCeiling, TrustedIssuer};
use http::StatusCode;
use oath_types::ScopeSet;

use crate::auth::middleware::AdminUser;
use crate::csrf::CsrfToken;
use crate::error::Result;
use crate::models::AuditAction;
use crate::oauth::api::check_publisher_ceiling;
use crate::oauth::web::{client_not_found, missing_value};
use crate::server::AppState;
use crate::views::publishers::{CeilingFields, PublisherCeilingView};

/// The form's fields, as the person wrote them.
#[derive(Debug, Default)]
struct CeilingForm {
    fields: CeilingFields,
    csrf: String,
}

impl CeilingForm {
    fn parse(source: &[u8]) -> Result<Self> {
        let mut form = Self::default();
        let mut csrf = None;
        for (key, value) in form_urlencoded::parse(source).into_owned() {
            match key.as_str() {
                "issuers" => form.fields.issuers = value,
                "claims" => form.fields.claims = value,
                "max_lifetime" => form.fields.max_lifetime = value,
                "scopes" => form.fields.scopes = value,
                "csrf" => csrf = Some(value),
                _ => {}
            }
        }
        form.csrf = csrf.ok_or_else(|| missing_value("csrf"))?;
        Ok(form)
    }
}

impl CeilingFields {
    /// What the form says, or a message for the person if it does not say a ceiling.
    fn ceiling(&self) -> std::result::Result<PublisherCeiling, String> {
        let issuers = self
            .issuers
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|name| !name.is_empty())
            .map(|name| name.parse::<TrustedIssuer>().map_err(|e| e.to_string()))
            .collect::<std::result::Result<Vec<_>, _>>()?;

        let mut claims = Vec::new();
        for line in self.claims.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let (key, prefix) = line.split_once('=').unwrap_or((line, ""));
            claims.push(ClaimBound {
                key: key.trim().to_owned(),
                prefix: prefix.trim().to_owned(),
            });
        }

        let max_lifetime = self
            .max_lifetime
            .trim()
            .parse::<u64>()
            .map_err(|_| "The longest lifetime is a number of seconds".to_owned())?;
        let scopes = self
            .scopes
            .parse::<ScopeSet>()
            .map_err(|error| format!("The scopes are not valid: {error}"))?;

        Ok(PublisherCeiling {
            issuers,
            claims,
            max_lifetime,
            scopes,
        })
    }
}

impl From<&PublisherCeiling> for CeilingFields {
    fn from(ceiling: &PublisherCeiling) -> Self {
        Self {
            issuers: ceiling
                .issuers
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" "),
            claims: ceiling
                .claims
                .iter()
                .map(|bound| format!("{}={}", bound.key, bound.prefix))
                .collect::<Vec<_>>()
                .join("\n"),
            max_lifetime: ceiling.max_lifetime.to_string(),
            scopes: ceiling.scopes.to_string(),
        }
    }
}

/// What a new ceiling starts as: GitHub if it is enabled, a short lifetime, and nothing else.
fn blank(state: &AppState) -> CeilingFields {
    let issuers = &state.config.trusted.issuers;
    let issuer = if issuers.contains_key(&TrustedIssuer::GITHUB) {
        Some(TrustedIssuer::GITHUB)
    } else {
        issuers.keys().next().cloned()
    };
    CeilingFields {
        issuers: issuer.map(|issuer| issuer.to_string()).unwrap_or_default(),
        claims: String::new(),
        max_lifetime: "600".into(),
        scopes: String::new(),
    }
}

fn page(
    state: &AppState,
    user: &AdminUser,
    csrf: &CsrfToken,
    client: &crate::models::OAuthClient,
    fields: CeilingFields,
    exists: bool,
    error: Option<String>,
) -> Result<Response> {
    let status = if error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    let html = state.templates.view(&PublisherCeilingView {
        client,
        fields,
        exists,
        enabled_issuers: state
            .config
            .trusted
            .issuers
            .keys()
            .map(ToString::to_string)
            .collect(),
        error: error.map(Cow::Owned),
        csrf: csrf.generate(),
        user,
        page: "client",
    })?;
    Ok((status, html).into_response())
}

/// The form of a client's publisher ceiling.
pub async fn ceiling_page(
    State(state): State<AppState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path(client_id): Path<String>,
) -> Result<Response> {
    let Some(client) = state.db.clients().get(&client_id).await? else {
        return client_not_found(&state, &user, "No such client.".into());
    };
    let exists = client.publisher_ceiling.is_some();
    let fields = match &client.publisher_ceiling {
        Some(ceiling) => CeilingFields::from(ceiling),
        None => blank(&state),
    };
    page(&state, &user, &csrf, &client, fields, exists, None)
}

/// Set a client's publisher ceiling, replacing any. Refused, with the form shown back, for what
/// the API refuses.
#[tracing::instrument(skip_all, fields(%client_id))]
pub async fn ceiling_form(
    State(state): State<AppState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path(client_id): Path<String>,
    body: Bytes,
) -> Result<Response> {
    let Some(client) = state.db.clients().get(&client_id).await? else {
        return client_not_found(&state, &user, "No such client.".into());
    };
    let form = match CeilingForm::parse(&body) {
        Ok(form) => form,
        Err(bad_request) => return Ok(bad_request.into_response()),
    };
    csrf.verify(&form.csrf)?;
    let exists = client.publisher_ceiling.is_some();

    let ceiling = match form
        .fields
        .ceiling()
        .and_then(|ceiling| check_publisher_ceiling(&state.config, &ceiling).map(|()| ceiling))
    {
        Ok(ceiling) => ceiling,
        Err(message) => {
            return page(
                &state,
                &user,
                &csrf,
                &client,
                form.fields,
                exists,
                Some(message),
            );
        }
    };

    tracing::info!(admin = %user.id(), "Setting a publisher ceiling");
    state
        .db
        .clients()
        .update_publisher_ceiling(&client_id, Some(&ceiling), false)
        .await?;
    state.oauth_manager.forget_client(&client_id).await;
    state
        .audit(
            &user.caller(),
            AuditAction::PublisherCeilingSet,
            format!("client {client_id}"),
            serde_json::to_string(&ceiling).ok(),
        )
        .await;
    Ok(Redirect::to(&format!("/clients/{client_id}/")).into_response())
}

/// Remove a client's publisher ceiling, so that its managers may do nothing.
#[tracing::instrument(skip_all, fields(%client_id))]
pub async fn delete_ceiling_form(
    State(state): State<AppState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path(client_id): Path<String>,
    body: Bytes,
) -> Result<Response> {
    let form = match CeilingForm::parse(&body) {
        Ok(form) => form,
        Err(bad_request) => return Ok(bad_request.into_response()),
    };
    csrf.verify(&form.csrf)?;
    let Some(client) = state.db.clients().get(&client_id).await? else {
        return client_not_found(&state, &user, "No such client.".into());
    };
    if client.publisher_ceiling.is_some() {
        state
            .db
            .clients()
            .update_publisher_ceiling(&client_id, None, false)
            .await?;
        state.oauth_manager.forget_client(&client_id).await;
        state
            .audit(
                &user.caller(),
                AuditAction::PublisherCeilingSet,
                format!("client {client_id}"),
                Some("removed".into()),
            )
            .await;
    }
    Ok(Redirect::to(&format!("/clients/{client_id}/")).into_response())
}

//! The pages of a client's trusted publishers.

use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use bastion_api::{ClaimRule, TrustedTokenInfo};
use http::StatusCode;
use oath_types::ScopeSet;

use crate::auth::middleware::AdminUser;
use crate::csrf::{CsrfHeader, CsrfToken};
use crate::error::Result;
use crate::lifetime::{LIFETIME_PARSER, LIFETIME_PRINTER};
use crate::models::{PublisherId, TrustedPublisher};
use crate::oauth::pages::{client_or_not_found, missing_value, parse_grants};
use crate::oauth::publishing::PublishingState;
use crate::oauth::trust::PublisherValues;
use crate::views::general::ErrorView;
use crate::views::grants::GrantFields;
use crate::views::publishers::{
    EditPublisherView, PublisherActivityView, PublisherFields, RegisterPublisherView,
};

const DEFAULT_PUBLISHER_LIFETIME: Duration = Duration::from_mins(15);

/// What the publisher form sends.
#[derive(Debug, Clone)]
pub struct EditPublisherForm {
    /// The name of the trusted issuer.
    pub issuer: String,

    /// Claims the OIDC token must carry
    pub claims: Vec<ClaimRule>,

    /// Space separated scopes the minted token carries.
    pub scope: Vec<String>,

    /// What the minted token may do.
    pub grants: Vec<GrantFields>,

    /// Lifetime of the minted token.
    pub lifetime: String,

    /// The form's CSRF token.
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
    fn process(&self, state: &PublishingState) -> Result<PublisherValues, String> {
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

        PublisherValues::new(&state.trusted, &self.issuer, &self.claims, scopes, lifetime)
    }
}

/// The issuers a publisher may trust: those this server is configured for.
fn enabled_issuers(state: &PublishingState) -> Vec<String> {
    let mut issuers: Vec<String> = state
        .trusted
        .issuers
        .keys()
        .map(|issuer| issuer.to_string())
        .collect();
    issuers.sort();
    issuers
}

/// A publisher that is not found, as an HTML page.
fn publisher_not_found(state: &PublishingState, user: &AdminUser) -> Result<Response> {
    let html = state.templates.view(&ErrorView {
        error: "Publisher Not Found".into(),
        error_description: Some("No such trusted publisher for this client.".into()),
        user: Some(&user.user),
    })?;
    Ok((StatusCode::NOT_FOUND, html).into_response())
}

/// Look up a publisher which belongs to `client_id`.
async fn publisher_of_client(
    state: &PublishingState,
    client_id: &str,
    publisher_id: &str,
) -> Result<Option<TrustedPublisher>> {
    let Ok(id) = publisher_id.parse::<PublisherId>() else {
        return Ok(None);
    };
    state.publishers.find(client_id, id).await
}

/// What a form is refused with when its issuer and claims are another publisher's.
const DUPLICATE_PUBLISHER: &str =
    "This client already has a publisher with this issuer and these claims.";

/// Page for registering a trusted publisher for a client
pub async fn register_publisher(
    State(state): State<PublishingState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path(client_id): Path<String>,
) -> Result<Response> {
    let client =
        match client_or_not_found(&state.clients, &state.templates, &user, &client_id).await? {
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

/// Register a publisher from the form, or show the form again saying why it was refused.
pub async fn register_publisher_form(
    State(state): State<PublishingState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path(client_id): Path<String>,
    form: Bytes,
) -> Result<Response> {
    let client =
        match client_or_not_found(&state.clients, &state.templates, &user, &client_id).await? {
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
    let (status, message) = match parsed {
        Ok((values, grants)) => {
            let publisher = values.into_publisher(client.client_id.clone(), grants);
            tracing::info!(account_id = %user.id(), client_id = %client.client_id,
                publisher = %publisher.id, "Registering trusted publisher");
            match state
                .publishers
                .register(&user.caller(), &publisher)
                .await?
            {
                None => {
                    let page = format!("/clients/{}/?saved=1", client.client_id);
                    return Ok(Redirect::to(&page).into_response());
                }
                Some(_) => (StatusCode::CONFLICT, DUPLICATE_PUBLISHER.to_owned()),
            }
        }
        Err(message) => (StatusCode::BAD_REQUEST, message),
    };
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

    Ok((status, html).into_response())
}

/// Page for editing a trusted publisher
pub async fn edit_publisher(
    State(state): State<PublishingState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path((client_id, publisher_id)): Path<(String, String)>,
) -> Result<Response> {
    let client =
        match client_or_not_found(&state.clients, &state.templates, &user, &client_id).await? {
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

/// Change a publisher from the form, or show the form again saying why it was refused.
pub async fn edit_publisher_form(
    State(state): State<PublishingState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path((client_id, publisher_id)): Path<(String, String)>,
    form: Bytes,
) -> Result<Response> {
    let client =
        match client_or_not_found(&state.clients, &state.templates, &user, &client_id).await? {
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
    let (status, message) = match parsed {
        Ok((values, grants)) => {
            let updated = values.replacing(publisher.clone(), grants);
            tracing::info!(account_id = %user.id(), client_id = %client_id,
                publisher = %updated.id, "Updating trusted publisher");
            match state.publishers.update(&user.caller(), &updated).await? {
                None => {
                    let page = format!("/clients/{client_id}/?saved=1");
                    return Ok(Redirect::to(&page).into_response());
                }
                Some(_) => (StatusCode::CONFLICT, DUPLICATE_PUBLISHER.to_owned()),
            }
        }
        Err(message) => (StatusCode::BAD_REQUEST, message),
    };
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

    Ok((status, html).into_response())
}

/// The most exchanges the activity page lists.
const ACTIVITY_LIMIT: usize = 100;

/// Page listing the token exchanges a trusted publisher has handled, newest first
pub async fn publisher_activity_page(
    State(state): State<PublishingState>,
    user: AdminUser,
    Path((client_id, publisher_id)): Path<(String, String)>,
) -> Result<Response> {
    let client =
        match client_or_not_found(&state.clients, &state.templates, &user, &client_id).await? {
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
    State(state): State<PublishingState>,
    _hdr: CsrfHeader,
    user: AdminUser,
    Path((client_id, publisher_id)): Path<(String, String)>,
) -> Result<StatusCode> {
    let Some(publisher) = publisher_of_client(&state, &client_id, &publisher_id).await? else {
        return Ok(StatusCode::NOT_FOUND);
    };

    tracing::info!(account_id = %user.id(), client_id = %client_id,
        publisher = %publisher.id, "Deleting trusted publisher");
    state.publishers.delete(&user.caller(), &publisher).await?;

    // Return OK to indicate success and that htmx should delete the row
    Ok(StatusCode::OK)
}

//! Audit entries from other services. See `reference/AUDIT.md`.

use std::time::Duration;

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::response::{IntoResponse as _, Response};
use bastion_api::{
    AuditActor, AuditEntry, AuditResult, MAX_AUDIT_ENTRIES, RecordAuditRequest, RecordAuditResponse,
};
use bastion_web::measure::{self, AuditEntries};
use http::{HeaderValue, StatusCode, header};
use oath_types::token::OAuthErrorResponse;
use serde::Deserialize;
use serde_json::Value;

use crate::error::{Error, Result};
use crate::handlers::api::{error_message, json_body, path_params};
use crate::models::{AccountId, ReceivedAuditEntry, TokenId, TrustedPublisher};
use crate::oauth::access::ServiceClient;
use crate::server::AppState;

/// How many entries a client may have recorded in a [`WINDOW`]. A request is refused once there
/// are this many, so the last one accepted may go a little over.
pub(crate) const ENTRIES_PER_WINDOW: u64 = 2000;

/// What [`ENTRIES_PER_WINDOW`] counts: the day before now.
const WINDOW: Duration = Duration::from_hours(24);

/// When a client which has sent too many may ask again, in seconds. Room comes back bit by bit
/// as entries leave the window.
const RETRY_AFTER: HeaderValue = HeaderValue::from_static("300");

/// A [`RecordAuditRequest`] whose entries are read one by one, so that one which can't be read
/// does not keep out the others.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnreadEntries {
    entries: Vec<Value>,
}

/// Add to the audit log
///
/// For a client's own service, if the client has the capability `bastion:admin:audit:append`.
/// The answer says what became of each entry. An entry with an id which the client sent before
/// is not recorded again.
#[utoipa::path(
    post,
    path = "/clients/{id}/audit",
    tag = "audit",
    params(("id" = String, Path, description = "Client id")),
    request_body = RecordAuditRequest,
    security(("client_basic" = [])),
    responses(
        (status = 200, description = "What became of each entry", body = RecordAuditResponse),
        (status = 400, description = "Not a list of entries, or too many", body = OAuthErrorResponse),
        (status = 401, description = "The client did not authenticate", body = OAuthErrorResponse),
        (status = 403, description = "The path names another client, or the client may not add to the log", body = OAuthErrorResponse),
        (status = 429, description = "The client has sent too many entries today. Send these again later", body = OAuthErrorResponse),
    ),
)]
#[tracing::instrument(skip_all, fields(client_id = %client.client_id))]
pub async fn record_audit(
    State(state): State<AppState>,
    ServiceClient(client): ServiceClient,
    path: Result<Path<String>, PathRejection>,
    body: Result<Json<UnreadEntries>, JsonRejection>,
) -> Result<Response> {
    let client_id = path_params(path)?;
    if client.client_id != client_id {
        tracing::warn!(asked = client_id, "Client wrote another client's audit log");
        return Ok(error_message(
            StatusCode::FORBIDDEN,
            "access_denied",
            "a client may only record its own entries",
        ));
    }
    // Read now and not from the cache, so that taking the capability away applies at once.
    let allowed = state
        .db
        .clients()
        .get(&client_id)
        .await?
        .is_some_and(|client| client.may_append_audit());
    if !allowed {
        tracing::warn!("Client may not add to the audit log");
        return Ok(error_message(
            StatusCode::FORBIDDEN,
            "access_denied",
            "this client does not have the capability bastion:admin:audit:append",
        ));
    }

    let UnreadEntries { entries } = json_body(body)?;
    if entries.len() > MAX_AUDIT_ENTRIES {
        return Err(Error::invalid_request(format!(
            "a request has at most {MAX_AUDIT_ENTRIES} entries"
        )));
    }

    let audit = state.db.audit();
    let since = state.db.clock().now() - WINDOW;
    if audit.received_since(&client_id, since).await? >= ENTRIES_PER_WINDOW {
        tracing::warn!("Client has sent too many audit entries today");
        measure::audit_entries(&client_id, AuditEntries::Limited, entries.len());
        let mut response = error_message(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            format!("a client may record about {ENTRIES_PER_WINDOW} entries a day"),
        );
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, RETRY_AFTER);
        return Ok(response);
    }

    let mut received = Vec::with_capacity(entries.len());
    let mut results = Vec::with_capacity(entries.len());
    for entry in entries {
        results.push(match read(entry) {
            Ok(entry) => {
                received.push(identify(&state, &client_id, entry).await?);
                AuditResult::Recorded
            }
            Err(reason) => AuditResult::Refused { reason },
        });
    }
    let new = audit.receive(&client_id, &received).await?;

    let refused = results.len() - received.len();
    if refused > 0 {
        tracing::warn!(refused, "Refused audit entries");
    }
    measure::audit_entries(&client_id, AuditEntries::Recorded, new);
    measure::audit_entries(&client_id, AuditEntries::Repeated, received.len() - new);
    measure::audit_entries(&client_id, AuditEntries::Refused, refused);
    Ok(Json(RecordAuditResponse { results }).into_response())
}

/// One entry, or what is wrong with it.
fn read(entry: Value) -> Result<AuditEntry, String> {
    let entry: AuditEntry = serde_json::from_value(entry).map_err(|error| error.to_string())?;
    entry.check().map_err(|error| error.to_string())?;
    Ok(entry)
}

/// Say who acted, in words which will still make sense once they are gone.
async fn identify(
    state: &AppState,
    client_id: &str,
    entry: AuditEntry,
) -> Result<ReceivedAuditEntry> {
    let (actor_account, actor) = match &entry.actor {
        AuditActor::Name(name) => (None, name.clone()),
        AuditActor::Subject(subject) => match look_up(state, client_id, subject).await? {
            Some(found) => found,
            // It may have been deleted before the entry arrived.
            None => (None, subject.clone()),
        },
    };
    Ok(ReceivedAuditEntry {
        entry,
        actor_account,
        actor,
    })
}

/// The account which `subject` names, if it is one, and a label for it. `None` if Bastion has
/// nothing to add to the subject itself.
async fn look_up(
    state: &AppState,
    client_id: &str,
    subject: &str,
) -> Result<Option<(Option<AccountId>, String)>> {
    if let Ok(id) = subject.parse::<AccountId>() {
        let account = state.db.accounts().get_by_id(id).await?;
        return Ok(account.map(|account| (Some(id), account.email)));
    }
    if let Some(id) = subject
        .strip_prefix("token:")
        .and_then(|id| id.parse::<TokenId>().ok())
    {
        let token = state.db.client_tokens().get(id).await?;
        // No other client's tokens are good at this service.
        return Ok(token
            .filter(|token| token.client == client_id)
            .map(|token| (None, format!("client token {id} ({:?})", token.name))));
    }
    if let Some(id) = TrustedPublisher::id_from_subject(subject) {
        let publisher = state.db.trusted_publishers().get(id).await?;
        return Ok(publisher.map(|publisher| {
            let claims: Vec<_> = publisher
                .claims
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect();
            let issuer = &publisher.issuer;
            (None, format!("{issuer} publisher {}", claims.join(" ")))
        }));
    }
    Ok(None)
}

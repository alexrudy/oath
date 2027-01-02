//! The audit log, as the application's state writes it, and the page which shows it.

use axum::extract::{Query, State};
use axum::response::Html;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};

use super::access::Caller;
use super::middleware::AdminUser;
use crate::error::{Error, Result};
use crate::models::{AccountId, AuditAction, AuditCursor, AuditFilter, AuditSource};
use crate::server::AppState;
use crate::views::audit::{AuditDay, AuditView};

/// The most entries the audit page lists at a time.
const AUDIT_LIMIT: usize = 200;

impl AppState {
    /// [`bastion_web::auth::audit::AuditLog::record`].
    pub async fn audit(
        &self,
        caller: &Caller,
        action: AuditAction,
        target: impl Into<String>,
        detail: Option<String>,
    ) {
        self.access
            .audit_log()
            .record(caller, action, target, detail)
            .await;
    }

    /// [`bastion_web::auth::audit::AuditLog::account_label`].
    pub async fn account_label(&self, id: AccountId) -> String {
        self.access.audit_log().account_label(id).await
    }
}

/// Which part of the log to show. A field left empty in the form is the same as none.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditParams {
    /// A client's id for its service's entries, or [`BASTION`].
    pub service: String,
    /// Part of who acted.
    pub actor: String,
    /// The start of the action's name.
    pub action: String,
    /// Part of what it was done to.
    pub target: String,
    /// The first day to show, as `2027-01-31`.
    pub from: String,
    /// The last day to show.
    pub to: String,
    /// The time zone which `from` and `to` are days of. UTC if it is unknown.
    pub tz: String,
    /// Show the entries older than this, an [`AuditCursor`], and not the newest.
    #[serde(skip_serializing)]
    pub before: String,
}

/// The value of `service` for Bastion's own entries.
const BASTION: &str = "-";

impl AuditParams {
    fn filter(&self) -> Result<AuditFilter> {
        let set = |text: &str| Some(text.trim().to_owned()).filter(|text| !text.is_empty());
        let zone = TimeZone::get(&self.tz).unwrap_or(TimeZone::UTC);
        let day = |text: &str| -> Result<Option<Date>> {
            set(text)
                .map(|text| text.parse::<Date>())
                .transpose()
                .map_err(|_| Error::invalid_request("not a date"))
        };
        let start = |date: Date| {
            date.to_zoned_datetime(zone.clone())
                .map(|start| start.timestamp())
                .map_err(|_| Error::invalid_request("not a date"))
        };
        Ok(AuditFilter {
            service: set(&self.service).map(|service| match service.as_str() {
                BASTION => AuditSource::Bastion,
                _ => AuditSource::Client(service),
            }),
            actor: set(&self.actor),
            action: set(&self.action),
            target: set(&self.target),
            since: day(&self.from)?.map(start).transpose()?,
            until: day(&self.to)?
                .and_then(|date| date.tomorrow().ok())
                .map(start)
                .transpose()?,
        })
    }

    /// The filter as a query string, for the links to other pages. Empty if nothing is
    /// filtered.
    fn query(&self) -> String {
        let fields = [
            ("service", &self.service),
            ("actor", &self.actor),
            ("action", &self.action),
            ("target", &self.target),
            ("from", &self.from),
            ("to", &self.to),
        ];
        let mut query = form_urlencoded::Serializer::new(String::new());
        for (name, value) in fields {
            if !value.is_empty() {
                query.append_pair(name, value);
            }
        }
        if !self.from.is_empty() || !self.to.is_empty() {
            query.append_pair("tz", &self.tz);
        }
        query.finish()
    }
}

/// The audit page: the newest entries of the log which match the filter, and links back
/// through the rest.
pub async fn audit_page(
    State(state): State<AppState>,
    user: AdminUser,
    Query(params): Query<AuditParams>,
) -> Result<Html<String>> {
    let before = Some(params.before.as_str())
        .filter(|text| !text.is_empty())
        .map(str::parse::<AuditCursor>)
        .transpose()
        .map_err(|error| Error::invalid_request(error.to_string()))?;
    let audit = state.db.audit();
    let page = audit.page(&params.filter()?, before, AUDIT_LIMIT).await?;
    let mut services = audit.services().await?;
    // The one asked for stays chosen, even if all its entries have expired.
    if ![BASTION, ""].contains(&params.service.as_str()) && !services.contains(&params.service) {
        services.push(params.service.clone());
    }
    let query = params.query();
    state.templates.view(&AuditView {
        days: AuditDay::group(page.events),
        older: page.older.map(|cursor| cursor.to_string()),
        newest: before.is_none(),
        query,
        filter: params,
        services,
        user: &user,
        page: "audit",
    })
}

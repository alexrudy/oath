//! The audit log.

use jiff::tz::TimeZone;
use serde::Serialize;

use crate::auth::audit::AuditParams;
use crate::auth::middleware::AdminUser;
use crate::models::AuditEvent;
use crate::templates::View;

/// The audit log (`audit.html`).
#[derive(Debug, Serialize)]
pub struct AuditView<'a> {
    /// Some entries, newest first, by the day they happened.
    pub days: Vec<AuditDay>,
    /// What to ask for to see the entries before these, if there are any.
    pub older: Option<String>,
    /// Whether these are the newest entries.
    pub newest: bool,
    /// The filter as a query string, empty if nothing is filtered.
    pub query: String,
    /// The filter as the form shows it.
    pub filter: AuditParams,
    /// The clients whose services can be chosen.
    pub services: Vec<String>,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for AuditView<'_> {
    const TEMPLATE: &'static str = "audit.html";
}

/// The entries of one day, in UTC.
#[derive(Debug, Serialize)]
pub struct AuditDay {
    /// The day in words.
    pub date: String,
    /// Its entries, newest first.
    pub entries: Vec<AuditLine>,
}

/// An entry as the page lays it out.
#[derive(Debug, Serialize)]
pub struct AuditLine {
    #[serde(flatten)]
    event: AuditEvent,
    /// The time of day it happened.
    time: String,
    /// When it arrived, if that was late. It has the date only if the day differs.
    arrived: Option<String>,
    /// Who acted, without `actor_note`.
    actor_name: String,
    /// The credential or role which Bastion put in brackets after the actor's name.
    actor_note: Option<String>,
}

impl AuditDay {
    /// Group `events`, which are in order of time, by day.
    pub fn group(events: Vec<AuditEvent>) -> Vec<Self> {
        let mut days: Vec<Self> = Vec::new();
        for event in events {
            let at = event.at.to_zoned_datetime(TimeZone::UTC);
            let date = at.strftime("%A, %-d %B %Y").to_string();
            let arrived = event
                .received_at
                .filter(|_| event.arrived_late)
                .map(|received| {
                    let received = received.to_zoned_datetime(TimeZone::UTC);
                    let format = if received.date() == at.date() {
                        "%H:%M"
                    } else {
                        "%-d %B %H:%M"
                    };
                    received.strftime(format).to_string()
                });
            // A service's actor is in its own words, so it is left whole.
            let (actor_name, actor_note) = match split_note(&event.actor) {
                Some((name, note)) if event.client_id.is_none() => {
                    (name.to_owned(), Some(note.to_owned()))
                }
                _ => (event.actor.clone(), None),
            };
            let line = AuditLine {
                time: at.strftime("%H:%M").to_string(),
                arrived,
                actor_name,
                actor_note,
                event,
            };
            match days.last_mut() {
                Some(day) if day.date == date => day.entries.push(line),
                _ => days.push(Self {
                    date,
                    entries: vec![line],
                }),
            }
        }
        days
    }
}

/// Split `name (note)`, as [`bastion_web::auth::audit::AuditLog`] writes an actor.
fn split_note(actor: &str) -> Option<(&str, &str)> {
    actor.strip_suffix(')')?.split_once(" (")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bracketed_note_is_split_from_an_actor() {
        assert_eq!(
            split_note("registrar web (namespace prd, key k1)"),
            Some(("registrar web", "namespace prd, key k1"))
        );
        assert_eq!(split_note("user@example.com"), None);
    }
}

//! The page which lists what is going to expire, so that an administrator can replace it
//! first.
//!
//! It lists what a person has to replace: API tokens, registrars and their credentials.
//! Sessions, sign-in tokens and links are short-lived by design, and signing keys rotate by
//! themselves.

use axum::extract::State;
use axum::response::Html;
use jiff::{SignedDuration, Timestamp};

use super::middleware::AdminUser;
use crate::error::Result;
use crate::server::AppState;
use crate::views::expirations::{ExpirationRow, ExpirationsView};

/// What has less than this left is marked as urgent.
const URGENT: SignedDuration = SignedDuration::from_hours(24 * 7);

/// What has less than this left is marked as expiring soon.
const SOON: SignedDuration = SignedDuration::from_hours(24 * 14);

fn urgency(left: SignedDuration) -> &'static str {
    if left < URGENT {
        "urgent"
    } else if left < SOON {
        "soon"
    } else {
        "later"
    }
}

/// Everything which works at `now` and has an expiry, soonest first.
async fn upcoming(state: &AppState, now: Timestamp) -> Result<Vec<ExpirationRow>> {
    let mut found = Vec::new();
    let mut add = |at: Timestamp, kind, name, owner, href, last_used: Option<Option<Timestamp>>| {
        let left = at.duration_since(now);
        let row = ExpirationRow {
            kind,
            name,
            owner,
            href,
            expires_at: at.to_string(),
            days_left: left.as_hours() / 24,
            urgency: urgency(left),
            last_used_at: last_used.flatten().map(|at| at.to_string()),
            records_use: last_used.is_some(),
        };
        found.push((at, row));
    };

    // No token works while they are turned off, so none needs replacing.
    if state.config.api_tokens.enabled {
        for token in state.db.api_tokens().list().await? {
            if token.revoked_at.is_some() || token.expires_at <= now {
                continue;
            }
            add(
                token.expires_at,
                "API token",
                token.name,
                Some(state.account_label(token.account).await),
                format!("/account/{}#api-tokens", token.account),
                Some(token.last_used_at),
            );
        }
    }

    for registrar in state.db.registrars().list().await? {
        // The credentials of a registrar which has ended do not work either.
        if !registrar.is_active(now) {
            continue;
        }
        let href = format!("/registrars/{}", registrar.id);
        for credential in state.db.registrars().credentials(registrar.id).await? {
            if let Some(at) = credential.expires_at
                && credential.is_active(now)
            {
                add(
                    at,
                    "Registrar credential",
                    credential.name,
                    Some(registrar.name.clone()),
                    format!("{href}#credentials"),
                    Some(credential.last_used_at),
                );
            }
        }
        if let Some(at) = registrar.expires_at {
            add(at, "Registrar", registrar.name, None, href, None);
        }
    }

    found.sort_by_key(|(at, _)| *at);
    Ok(found.into_iter().map(|(_, row)| row).collect())
}

/// The expirations page.
pub async fn expirations_page(
    State(state): State<AppState>,
    user: AdminUser,
) -> Result<Html<String>> {
    let expirations = upcoming(&state, state.db.clock().now()).await?;
    state.templates.view(&ExpirationsView {
        expirations,
        user: &user,
        page: "expirations",
    })
}

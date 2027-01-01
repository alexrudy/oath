//! The page which lists what is going to expire, so that an administrator can replace it
//! first.
//!
//! It lists what a person has to replace: API tokens, client tokens, registrars and their
//! credentials.
//! Sessions, sign-in tokens and links are short-lived by design, and signing keys rotate by
//! themselves.

use std::collections::HashMap;

use axum::extract::State;
use axum::response::Html;
use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

use super::middleware::AdminUser;
use crate::error::Result;
use crate::models::{AccountId, RegistrarId};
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

/// What kind of thing expires, and whose it is.
#[derive(Debug, Clone)]
pub enum Source {
    /// An administrator's API token.
    ApiToken {
        /// The administrator.
        account: AccountId,
    },
    /// A token for one client.
    ClientToken {
        /// The id of the client.
        client: String,
        /// The client's name.
        client_name: String,
    },
    /// A credential of a registrar.
    Credential {
        /// The registrar.
        registrar: RegistrarId,
        /// The registrar's name.
        registrar_name: String,
    },
    /// A registrar itself.
    Registrar,
}

/// Something which stops working at a set time.
#[derive(Debug, Clone)]
pub struct Expiration {
    /// When it stops working.
    pub at: Timestamp,
    /// What it is.
    pub source: Source,
    /// Its id.
    pub id: Uuid,
    /// The name it was given.
    pub name: String,
    /// When it was last used, if ever. Not recorded for a registrar.
    pub last_used_at: Option<Timestamp>,
}

/// Everything which works at `now` and has an expiry, soonest first.
pub async fn upcoming(state: &AppState, now: Timestamp) -> Result<Vec<Expiration>> {
    let mut found = Vec::new();

    // No token works while they are turned off, so none needs replacing.
    if state.config.api_tokens.enabled {
        for token in state.db.api_tokens().list().await? {
            if token.revoked_at.is_none() && now < token.expires_at {
                found.push(Expiration {
                    at: token.expires_at,
                    source: Source::ApiToken {
                        account: token.account,
                    },
                    id: token.id.uuid(),
                    name: token.name,
                    last_used_at: token.last_used_at,
                });
            }
        }
    }

    if state.config.client_tokens.enabled {
        // Nor do the tokens of a disabled client work.
        let clients: HashMap<_, _> = state
            .db
            .clients()
            .list()
            .await?
            .into_iter()
            .filter(|client| client.disabled_at.is_none())
            .map(|client| (client.client_id, client.name))
            .collect();
        for token in state.db.client_tokens().list().await? {
            if token.works_at(now)
                && let Some(client_name) = clients.get(&token.client)
            {
                found.push(Expiration {
                    at: token.expires_at,
                    source: Source::ClientToken {
                        client_name: client_name.clone(),
                        client: token.client,
                    },
                    id: token.id.uuid(),
                    name: token.name,
                    last_used_at: token.last_used_at,
                });
            }
        }
    }

    for registrar in state.db.registrars().list().await? {
        // The credentials of a registrar which has ended do not work either.
        if !registrar.is_active(now) {
            continue;
        }
        for credential in state.db.registrars().credentials(registrar.id).await? {
            if let Some(at) = credential.expires_at
                && credential.is_active(now)
            {
                found.push(Expiration {
                    at,
                    source: Source::Credential {
                        registrar: registrar.id,
                        registrar_name: registrar.name.clone(),
                    },
                    id: credential.id,
                    name: credential.name,
                    last_used_at: credential.last_used_at,
                });
            }
        }
        if let Some(at) = registrar.expires_at {
            found.push(Expiration {
                at,
                source: Source::Registrar,
                id: registrar.id.uuid(),
                name: registrar.name,
                last_used_at: None,
            });
        }
    }

    found.sort_by_key(|item| item.at);
    Ok(found)
}

async fn row(state: &AppState, item: Expiration, now: Timestamp) -> ExpirationRow {
    let (kind, owner, href) = match &item.source {
        Source::ApiToken { account } => (
            "API token",
            Some(state.account_label(*account).await),
            format!("/account/{account}#api-tokens"),
        ),
        // The page has no list of the tokens, but names the client they are made for.
        Source::ClientToken {
            client,
            client_name,
        } => (
            "Client token",
            Some(client_name.clone()),
            format!("/clients/{client}/"),
        ),
        Source::Credential {
            registrar,
            registrar_name,
        } => (
            "Registrar credential",
            Some(registrar_name.clone()),
            format!("/registrars/{registrar}#credentials"),
        ),
        Source::Registrar => ("Registrar", None, format!("/registrars/{}", item.id)),
    };
    let left = item.at.duration_since(now);
    ExpirationRow {
        kind,
        name: item.name,
        owner,
        href,
        expires_at: item.at.to_string(),
        days_left: left.as_hours() / 24,
        urgency: urgency(left),
        last_used_at: item.last_used_at.map(|at| at.to_string()),
        records_use: !matches!(item.source, Source::Registrar),
    }
}

/// The expirations page.
pub async fn expirations_page(
    State(state): State<AppState>,
    user: AdminUser,
) -> Result<Html<String>> {
    let now = state.db.clock().now();
    let mut expirations = Vec::new();
    for item in upcoming(&state, now).await? {
        expirations.push(row(&state, item, now).await);
    }
    state.templates.view(&ExpirationsView {
        expirations,
        user: &user,
        page: "expirations",
    })
}

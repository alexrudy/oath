//! Trusted publishers and their ceilings.

use std::borrow::Cow;

use oath_grants::Schema;
use serde::Serialize;

use bastion_api::{ClaimRule, TrustedTokenInfo};

use super::grants::GrantFields;
use crate::auth::middleware::AdminUser;
use crate::lifetime::LIFETIME_PRINTER;
use crate::models::TrustedPublisher;
use crate::models::authorization::OAuthClient;
use crate::templates::View;

/// A trusted publisher on the client page, with what puts it over the client's ceiling.
#[derive(Debug, Serialize)]
pub struct PublisherRow {
    /// The publisher.
    #[serde(flatten)]
    pub publisher: TrustedPublisher,
    /// Why it is over the ceiling, if it is.
    pub over_ceiling: Option<String>,
}

/// The token exchanges a trusted publisher has handled (`publisher-activity.html`).
#[derive(Debug, Serialize)]
pub struct PublisherActivityView<'a> {
    /// The client the publisher belongs to.
    pub client: &'a OAuthClient,
    /// The publisher whose exchanges these are.
    pub publisher: &'a TrustedPublisher,
    /// The newest exchanges, newest first.
    pub exchanges: Vec<TrustedTokenInfo>,
    /// How many exchanges are on record, which may be more than are listed.
    pub total: usize,
    /// The administrator viewing the page.
    pub user: &'a AdminUser,
    /// The navigation entry to mark as current.
    pub page: &'static str,
}

impl View for PublisherActivityView<'_> {
    const TEMPLATE: &'static str = "publisher-activity.html";
}

/// The editable fields of a trusted publisher, as the form shows them.
#[derive(Debug, Default, Serialize)]
pub struct PublisherFields {
    /// The name of the trusted issuer.
    pub issuer: String,
    /// The claims a token must carry.
    pub claims: Vec<ClaimRule>,
    /// The scopes of the minted token.
    pub scope: Vec<String>,
    /// The grants of the minted token.
    pub grants: Vec<GrantFields>,
    /// How long the minted token lasts, as the person writes it.
    pub lifetime: String,
}

impl From<&TrustedPublisher> for PublisherFields {
    fn from(publisher: &TrustedPublisher) -> Self {
        Self {
            grants: publisher.grants.iter().map(GrantFields::from).collect(),
            issuer: publisher.issuer.to_string(),
            claims: publisher
                .claims
                .iter()
                .map(|(name, value)| ClaimRule {
                    key: name.to_string(),
                    value: value.to_string(),
                })
                .collect(),
            scope: publisher.scopes.to_vec_string(),
            lifetime: LIFETIME_PRINTER.unsigned_duration_to_string(&publisher.lifetime),
        }
    }
}

/// Trusted publisher registration form (`register-publisher.html`).
#[derive(Debug, Serialize)]
pub struct RegisterPublisherView<'a> {
    /// The client the publisher will belong to.
    pub client: &'a OAuthClient,
    /// What the form holds.
    pub fields: PublisherFields,
    /// The issuers this server trusts.
    pub issuers: Vec<String>,
    /// The client's grants schema, if it has one. Without one a publisher cannot have grants.
    pub schema: Option<Schema>,
    /// Why the last submission was refused.
    pub error: Option<Cow<'a, str>>,
    /// The form's CSRF token.
    pub csrf: String,
    /// The administrator viewing the page.
    pub user: &'a AdminUser,
    /// The navigation entry to mark as current.
    pub page: &'static str,
}

impl View for RegisterPublisherView<'_> {
    const TEMPLATE: &'static str = "register-publisher.html";
}

/// Trusted publisher edit form (`edit-publisher.html`).
#[derive(Debug, Serialize)]
pub struct EditPublisherView<'a> {
    /// The client the publisher belongs to.
    pub client: &'a OAuthClient,
    /// The publisher being edited.
    pub publisher: &'a TrustedPublisher,
    /// What the form holds.
    pub fields: PublisherFields,
    /// The issuers this server trusts.
    pub issuers: Vec<String>,
    /// The client's grants schema, if it has one. Without one a publisher cannot have grants.
    pub schema: Option<Schema>,
    /// Why the last submission was refused.
    pub error: Option<Cow<'a, str>>,
    /// The administrator viewing the page.
    pub user: &'a AdminUser,
    /// The form's CSRF token.
    pub csrf: String,
    /// The navigation entry to mark as current.
    pub page: &'static str,
}

impl View for EditPublisherView<'_> {
    const TEMPLATE: &'static str = "edit-publisher.html";
}

/// A client's publisher ceiling (`publisher-ceiling.html`).
#[derive(Debug, Serialize)]
pub struct PublisherCeilingView<'a> {
    /// The client whose ceiling this is.
    pub client: &'a OAuthClient,
    /// What the form holds.
    pub fields: CeilingFields,
    /// Whether the client has a ceiling stored, as opposed to the form's blank start.
    pub exists: bool,
    /// The issuers this server trusts, which a ceiling may name.
    pub enabled_issuers: Vec<String>,
    /// Why the last submission was refused.
    pub error: Option<Cow<'a, str>>,
    /// The form's CSRF token.
    pub csrf: String,
    /// The administrator viewing the page.
    pub user: &'a AdminUser,
    /// The navigation entry to mark as current.
    pub page: &'static str,
}

impl View for PublisherCeilingView<'_> {
    const TEMPLATE: &'static str = "publisher-ceiling.html";
}

/// The fields of the publisher ceiling form, as written.
#[derive(Debug, Clone, Default, Serialize)]
pub struct CeilingFields {
    /// Issuer names, separated by spaces.
    pub issuers: String,
    /// One claim a line, as `name=prefix`.
    pub claims: String,
    /// Seconds.
    pub max_lifetime: String,
    /// Scopes, separated by spaces.
    pub scopes: String,
}

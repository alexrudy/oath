//! Typed page views.
//!
//! Each struct here binds a template to its rendering context via the
//! [`View`] trait. Handlers build a view and render it
//! with [`Render::view`](crate::templates::Render::view); the field set is the
//! single source of truth for what the template receives, so a page can no
//! longer silently omit a variable (a CSRF token, an error message) the way
//! ad-hoc `context!` calls could.
//!
//! Recoverable form errors are modelled as a *successful* response: the handler
//! re-renders the same view with `error` set, rather than returning an
//! [`Err`](crate::error::Error). Unexpected/terminal errors return `Err` and are
//! rendered by the middleware in [`crate::server`].

use crate::models::RegistrationToken;
use secret::Secret;
use std::borrow::Cow;

use jiff::Timestamp;
use oath_grants::{Detail, Schema};
use oath_types::{Scope, ScopeSet};
use serde::Serialize;
use uuid::Uuid;

use bastion_api::{ClaimRule, RegistrationLinkInfo, TrustedTokenInfo};

use crate::auth::middleware::{AdminUser, AuthenticatedUser};
use crate::auth::tailscale::handlers::TailscaleLinkInfo;
use crate::models::account::AccountInfo;
use crate::models::authorization::{AuthorizationInfo, OAuthClient};
use crate::models::{ApiTokenInfo, TrustedPublisher};
use crate::scope::BastionScope as _;
use crate::templates::View;

/// Generic error page (`error.html`).
///
/// Rendered by the error-handling middleware for terminal/unexpected errors and
/// directly by handlers for expected, content-specific failures (e.g. an
/// invalid registration link) that want a tailored description and navbar.
#[derive(Debug, Serialize)]
pub struct ErrorView<'a> {
    /// Short error title.
    pub error: Cow<'a, str>,
    /// Optional longer description. Absent when `None` so the template's
    /// `{% if error_description is defined %}` guard behaves as before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_description: Option<Cow<'a, str>>,
    /// Authenticated user, when known, so the page renders the nav bar.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<&'a AuthenticatedUser>,
}

impl View for ErrorView<'_> {
    const TEMPLATE: &'static str = "error.html";
}

/// Not found page (`404.html`).
#[derive(Debug, Serialize)]
pub struct NotFoundView<'a> {
    #[serde(flatten)]
    pub error: ErrorView<'a>,
}

impl View for NotFoundView<'_> {
    const TEMPLATE: &'static str = "404.html";
}

/// Home page (`index.html`).
#[derive(Debug, Serialize)]
pub struct IndexView<'a> {
    pub user: Option<&'a AuthenticatedUser>,
}

impl View for IndexView<'_> {
    const TEMPLATE: &'static str = "index.html";
}

/// Login page (`login.html`).
///
/// The same view backs the initial `GET` and the wrong-password re-render; the
/// only difference is `error` and the HTTP status the handler attaches.
#[derive(Debug, Serialize)]
pub struct LoginView<'a> {
    pub passwords_allowed: bool,
    pub recovery_enabled: bool,
    pub error: Option<Cow<'a, str>>,
    pub return_to: Option<&'a str>,
    pub csrf: String,
    /// Whether to offer signing in with Tailscale.
    pub tailscale: bool,
}

impl View for LoginView<'_> {
    const TEMPLATE: &'static str = "login.html";
}

/// Registration page (`register.html`), also used for "add passkey" and
/// "set password" flows. Inline validation errors re-render this view.
#[derive(Debug, Serialize)]
pub struct RegisterView<'a> {
    pub create: bool,
    /// `"password"` or `"passkey"`.
    pub mode: &'a str,
    pub needs_password: bool,
    pub email: &'a str,
    pub token: RegistrationToken,
    pub error: Option<Cow<'a, str>>,
    pub csrf: String,
    pub return_to: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<&'a AuthenticatedUser>,
}

impl View for RegisterView<'_> {
    const TEMPLATE: &'static str = "register.html";
}

/// "Check your email" confirmation page (`forgot.html`).
#[derive(Debug, Serialize)]
pub struct ForgotView<'a> {
    /// `"password"` or `"passkey"`.
    pub mode: &'a str,
}

impl View for ForgotView<'_> {
    const TEMPLATE: &'static str = "forgot.html";
}

/// An application the account has authorized, as its page lists it.
#[derive(Debug, Serialize)]
pub struct AuthorizedApplication {
    pub id: Uuid,
    pub client_name: String,
    pub granted_at: Timestamp,
    pub last_used: Timestamp,
    /// Described as the consent page described them.
    pub scopes: Vec<ScopeInfo>,
}

impl From<AuthorizationInfo> for AuthorizedApplication {
    fn from(authorization: AuthorizationInfo) -> Self {
        Self {
            id: authorization.id,
            client_name: authorization.client_name,
            granted_at: authorization.granted_at,
            last_used: authorization.last_used,
            scopes: authorization.scopes.iter().map(ScopeInfo::new).collect(),
        }
    }
}

/// Account management page (`account.html`).
#[derive(Debug, Serialize)]
pub struct AccountView<'a> {
    pub account: AccountInfo,
    /// What the account holds in each client. Only an administrator can change it.
    pub access: Vec<AccountAccessRow>,
    pub authorizations: Vec<AuthorizedApplication>,
    pub user: &'a AuthenticatedUser,
    pub page: &'static str,
    pub passwords_allowed: bool,
    pub csrf: String,
    /// Only on an administrator's own page.
    pub api_tokens: Option<ApiTokensSection>,
    /// Only when signing in with Tailscale is on, or the account has identities linked.
    pub tailscale: Option<TailscaleSection>,
}

impl View for AccountView<'_> {
    const TEMPLATE: &'static str = "account.html";
}

/// The Tailscale part of an account page (`tailscale-section.html`).
#[derive(Debug, Serialize)]
pub struct TailscaleSection {
    pub enabled: bool,
    pub links: Vec<TailscaleLinkInfo>,
    /// Whether this session may unlink: it signed in with the account's own credential.
    pub can_change: bool,
    /// Whether this session may link the device it is on: also, it is the person's own page.
    pub can_link: bool,
}

/// The API tokens part of an account page, as an administrator sees it
/// (`api-tokens-section.html`).
#[derive(Debug, Serialize)]
pub struct ApiTokensSection {
    /// Whether these are the signed-in administrator's own, who alone may add to them.
    pub own: bool,
    /// The tokens which still work.
    pub tokens: Vec<ApiTokenInfo>,
    pub enabled: bool,
    pub signed_in_recently: bool,
    pub default_ttl: String,
    pub max_ttl: String,
}

/// A new API token, shown once (`api-token.html`).
#[derive(Debug, Serialize)]
pub struct ApiTokenView<'a> {
    pub token: &'a str,
    pub info: &'a ApiTokenInfo,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for ApiTokenView<'_> {
    const TEMPLATE: &'static str = "api-token.html";
}

/// Admin account listing page (`accounts.html`).
#[derive(Debug, Serialize)]
pub struct AccountsView<'a> {
    pub accounts: Vec<AccountInfo>,
    pub user: &'a AdminUser,
    pub page: &'static str,
    pub csrf: String,
}

impl View for AccountsView<'_> {
    const TEMPLATE: &'static str = "accounts.html";
}

/// A single account row (`account-list-item.html`), returned by HTMX toggles.
#[derive(Debug, Serialize)]
pub struct AccountListItemView<'a> {
    pub account: AccountInfo,
    pub user: &'a AuthenticatedUser,
}

impl View for AccountListItemView<'_> {
    const TEMPLATE: &'static str = "account-list-item.html";
}

/// The account detail block (`account-detail-section.html`), returned by HTMX
/// toggles on the detail page.
#[derive(Debug, Serialize)]
pub struct AccountDetailView<'a> {
    pub account: AccountInfo,
    pub user: &'a AuthenticatedUser,
}

impl View for AccountDetailView<'_> {
    const TEMPLATE: &'static str = "account-detail-section.html";
}

/// A generated registration/reset link page (`registration-link.html`).
#[derive(Debug, Serialize)]
pub struct RegistrationLinkView<'a> {
    /// `"Registration"` or `"Reset"`.
    pub kind: &'static str,
    pub link: RegistrationLinkInfo,
    pub origin: &'a str,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for RegistrationLinkView<'_> {
    const TEMPLATE: &'static str = "registration-link.html";
}

/// A scope as the consent page shows it.
#[derive(Debug, Serialize)]
pub struct ScopeInfo {
    pub name: String,

    /// What it lets the client do, for the scopes Bastion interprets. The rest
    /// are the client's own, and the page can only name them.
    pub description: Option<&'static str>,
}

impl ScopeInfo {
    pub fn new(scope: &Scope) -> Self {
        Self {
            name: scope.to_string(),
            description: scope.consent_description(),
        }
    }
}

/// OAuth2 consent page (`authorize.html`).
#[derive(Debug, Serialize)]
pub struct AuthorizeView<'a> {
    pub user: &'a AuthenticatedUser,
    pub client_id: &'a str,
    /// What a client which registered itself says its name is. Nobody verified it, so the
    /// page says so. `None` for a client an administrator provisioned.
    pub unverified_name: Option<&'a str>,
    pub redirect_uri: &'a str,
    pub state: Option<&'a str>,
    pub scope: Option<&'a ScopeSet>,
    /// The resource servers the tokens are for, if the client named any.
    pub resources: &'a [String],
    pub scopes: Vec<ScopeInfo>,
    pub nonce: Option<&'a str>,
    pub code_challenge: Option<&'a str>,
    pub code_challenge_method: Option<&'a str>,
    pub csrf: String,
}

impl View for AuthorizeView<'_> {
    const TEMPLATE: &'static str = "authorize.html";
}

/// The request a person is asked to answer on the device page.
#[derive(Debug, Serialize)]
pub struct DeviceRequestInfo {
    /// The code, as the device shows it
    pub user_code: Secret,
    pub client_name: String,
    /// The resource servers the tokens are for, if the device named any.
    pub resources: Vec<String>,
    pub scopes: Vec<ScopeInfo>,
}

/// Device page (`device.html`): the form for the code, or the request for that code.
#[derive(Debug, Serialize)]
pub struct DeviceView<'a> {
    pub user: &'a AuthenticatedUser,
    /// Why the code was not accepted
    pub error: Option<&'a str>,
    /// The request to answer. The page asks for a code when there is none.
    pub request: Option<DeviceRequestInfo>,
    pub csrf: String,
}

impl View for DeviceView<'_> {
    const TEMPLATE: &'static str = "device.html";
}

/// What a person decided about a device (`device-done.html`).
#[derive(Debug, Serialize)]
pub struct DeviceDoneView<'a> {
    pub user: &'a AuthenticatedUser,
    pub client_name: &'a str,
    pub allowed: bool,
}

impl View for DeviceDoneView<'_> {
    const TEMPLATE: &'static str = "device-done.html";
}

/// OAuth client registration form (`register-client.html`).
#[derive(Debug, Serialize)]
pub struct RegisterClientView<'a> {
    pub error: Option<Cow<'a, str>>,
    pub csrf: String,
    pub user: &'a AdminUser,
}

impl View for RegisterClientView<'_> {
    const TEMPLATE: &'static str = "register-client.html";
}

/// A trusted publisher on the client page, with what puts it over the client's ceiling.
#[derive(Debug, Serialize)]
pub struct PublisherRow {
    #[serde(flatten)]
    pub publisher: TrustedPublisher,
    /// Why it is over the ceiling, if it is.
    pub over_ceiling: Option<String>,
}

/// OAuth client view (`client.html`).
#[derive(Debug, Serialize)]
pub struct ClientView<'a> {
    pub client: &'a OAuthClient,
    /// The settings form: as stored, or as submitted if that was refused.
    pub fields: ClientFields,
    pub error: Option<Cow<'a, str>>,
    pub publishers: Vec<PublisherRow>,
    /// What the client's managers may configure for its publishers, if they may.
    pub ceiling: Option<bastion_api::PublisherCeiling>,
    /// The client's grants schema, if it has one.
    pub schema: Option<Schema>,
    /// The accounts which hold grants or roles in this client.
    pub accounts: Vec<AccountAccessRow>,
    pub user: &'a AdminUser,
    pub page: &'static str,
    pub csrf: String,
}

impl View for ClientView<'_> {
    const TEMPLATE: &'static str = "client.html";
}

/// The editable fields of a client, as the form shows them.
#[derive(Debug, Serialize)]
pub struct ClientFields {
    pub name: String,
    pub domains: Vec<String>,
    pub service_scopes: Vec<String>,
    /// The resource servers the client may ask for tokens for.
    pub resources: Vec<String>,
    /// Whether the client may issue device codes.
    pub device: bool,
}

impl From<&OAuthClient> for ClientFields {
    fn from(client: &OAuthClient) -> Self {
        Self {
            name: client.name.clone(),
            domains: client.domains.clone(),
            service_scopes: client.service_scopes.to_vec_string(),
            resources: client.resources.clone(),
            device: client.may_use_device_flow(),
        }
    }
}

/// OAuth client listing page (`clients.html`).
#[derive(Debug, Serialize)]
pub struct ClientsView<'a> {
    pub clients: Vec<OAuthClient>,
    pub user: &'a AdminUser,
    pub page: &'static str,
    pub csrf: String,
}

impl View for ClientsView<'_> {
    const TEMPLATE: &'static str = "clients.html";
}

/// One-time client secret display (`client-secret.html`).
#[derive(Debug, Serialize)]
pub struct ClientSecretView<'a> {
    pub client_id: &'a str,
    pub client_secret: &'a str,
    /// What kind of secret it is.
    pub label: &'static str,
    pub heading: &'static str,
    pub user: &'a AdminUser,
}

impl View for ClientSecretView<'_> {
    const TEMPLATE: &'static str = "client-secret.html";
}

/// The token exchanges a trusted publisher has handled (`publisher-activity.html`).
#[derive(Debug, Serialize)]
pub struct PublisherActivityView<'a> {
    pub client: &'a OAuthClient,
    pub publisher: &'a TrustedPublisher,
    /// The newest exchanges, newest first.
    pub exchanges: Vec<TrustedTokenInfo>,
    /// How many exchanges are on record, which may be more than are listed.
    pub total: usize,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for PublisherActivityView<'_> {
    const TEMPLATE: &'static str = "publisher-activity.html";
}

/// The audit log (`audit.html`).
#[derive(Debug, Serialize)]
pub struct AuditView<'a> {
    /// The newest entries, newest first.
    pub events: Vec<crate::models::AuditEvent>,
    /// How many entries are on record, which may be more than are listed.
    pub total: usize,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for AuditView<'_> {
    const TEMPLATE: &'static str = "audit.html";
}

pub const LIFETIME_PRINTER: jiff::fmt::friendly::SpanPrinter =
    jiff::fmt::friendly::SpanPrinter::new();

pub const LIFETIME_PARSER: jiff::fmt::friendly::SpanParser = jiff::fmt::friendly::SpanParser::new();

/// The editable fields of a trusted publisher, as the form shows them.
#[derive(Debug, Default, Serialize)]
pub struct PublisherFields {
    pub issuer: String,
    pub claims: Vec<ClaimRule>,
    pub scope: Vec<String>,
    pub grants: Vec<GrantFields>,
    pub lifetime: String,
}

/// One grant, as a row of the publisher form.
#[derive(Debug, Default, Clone, Serialize)]
pub struct GrantFields {
    pub kind: String,
    pub pattern: String,
    pub actions: Vec<String>,
}

impl From<&Detail> for GrantFields {
    fn from(detail: &Detail) -> Self {
        Self {
            kind: detail.kind.clone(),
            pattern: detail.identifier.clone(),
            actions: detail.actions.clone(),
        }
    }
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
    pub client: &'a OAuthClient,
    pub fields: PublisherFields,
    pub issuers: Vec<String>,
    /// The client's grants schema, if it has one. Without one a publisher cannot have grants.
    pub schema: Option<Schema>,
    pub error: Option<Cow<'a, str>>,
    pub csrf: String,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for RegisterPublisherView<'_> {
    const TEMPLATE: &'static str = "register-publisher.html";
}

/// Trusted publisher edit form (`edit-publisher.html`).
#[derive(Debug, Serialize)]
pub struct EditPublisherView<'a> {
    pub client: &'a OAuthClient,
    pub publisher: &'a TrustedPublisher,
    pub fields: PublisherFields,
    pub issuers: Vec<String>,
    /// The client's grants schema, if it has one. Without one a publisher cannot have grants.
    pub schema: Option<Schema>,
    pub error: Option<Cow<'a, str>>,
    pub user: &'a AdminUser,
    pub csrf: String,
    pub page: &'static str,
}

impl View for EditPublisherView<'_> {
    const TEMPLATE: &'static str = "edit-publisher.html";
}

// ----------------------------------------------------------------------------
// Registrars
// ----------------------------------------------------------------------------

/// A registrar, as a row of a list or the head of its page.
#[derive(Debug, Serialize)]
pub struct RegistrarSummary {
    pub id: String,
    pub name: String,
    pub namespaces: String,
    pub operations: String,
    /// `active`, `expired` or `revoked`.
    pub status: &'static str,
    /// When it ends or ended, if it does.
    pub status_detail: Option<String>,
    pub created_at: String,
    /// How many clients are in its namespaces.
    pub clients: usize,
}

/// The registrars page (`registrars.html`).
#[derive(Debug, Serialize)]
pub struct RegistrarsView<'a> {
    pub registrars: Vec<RegistrarSummary>,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for RegistrarsView<'_> {
    const TEMPLATE: &'static str = "registrars.html";
}

/// The form for a new registrar (`register-registrar.html`).
#[derive(Debug, Serialize)]
pub struct RegisterRegistrarView<'a> {
    pub error: Option<Cow<'a, str>>,
    pub fields: RegistrarFields,
    pub csrf: String,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for RegisterRegistrarView<'_> {
    const TEMPLATE: &'static str = "register-registrar.html";
}

/// The form which edits a registrar's operations and ceiling (`edit-registrar.html`).
#[derive(Debug, Serialize)]
pub struct EditRegistrarView<'a> {
    pub error: Option<Cow<'a, str>>,
    pub registrar: RegistrarSummary,
    pub fields: RegistrarFields,
    pub csrf: String,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for EditRegistrarView<'_> {
    const TEMPLATE: &'static str = "edit-registrar.html";
}

/// What the new registrar form holds, so a refused form is filled in again.
#[derive(Debug, Serialize)]
pub struct RegistrarFields {
    pub name: String,
    pub namespaces: Vec<String>,
    pub rotate_secret: bool,
    pub publishers: bool,
    pub delete: bool,
    pub service_scopes: Vec<String>,
    pub device: bool,
    pub resources: Vec<String>,
    pub redirect_hosts: Vec<String>,
    pub confidential: bool,
    pub public: bool,
    pub service_secret: bool,
    pub expires_in_days: String,
    pub credential_days: String,
}

impl Default for RegistrarFields {
    fn default() -> Self {
        Self {
            name: String::new(),
            namespaces: Vec::new(),
            rotate_secret: false,
            publishers: false,
            delete: false,
            service_scopes: Vec::new(),
            device: false,
            resources: Vec::new(),
            redirect_hosts: Vec::new(),
            confidential: true,
            public: false,
            service_secret: false,
            expires_in_days: String::new(),
            credential_days: "90".to_owned(),
        }
    }
}

/// One credential of a registrar.
#[derive(Debug, Serialize)]
pub struct CredentialRow {
    pub id: String,
    pub name: String,
    pub status: String,
    pub active: bool,
    pub last_used: Option<String>,
}

/// One client in a registrar's namespaces.
#[derive(Debug, Serialize)]
pub struct RegistrarClientRow {
    pub client_id: String,
    pub name: String,
    pub confidential: bool,
    /// Whether it has a secret or a service secret, which enabling would replace.
    pub has_secret: bool,
    pub disabled_reason: Option<String>,
    pub disabled: bool,
    /// What puts it over the registrar's ceiling now, if anything.
    pub over_ceiling: Option<String>,
}

/// A registrar's page (`registrar.html`).
#[derive(Debug, Serialize)]
pub struct RegistrarView<'a> {
    pub registrar: RegistrarSummary,
    pub ceiling_service_scopes: String,
    pub ceiling_capabilities: String,
    pub ceiling_resources: String,
    pub ceiling_redirect_hosts: String,
    pub ceiling_kinds: String,
    pub credentials: Vec<CredentialRow>,
    pub clients: Vec<RegistrarClientRow>,
    pub csrf: String,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for RegistrarView<'_> {
    const TEMPLATE: &'static str = "registrar.html";
}

/// The page which says what revoking a registrar would do (`revoke-registrar.html`).
#[derive(Debug, Serialize)]
pub struct RevokeRegistrarView<'a> {
    pub registrar: RegistrarSummary,
    pub clients: Vec<String>,
    pub csrf: String,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for RevokeRegistrarView<'_> {
    const TEMPLATE: &'static str = "revoke-registrar.html";
}

/// A registrar's credential, shown once (`registrar-secret.html`).
#[derive(Debug, Serialize)]
pub struct RegistrarSecretView<'a> {
    pub registrar_id: String,
    pub registrar_name: String,
    pub namespaces: String,
    pub credential_name: String,
    pub expires: String,
    pub credential: &'a str,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for RegistrarSecretView<'_> {
    const TEMPLATE: &'static str = "registrar-secret.html";
}

// ----------------------------------------------------------------------------
// Grants
// ----------------------------------------------------------------------------

/// One kind of a grants schema, as a row of its form.
#[derive(Debug, Default, Clone, Serialize)]
pub struct KindFields {
    pub name: String,
    /// The name of the matcher, such as `repository`.
    pub pattern: String,
    /// The actions, in the order they are written.
    pub actions: Vec<String>,
}

/// The editable fields of a grants schema, as the form shows them.
#[derive(Debug, Default, Clone, Serialize)]
pub struct SchemaFields {
    pub kinds: Vec<KindFields>,
    pub default_kind: String,
    /// The roles a person's record may hold, as one line of names the form can edit.
    pub roles: String,
}

impl From<&Schema> for SchemaFields {
    fn from(schema: &Schema) -> Self {
        Self {
            kinds: schema
                .kinds()
                .map(|(name, kind)| KindFields {
                    name: name.to_owned(),
                    pattern: kind.pattern.as_str().to_owned(),
                    actions: kind.actions.clone(),
                })
                .collect(),
            default_kind: schema.default_name().unwrap_or_default().to_owned(),
            roles: schema.roles().collect::<Vec<_>>().join(" "),
        }
    }
}

/// The matchers a kind may use, for a form to offer.
pub const PATTERN_KINDS: [&str; 3] = ["repository", "dns-host", "name-prefix"];

/// A client's publisher ceiling (`publisher-ceiling.html`).
#[derive(Debug, Serialize)]
pub struct PublisherCeilingView<'a> {
    pub client: &'a OAuthClient,
    pub fields: CeilingFields,
    /// Whether the client has a ceiling stored, as opposed to the form's blank start.
    pub exists: bool,
    /// The issuers this server trusts, which a ceiling may name.
    pub enabled_issuers: Vec<String>,
    pub error: Option<Cow<'a, str>>,
    pub csrf: String,
    pub user: &'a AdminUser,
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

/// A client's grants schema (`grants-schema.html`).
#[derive(Debug, Serialize)]
pub struct GrantsSchemaView<'a> {
    pub client: &'a OAuthClient,
    pub fields: SchemaFields,
    /// Whether the client has a schema stored, as opposed to the form's blank start.
    pub exists: bool,
    pub patterns: [&'static str; 3],
    pub error: Option<Cow<'a, str>>,
    pub csrf: String,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for GrantsSchemaView<'_> {
    const TEMPLATE: &'static str = "grants-schema.html";
}

/// One grant of one publisher, as a row of the overview.
#[derive(Debug, Serialize)]
pub struct GrantRow {
    pub client_id: String,
    pub client_name: String,
    pub publisher_id: String,
    pub issuer: String,
    pub claims: Vec<ClaimRule>,
    pub kind: String,
    pub pattern: String,
    pub actions: Vec<String>,
}

/// The grants overview (`grants.html`).
#[derive(Debug, Serialize)]
pub struct GrantsView<'a> {
    pub rows: Vec<GrantRow>,
    /// The clients which have publishers with grants, for the filter to offer.
    pub clients: Vec<(String, String)>,
    pub kinds: Vec<String>,
    pub filter_client: String,
    pub filter_kind: String,
    pub filter_target: String,
    /// Publishers which hold no grants at all.
    pub without_grants: usize,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for GrantsView<'_> {
    const TEMPLATE: &'static str = "grants.html";
}

/// An empty row of the grants editor, offered when the person adds a grant (`grant-row.html`).
#[derive(Debug, Serialize)]
pub struct GrantRowView<'a> {
    pub client: &'a OAuthClient,
    pub schema: &'a Schema,
    pub grant: GrantFields,
}

impl View for GrantRowView<'_> {
    const TEMPLATE: &'static str = "grant-row.html";
}

/// The actions of one kind as checkboxes, offered when the person picks a kind
/// (`grant-actions.html`).
#[derive(Debug, Serialize)]
pub struct GrantActionsView<'a> {
    pub actions: &'a [String],
    pub selected: &'a [String],
}

impl View for GrantActionsView<'_> {
    const TEMPLATE: &'static str = "grant-actions.html";
}

/// An empty kind of the schema editor, offered when the person adds one (`schema-kind.html`).
#[derive(Debug, Serialize)]
pub struct SchemaKindView<'a> {
    pub client_id: &'a str,
    pub patterns: [&'static str; 3],
    pub kind: KindFields,
}

impl View for SchemaKindView<'_> {
    const TEMPLATE: &'static str = "schema-kind.html";
}

/// An empty action input, offered when the person adds an action to a kind
/// (`schema-action.html`).
#[derive(Debug, Serialize)]
pub struct SchemaActionView {}

impl View for SchemaActionView {
    const TEMPLATE: &'static str = "schema-action.html";
}

// ----------------------------------------------------------------------------
// Grants and roles of accounts
// ----------------------------------------------------------------------------

/// What one account may do in one client, as a line of a list.
#[derive(Debug, Serialize)]
pub struct AccountAccessRow {
    pub account_id: String,
    /// What names the account: its display name, else its email address.
    pub account_label: String,
    pub client_id: String,
    pub client_name: String,
    pub grants: Vec<GrantFields>,
    pub roles: Vec<String>,
}

/// A client an account may be given access in, with the schema that says what it may be given.
#[derive(Debug, Serialize)]
pub struct AccessClient {
    pub client_id: String,
    pub client_name: String,
    /// Whether the account has a record there already.
    pub has_record: bool,
}

/// The access of one account, across clients (`account-access.html`).
#[derive(Debug, Serialize)]
pub struct AccountAccessView<'a> {
    pub account: AccountInfo,
    pub records: Vec<AccountAccessRow>,
    /// The clients with a grants schema, for adding a record.
    pub clients: Vec<AccessClient>,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for AccountAccessView<'_> {
    const TEMPLATE: &'static str = "account-access.html";
}

/// The editor for one account's record in one client (`account-access-edit.html`).
#[derive(Debug, Serialize)]
pub struct AccountAccessEditView<'a> {
    pub account: AccountInfo,
    pub client: &'a OAuthClient,
    /// The client's grants schema, if it has one.
    pub schema: Option<&'a Schema>,
    /// The roles Bastion defines, which no schema lists.
    pub bastion_roles: [&'static str; 1],
    pub grants: Vec<GrantFields>,
    /// The roles the record holds.
    pub roles: Vec<String>,
    /// Whether a record is stored, so that it may be deleted.
    pub exists: bool,
    pub error: Option<Cow<'a, str>>,
    pub csrf: String,
    pub user: &'a AdminUser,
    pub page: &'static str,
}

impl View for AccountAccessEditView<'_> {
    const TEMPLATE: &'static str = "account-access-edit.html";
}

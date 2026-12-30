//! What a person is asked to allow: the consent and device pages.

use secret::Secret;

use oath_types::{Scope, ScopeSet};
use serde::Serialize;

use crate::auth::middleware::AuthenticatedUser;
use crate::scope::BastionScope as _;
use crate::templates::View;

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
    /// When the person signed in, if the client asked how lately they did. The form sends it
    /// back, so that an older session cannot give the answer.
    pub signed_in_since: Option<i64>,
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

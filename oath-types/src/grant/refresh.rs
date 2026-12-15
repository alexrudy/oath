//! RFC 6749 §6 — Refresh Token grant.

use secret::Secret;

use crate::scopes::ScopeSet;

use super::{ClientCredentials, IntoFields};

/// Request a new access token using a refresh token.
#[derive(Debug, Clone)]
pub struct RefreshRequest {
    /// The refresh token used to obtain a new access token.
    pub refresh_token: Secret,

    /// Optionally narrow the requested scopes.
    pub scope: Option<ScopeSet>,

    /// The resource servers the tokens are for (RFC 8707). Each is sent as its own
    /// `resource` field; a server may accept only one.
    pub resources: Vec<String>,

    /// Client credentials for the authorization code request.
    pub client_credentials: Option<ClientCredentials>,
}

impl RefreshRequest {
    /// Build a new refresh request from a stored refresh token.
    pub fn new(refresh_token: Secret) -> Self {
        Self {
            refresh_token,
            scope: None,
            resources: Vec::new(),
            client_credentials: None,
        }
    }

    /// Optionally set the client credentials for the authorization code request.
    pub fn client_credentials(mut self, client_credentials: ClientCredentials) -> Self {
        self.client_credentials = Some(client_credentials);
        self
    }

    /// Optionally narrow the requested scopes.
    ///
    /// Per RFC 6749 §6, the requested scope MUST NOT include any scope
    /// not originally granted; if omitted, the server treats it as
    /// equivalent to the original grant.
    pub fn scope(mut self, scope: ScopeSet) -> Self {
        self.scope = Some(scope);
        self
    }

    /// Ask for tokens for `resource` (RFC 8707): an absolute URI with no fragment.
    ///
    /// May be called more than once; a server may accept only one resource.
    pub fn resource(mut self, resource: impl Into<String>) -> Self {
        self.resources.push(resource.into());
        self
    }
}

impl IntoFields for RefreshRequest {
    fn into_fields(self) -> Vec<(&'static str, String)> {
        let mut fields = Vec::with_capacity(3);
        fields.push(("grant_type", "refresh_token".to_owned()));
        fields.push(("refresh_token", self.refresh_token.revealed().to_owned()));
        if let Some(scope) = self.scope {
            fields.push(("scope", scope.to_string()));
        }
        for resource in self.resources {
            fields.push(("resource", resource));
        }
        if let Some(client_credentials) = self.client_credentials {
            fields.push(("client_id", client_credentials.client_id.to_string()));
            if let Some(client_secret) = client_credentials
                .client_secret
                .as_ref()
                .map(Secret::revealed)
            {
                fields.push(("client_secret", client_secret.to_string()));
            }
        }
        fields
    }
}

use crate::{ScopeSet, token::TokenKind};
use secret::Secret;

use super::IntoFields;

/// Token Exchange grant request (RFC 8693 §2.1).
#[derive(Debug, Clone)]
pub struct TokenExchangeGrantRequest {
    /// Resource for the token exchange grant request.
    pub resource: Option<String>,

    /// Audience for the token exchange grant request.
    pub audience: Option<String>,

    /// Scope for the token exchange grant request.
    pub scope: Option<ScopeSet>,

    /// Subject token for the token exchange grant request.
    pub subject_token: Secret,

    /// Subject token type for the token exchange grant request.
    pub subject_token_type: TokenKind,
}

impl IntoFields for TokenExchangeGrantRequest {
    fn into_fields(self) -> Vec<(&'static str, String)> {
        let mut fields = Vec::with_capacity(6);

        fields.push((
            "grant_type",
            "urn:ietf:params:oauth:grant-type:token-exchange".to_owned(),
        ));
        if let Some(resource) = self.resource {
            fields.push(("resource", resource));
        }
        if let Some(audience) = self.audience {
            fields.push(("audience", audience));
        }
        if let Some(scope) = self.scope {
            fields.push(("scope", scope.to_string()));
        }

        fields.push(("subject_token", self.subject_token.revealed().to_owned()));
        fields.push(("subject_token_type", self.subject_token_type.to_string()));

        fields
    }
}

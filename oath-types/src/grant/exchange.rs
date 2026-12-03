use crate::{ScopeSet, token::TokenKind};
use secret::Secret;

use super::IntoFields;

/// Token Exchange grant request (RFC 8693 §4).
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
        let mut fields = Vec::with_capacity(5);

        fields.push(("resource", self.resource.unwrap_or_default()));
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

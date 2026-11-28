//! Signed-in users: the [`AppUser`] handlers see, the in-memory
//! [`InMemoryUserStore`](oath::server::InMemoryUserStore) of profiles, and the identity resolver that
//! fills it from ID tokens.

use std::fmt;

use oath::server::{Identity, IdentityError, IdentityResolver, ProviderId};
use oath_types::token::IdentityClaims;
use serde::{Deserialize, Serialize};

/// An authenticated user.
///
/// Users are identified by `(provider, username)`: OIDC `sub` claims are
/// only unique per provider. [`Display`](fmt::Display) renders the user
/// for logs as `Alice (google:1234)`, or `google:1234` without a display
/// name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AppUser {
    /// The provider the user signed in with.
    pub provider: ProviderId,
    /// The user's identifier at that provider (the OIDC `sub`).
    pub username: String,
    /// A human-readable name from the ID token, if the provider sent one.
    pub display_name: Option<String>,
}

impl AppUser {
    /// Creates a new [`AppUser`] without a display name.
    pub fn new(provider: ProviderId, username: String) -> Self {
        Self {
            provider,
            username,
            display_name: None,
        }
    }

    /// Sets the display name.
    pub fn with_display_name(mut self, name: Option<String>) -> Self {
        self.display_name = name;
        self
    }
}

impl fmt::Display for AppUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.display_name {
            Some(name) => write!(f, "{name} ({}:{})", self.provider, self.username),
            None => write!(f, "{}:{}", self.provider, self.username),
        }
    }
}

/// What [`InMemoryUserStore`](oath::server::InMemoryUserStore) remembers about each user.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserProfile {
    /// A human-readable name: the ID token's `name`, else
    /// `preferred_username`, else `email`.
    pub display_name: Option<String>,
}

/// What the user store keeps about a user. Apps with richer records than
/// [`UserProfile`] implement this so [`crate::auth::CurrentUser`] can
/// work with them.
pub trait Profile {
    /// The name to show for the user, if known.
    fn display_name(&self) -> Option<&str>;
}

impl Profile for UserProfile {
    fn display_name(&self) -> Option<&str> {
        self.display_name.as_deref()
    }
}

impl UserProfile {
    /// Pick a display name from ID token claims.
    pub fn from_claims(claims: &IdentityClaims) -> Self {
        let display_name = [&claims.name, &claims.preferred_username, &claims.email]
            .into_iter()
            .flatten()
            .map(|value| value.trim())
            .find(|value| !value.is_empty())
            .map(str::to_owned);
        Self { display_name }
    }
}

/// Default identity resolver: the username is the `sub` from the
/// `id_token`, and the profile records a display name from its claims.
/// The provider is tracked alongside the username by the session and the
/// user store.
pub fn identity_resolver() -> IdentityResolver<UserProfile> {
    IdentityResolver::new(|tokens| async move {
        let claims = tokens.claims.ok_or(IdentityError::MissingIdToken)?;
        Ok(Identity {
            data: UserProfile::from_claims(&claims),
            username: claims.sub.clone(),
        })
    })
}

#[cfg(test)]
mod tests {
    use oath::server::{InMemoryUserStore, UserStore as _};

    use super::*;

    fn google() -> ProviderId {
        ProviderId::new("google").unwrap()
    }

    #[tokio::test]
    async fn store_keeps_providers_apart() {
        let store = InMemoryUserStore::new();
        let okta = ProviderId::new("okta").unwrap();
        let profile = UserProfile {
            display_name: Some("Alice".into()),
        };

        store.put(&google(), "abc", &profile).await.unwrap();
        assert_eq!(store.get(&google(), "abc").await.unwrap(), Some(profile));
        assert!(store.get(&okta, "abc").await.unwrap().is_none());
    }

    #[test]
    fn display_includes_name_when_known() {
        let user = AppUser::new(google(), "abc".into());
        assert_eq!(user.to_string(), "google:abc");
        let user = user.with_display_name(Some("Alice".into()));
        assert_eq!(user.to_string(), "Alice (google:abc)");
    }

    fn claims(json: serde_json::Value) -> IdentityClaims {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn display_name_falls_back_through_claims() {
        let cases = [
            (
                serde_json::json!({ "aud":"", "sub": "1", "name": "Alice", "preferred_username": "alice", "email": "a@x"}),
                Some("Alice"),
            ),
            (
                serde_json::json!({"aud":"", "sub": "1", "name": " ", "preferred_username": "alice"}),
                Some("alice"),
            ),
            (
                serde_json::json!({"aud":"", "sub": "1", "email": "alice@example.com"}),
                Some("alice@example.com"),
            ),
            (serde_json::json!({ "aud":"", "sub": "1"}), None),
        ];
        for (json, expected) in cases {
            assert_eq!(
                UserProfile::from_claims(&claims(json.clone()))
                    .display_name
                    .as_deref(),
                expected,
                "{json}"
            );
        }
    }
}

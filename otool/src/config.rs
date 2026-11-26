//! Configuration for otool-based applications.

use std::{collections::BTreeMap, fmt};

use cookie::Key;
use jiff::{Span, ToSpan};
use oath::server::ProviderId;
pub use oath::{provider::OAuthProviderConfig, server::OAuth2RouterConfig};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::store::StoreConfig;

/// A base64-encoded key used for signing session cookies.
#[derive(Clone)]
pub struct B64Key(Vec<u8>);

impl B64Key {
    /// Creates a new `B64Key` from the given data.
    pub fn new(data: Vec<u8>) -> Self {
        Self(data)
    }

    /// Encodes the key as a base64 string.
    pub fn encode(&self) -> String {
        data_encoding::BASE64_NOPAD.encode(&self.0)
    }
}

impl fmt::Debug for B64Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "B64Key(...)")
    }
}

impl Serialize for B64Key {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.encode())
    }
}

impl<'de> Deserialize<'de> for B64Key {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s: String = serde::Deserialize::deserialize(deserializer)?;
        let bytes = data_encoding::BASE64_NOPAD
            .decode(s.as_bytes())
            .map_err(|e| serde::de::Error::custom(e))?;
        Ok(Self(bytes))
    }
}

impl From<B64Key> for Key {
    fn from(b64: B64Key) -> Self {
        Key::from(&b64.0)
    }
}

/// Configuration for the session management system.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionsConfig {
    /// The time-to-live for session cookies.
    pub ttl: Span,

    /// The secret key used for signing session cookies.
    pub key: B64Key,

    /// Should the cookie be marked as secure
    pub secure: bool,

    /// Where sessions and user profiles are stored (`[sessions.store]`).
    /// Defaults to memory.
    pub store: StoreConfig,
}

impl Default for SessionsConfig {
    fn default() -> Self {
        Self {
            ttl: 48.hours(),
            key: B64Key(Key::generate().master().to_vec()),
            secure: true,
            store: StoreConfig::default(),
        }
    }
}

/// The OAuth providers an app signs users in with.
///
/// Meant to be `#[serde(flatten)]`ed into an app's top-level config:
///
/// ```toml
/// # A single provider, mounted at /auth/login and /auth/callback.
/// [provider]
/// client_id = "..."
///
/// # Additional providers, mounted at /auth/<id>/login and
/// # /auth/<id>/callback.
/// [providers.google]
/// client_id = "..."
///
/// # Which provider serves /auth/login. Defaults to [provider], or the
/// # only configured provider. Without one, /auth/login lists them all.
/// default_provider = "google"
/// ```
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProvidersConfig {
    /// The original single provider, registered as
    /// [`ProviderId::default`] and mounted at `{prefix}/login` and
    /// `{prefix}/callback` so existing redirect URIs keep working. It is
    /// always the default provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<OAuthProviderConfig>,

    /// Providers by id, mounted at `{prefix}/{id}/login` and
    /// `{prefix}/{id}/callback`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub providers: BTreeMap<ProviderId, OAuthProviderConfig>,

    /// Which provider serves `{prefix}/login`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_provider: Option<ProviderId>,
}

/// [`ProvidersConfig`] is inconsistent.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum ProvidersConfigError {
    /// Neither `[provider]` nor any `[providers.<id>]` is configured.
    #[error("no OAuth providers configured: set [provider] or [providers.<id>]")]
    NoProviders,

    /// `[providers.default]` collides with `[provider]`'s id.
    #[error("[providers.{0}] can't be combined with [provider], which uses that id")]
    ReservedId(ProviderId),

    /// `default_provider` names a provider that isn't configured.
    #[error("default_provider {0:?} is not a configured provider")]
    UnknownDefault(ProviderId),

    /// `default_provider` is set alongside `[provider]`.
    #[error("default_provider {0:?} conflicts with [provider], which is always the default")]
    DefaultConflict(ProviderId),
}

impl ProvidersConfig {
    /// Check the configuration is consistent.
    pub fn validate(&self) -> Result<(), ProvidersConfigError> {
        if self.provider.is_none() && self.providers.is_empty() {
            return Err(ProvidersConfigError::NoProviders);
        }
        let root = ProviderId::default();
        if self.provider.is_some() && self.providers.contains_key(&root) {
            return Err(ProvidersConfigError::ReservedId(root));
        }
        if let Some(default) = &self.default_provider {
            if self.provider.is_some() && *default != root {
                return Err(ProvidersConfigError::DefaultConflict(default.clone()));
            }
            if self.provider.is_none() && !self.providers.contains_key(default) {
                return Err(ProvidersConfigError::UnknownDefault(default.clone()));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider() -> OAuthProviderConfig {
        serde_json::from_value(serde_json::json!({
            "provider_name": "Test",
            "client_id": "client",
            "endpoints": { "issuer": "https://issuer.example.com" },
        }))
        .unwrap()
    }

    fn id(s: &str) -> ProviderId {
        ProviderId::new(s).unwrap()
    }

    #[test]
    fn validate() {
        let mut cfg = ProvidersConfig::default();
        assert_eq!(cfg.validate(), Err(ProvidersConfigError::NoProviders));

        cfg.provider = Some(provider());
        assert_eq!(cfg.validate(), Ok(()));

        cfg.providers.insert(id("google"), provider());
        assert_eq!(cfg.validate(), Ok(()));

        cfg.default_provider = Some(id("google"));
        assert_eq!(
            cfg.validate(),
            Err(ProvidersConfigError::DefaultConflict(id("google")))
        );

        cfg.default_provider = None;
        cfg.providers.insert(ProviderId::default(), provider());
        assert_eq!(
            cfg.validate(),
            Err(ProvidersConfigError::ReservedId(ProviderId::default()))
        );

        let mut cfg = ProvidersConfig::default();
        cfg.providers.insert(id("google"), provider());
        cfg.default_provider = Some(id("okta"));
        assert_eq!(
            cfg.validate(),
            Err(ProvidersConfigError::UnknownDefault(id("okta")))
        );
    }
}

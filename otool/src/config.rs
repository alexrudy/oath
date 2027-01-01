//! Configuration for otool-based applications.

use std::{
    collections::BTreeMap,
    fmt, io,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
};

use cookie::Key;
use jiff::{Span, ToSpan};
use oath::server::ProviderId;
pub use oath::{provider::OAuthProviderConfig, server::OAuth2RouterConfig};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use service_config::Loaded;
use thiserror::Error;

use crate::store::StoreConfig;

/// Load an app's configuration.
///
/// Reads the file at `path` (format chosen by extension, e.g. TOML), if
/// given, then lets `{PREFIX}_*` environment variables override it (see
/// [`env_source`]). With no `path`, the environment is the only source.
///
/// Settings which `T` doesn't know are ignored, and named beside the configuration for the
/// caller to report. `{PREFIX}_CONFIG` isn't one of them, as it may name the file itself.
pub fn load<T: DeserializeOwned>(
    env_prefix: &str,
    path: Option<&Path>,
) -> Result<Loaded<T>, ::config::ConfigError> {
    let mut builder = ::config::Config::builder();
    if let Some(path) = path {
        builder = builder.add_source(::config::File::from(path));
    }
    let settings = builder
        .add_source(Settings(env_source(env_prefix)))
        .build()?;
    service_config::deserialize(settings)
}

/// The environment without `{PREFIX}_CONFIG`, which is for the command line.
#[derive(Debug, Clone)]
struct Settings(::config::Environment);

impl ::config::Source for Settings {
    fn clone_into_box(&self) -> Box<dyn ::config::Source + Send + Sync> {
        Box::new(self.clone())
    }

    fn collect(&self) -> Result<::config::Map<String, ::config::Value>, ::config::ConfigError> {
        let mut settings = self.0.collect()?;
        settings.remove("config");
        Ok(settings)
    }
}

/// `{PREFIX}_*` environment variables, with `__` separating nested keys:
/// with the prefix `OTUNNEL`, `OTUNNEL_SERVER__BIND_ADDR` is
/// `server.bind_addr`, and `OTUNNEL_PROVIDERS__GOOGLE__CLIENT_ID` is
/// `providers.google.client_id`.
///
/// Values stay strings (no type guessing), so numeric client ids aren't
/// turned into integers. Keys are lowercased, which matches provider ids
/// (always lowercase): `…__GOOGLE__…` configures `[providers.google]`.
pub fn env_source(prefix: &str) -> ::config::Environment {
    ::config::Environment::with_prefix(prefix)
        .prefix_separator("_")
        .separator("__")
}

/// Where the HTTP listener binds (`[server]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    /// The address to bind the server to.
    pub bind_addr: SocketAddr,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0),
        }
    }
}

impl ServerConfig {
    /// Bind a TCP listener on [`bind_addr`](Self::bind_addr) and log where
    /// it's listening.
    pub async fn bind(&self) -> io::Result<tokio::net::TcpListener> {
        let listener = tokio::net::TcpListener::bind(self.bind_addr)
            .await
            .map_err(|error| {
                io::Error::new(error.kind(), format!("binding {}: {error}", self.bind_addr))
            })?;
        tracing::info!("listening on {}", listener.local_addr()?);
        Ok(listener)
    }
}

/// A base64-encoded key used for signing session cookies, with or without padding.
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
        let mut s: String = serde::Deserialize::deserialize(deserializer)?;
        // `openssl rand -base64 64` pads its output and wraps it onto a second line.
        s.retain(|c| !c.is_ascii_whitespace());
        let encoding = if s.ends_with('=') {
            data_encoding::BASE64
        } else {
            data_encoding::BASE64_NOPAD
        };
        let bytes = encoding
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom)?;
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

    /// Where sessions and user profiles are stored (`[sessions.store]`).
    /// Defaults to memory.
    pub store: StoreConfig,
}

impl Default for SessionsConfig {
    fn default() -> Self {
        Self {
            ttl: 48.hours(),
            key: B64Key(Key::generate().master().to_vec()),
            store: StoreConfig::default(),
        }
    }
}

/// The OAuth providers an app signs users in with.
///
/// An app's top-level config has these three fields itself, and makes this from them. With
/// `#[serde(flatten)]` instead, [`load`] couldn't report unknown settings:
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
    fn the_variable_naming_the_file_is_not_a_setting() {
        let vars = [("APP_CONFIG", "app.toml"), ("APP_SERVER__BIND", "x")];
        let env = env_source("APP").source(Some(
            vars.map(|(k, v)| (k.to_owned(), v.to_owned()))
                .into_iter()
                .collect(),
        ));
        let settings = ::config::Source::collect(&Settings(env)).unwrap();
        assert_eq!(settings.keys().collect::<Vec<_>>(), ["server.bind"]);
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

    /// The documented way to make a key is `openssl rand -base64 64`, which pads its output
    /// and wraps it onto a second line.
    #[test]
    fn a_session_key_may_be_padded_and_wrapped() {
        let bytes = [7; 64];
        let padded = data_encoding::BASE64.encode(&bytes);
        assert!(padded.ends_with("=="));
        let wrapped = format!("{}\n{}\n", &padded[..64], &padded[64..]);
        let unpadded = padded.trim_end_matches('=');

        for key in [unpadded, &padded, &wrapped] {
            let key: B64Key = serde_json::from_value(key.into())
                .unwrap_or_else(|error| panic!("{key:?}: {error}"));
            assert_eq!(key.0, bytes);
        }
        for key in ["not base64!", "AAAA=", "AA==AA"] {
            assert!(
                serde_json::from_value::<B64Key>(key.into()).is_err(),
                "{key:?}"
            );
        }
    }
}

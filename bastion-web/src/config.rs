//! The parts of the configuration which this crate reads.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use oath_types::ScopeSet;
use serde::{Deserialize, Serialize};

/// Settings for registrars.
///
/// ```toml
/// [registrar.files]
/// prd = "/etc/bastion/ceilings/prd"
/// ```
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RegistrarConfig {
    /// Namespaces whose ceilings are read from files rather than from the registrar, each with
    /// everything inside it, and the directory whose `*.toml` files hold them.
    pub files: BTreeMap<String, PathBuf>,
}

/// Where Bastion finds its signing and cookie keys on startup.
///
/// Keys already in the database are always used as-is. For any key that is
/// missing, Bastion downloads it from `storage` when configured, and otherwise
/// (or when the storage backend has no such file) generates a new one. Keys
/// obtained either way are saved in the database.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct KeysConfig {
    /// Storage backend to download missing keys from. Unset by default, so
    /// keys are generated in process.
    pub storage: Option<KeyStorageConfig>,

    /// RSA key size in bits for generated signing keys.
    pub bits: usize,

    /// How long a signing key stays the newest one before a new one is made.
    ///
    /// Bastion keeps three signing keys: the previous, current and next. Each rotation
    /// makes a new next key and drops the oldest, so a key signs tokens for one
    /// interval and stays published for one more. `0s` turns rotation off.
    #[serde(with = "humantime_serde")]
    pub rotation_interval: Duration,
}

impl Default for KeysConfig {
    fn default() -> Self {
        Self {
            storage: None,
            bits: 2048,
            rotation_interval: Duration::from_secs(30 * 24 * 60 * 60),
        }
    }
}

/// A storage backend holding key files (PEM), and where to find them.
///
/// ```toml
/// [keys.storage]
/// bucket = "secrets"
/// signing_key = "bastion/signing.pem"
/// cookie_key = "bastion/cookie.pem"
///
/// [keys.storage.backend.local]
/// path = "/etc/bastion"
/// ```
///
/// (The local backend keeps a bucket's files under `{path}/{bucket}/b/`.)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyStorageConfig {
    /// The storage backend.
    pub backend: storage::StorageConfig,

    /// Bucket holding the key files.
    pub bucket: String,

    /// Path of the PKCS#8 PEM RSA signing key within the bucket.
    #[serde(default = "default_signing_key_path")]
    pub signing_key: camino::Utf8PathBuf,

    /// Path of the cookie key PEM (as written by `bastion keys generate`)
    /// within the bucket.
    #[serde(default = "default_cookie_key_path")]
    pub cookie_key: camino::Utf8PathBuf,
}

/// How the pages present this server.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SiteConfig {
    /// The name shown on pages.
    pub name: String,
    /// The icon shown on pages.
    pub icon: String,
    /// The environment badge
    pub environment: Option<String>,
}

impl Default for SiteConfig {
    fn default() -> Self {
        Self {
            name: String::from("Bastion OAuth"),
            icon: String::from("🏰"),
            environment: None,
        }
    }
}

/// Administrators' API tokens: see [`crate::auth::api_tokens`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiTokensConfig {
    /// Whether API tokens can be created and used. Off by default.
    pub enabled: bool,

    /// The longest a token may be created to last.
    #[serde(with = "humantime_serde")]
    pub max_ttl: Duration,
}

impl Default for ApiTokensConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_ttl: Duration::from_hours(24 * 90),
        }
    }
}

/// Tokens for one client each, with scopes and grants of their own: see `CLIENT_TOKENS.md`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientTokensConfig {
    /// Whether client tokens can be created and used. Off by default.
    pub enabled: bool,

    /// The longest a token may be created to last.
    #[serde(with = "humantime_serde")]
    pub max_ttl: Duration,
}

impl Default for ClientTokensConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_ttl: Duration::from_hours(24 * 365),
        }
    }
}

/// The local access token: see `bastion`'s `bootstrap` module.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BootstrapConfig {
    /// Whether to write a token for local scripts. Off by default.
    pub enabled: bool,

    /// Where to write the token. A relative path is beside the database.
    pub token_file: PathBuf,

    /// The administrative scopes of the token, separated by spaces.
    pub scopes: ScopeSet,

    /// How long a token lasts, at most an hour. It is replaced in the file at half
    /// this, and revoked at the end.
    #[serde(with = "humantime_serde")]
    pub ttl: Duration,

    /// Refuse a local access token unless the request comes from this machine:
    /// from a loopback address, or over a unix domain socket
    pub require_local: Option<bool>,

    /// Where `require_local` reads the client's address from
    pub client_addr: ClientAddrConfig,
}

impl Default for BootstrapConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            token_file: PathBuf::from("bastion.token"),
            scopes: "bastion:admin:clients bastion:admin:accounts"
                .parse()
                .unwrap(),
            ttl: Duration::from_hours(1),
            require_local: None,
            client_addr: ClientAddrConfig::default(),
        }
    }
}

/// Where to read a client's address from.
///
/// All but `connection` trust a header, so only use them when Bastion is reachable
/// only through a reverse proxy which sets or overwrites it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ClientAddrConfig {
    /// The connection itself. A request with forwarding headers is refused, since
    /// a proxy is evidently in front.
    #[default]
    Connection,
    /// The `for` of the rightmost `Forwarded` record.
    Forwarded,
    /// The rightmost value of `X-Forwarded-For`.
    XForwardedFor,
    /// A header which holds the address, such as `X-Real-IP`.
    TrustedHeader {
        /// The header's name.
        header: String,
    },
}

fn default_signing_key_path() -> camino::Utf8PathBuf {
    camino::Utf8PathBuf::from("signing-key.pem")
}

fn default_cookie_key_path() -> camino::Utf8PathBuf {
    camino::Utf8PathBuf::from("cookie-key.pem")
}

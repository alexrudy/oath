//! Configuration for Bastion OAuth2 provider

use crate::db::DatabaseConfig;
use crate::{
    db::Database,
    error::{Error, Result},
    mail::{DatabaseMailer, Mailer},
};
pub use bastion_publishing::config::TrustedPublishingConfig;
pub use bastion_web::config::{
    ApiTokensConfig, BootstrapConfig, ClientAddrConfig, ClientTokensConfig, KeysConfig,
    RegistrarConfig, SiteConfig,
};
use bastion_web::lifetime::MAX_TOKEN_LIFETIME;
pub use bastion_web::oauth::token::TokenSettings;
use serde::{Deserialize, Serialize};
use service_config::Loaded;
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

/// Main configuration for Bastion
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Server configuration
    pub server: ServerConfig,

    /// Database configuration
    pub database: DatabaseConfig,

    /// Where signing and cookie keys come from when the database has none
    pub keys: KeysConfig,

    /// WebAuthn configuration
    pub webauthn: WebAuthnConfig,

    /// OAuth2 configuration
    pub oauth: OAuthConfig,

    /// Account registration configuration
    pub registration: RegistrationConfig,

    /// Trusted publishing configuration
    pub trusted: TrustedPublishingConfig,

    /// Site configuration
    pub site: SiteConfig,

    /// Mail Configuration
    pub mail: MailConfig,

    /// Console and file logging
    pub tracing: telemetry::TracingConfig,

    /// A token for local scripts to administer Bastion with
    pub bootstrap: BootstrapConfig,

    /// The API documentation
    pub docs: DocsConfig,

    /// Administrators' API tokens
    pub api_tokens: ApiTokensConfig,

    /// Tokens for one client each
    pub client_tokens: ClientTokensConfig,

    /// Signing in with Tailscale
    pub tailscale: TailscaleConfig,

    /// Settings for registrars
    pub registrar: RegistrarConfig,
}

/// `BASTION_*` environment variables, with `__` separating nested keys, so that
/// `BASTION_SERVER__PORT` is `server.port` and `BASTION_TRACING__CONSOLE__FILTER` is
/// `tracing.console.filter`. Same convention as ott, ogateway and otunnel.
fn env_source() -> config::Environment {
    config::Environment::with_prefix("BASTION")
        .prefix_separator("_")
        .separator("__")
}

impl Config {
    /// Install the configured tracing subscriber. Keep the guard alive until
    /// exit so file output is flushed.
    pub fn init_tracing(&self) -> Result<telemetry::TracingGuard> {
        self.tracing
            .init(crate::cli::SERVICE)
            .map_err(|e| Error::config(e.to_string()))
    }

    /// Load configuration from a file, overridden by `BASTION_*` environment variables.
    ///
    /// Settings Bastion doesn't know are ignored, and named beside the configuration.
    pub fn from_file(path: impl Into<PathBuf>) -> Result<Loaded<Self>> {
        config::Config::builder()
            .add_source(config::File::from(path.into()))
            .add_source(Settings(env_source()))
            .build()
            .and_then(service_config::deserialize)
            .map_err(|e| Error::config(e.to_string()))
    }
}

/// The environment without the variables of `bastion apply`, which aren't settings.
#[derive(Debug, Clone)]
struct Settings(config::Environment);

impl config::Source for Settings {
    fn clone_into_box(&self) -> Box<dyn config::Source + Send + Sync> {
        Box::new(self.clone())
    }

    fn collect(
        &self,
    ) -> std::result::Result<config::Map<String, config::Value>, config::ConfigError> {
        let mut settings = self.0.collect()?;
        for argument in [
            "url",
            "namespace",
            "registrar_token",
            "registrar_token_file",
            "registrar_key_file",
            "issuer",
        ] {
            settings.remove(argument);
        }
        Ok(settings)
    }
}

/// Server configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    /// Whether to listen on `host` and `port`
    pub tcp: bool,

    /// Host to bind to
    pub host: String,

    /// Port to bind to
    pub port: u16,

    /// A unix domain socket to listen on too. Anyone in its group can connect.
    pub socket: Option<PathBuf>,

    /// Serve the sockets systemd passes in (socket activation), TCP or unix,
    /// instead of binding `host`, `port` and `socket`
    pub systemd: bool,

    /// Public origin URL (must be HTTPS in production)
    pub origin: String,

    /// Where to serve metrics for Prometheus, at `/metrics`. Nobody signs in to read them, so
    /// keep this private. Without it there are none.
    pub metrics_address: Option<SocketAddr>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            tcp: true,
            host: "127.0.0.1".to_string(),
            port: 3000,
            socket: None,
            systemd: false,
            origin: "http://localhost:3000".to_string(),
            metrics_address: None,
        }
    }
}

/// Registration link configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrationConfig {
    #[serde(default = "default_new_account_ttl", with = "humantime_serde")]
    pub new_account_ttl: Duration,

    #[serde(default = "default_reset_account_ttl", with = "humantime_serde")]
    pub reset_account_ttl: Duration,

    #[serde(default = "default_new_passkey_ttl", with = "humantime_serde")]
    pub add_passkey_ttl: Duration,

    #[serde(default = "default_reset_password_ttl", with = "humantime_serde")]
    pub password_reset_ttl: Duration,

    #[serde(default)]
    pub allow_insecure: bool,

    #[serde(default)]
    pub allow_password_accounts: bool,

    /// Whether people may ask for a reset link on the forgot page (default: off). When off,
    /// the login page hides its recovery button and `POST /forgot` refuses every request.
    /// Resets which an administrator starts are not affected.
    #[serde(default)]
    pub recovery_enabled: bool,

    /// How many wrong passwords an account may get before it is refused further tries
    /// (default: 10). `0` turns the limit off. A browser which has signed in to the account
    /// before is counted on its own, so that others cannot lock it out.
    #[serde(default = "default_password_guess_limit")]
    pub password_guess_limit: u32,

    /// How long the wrong passwords count, from the first (default: 15 minutes)
    #[serde(default = "default_password_guess_window", with = "humantime_serde")]
    pub password_guess_window: Duration,

    /// How many wrong codes a registration or reset link may get before it is refused further
    /// tries (default: 10). `0` turns the limit off.
    #[serde(default = "default_code_guess_limit")]
    pub code_guess_limit: u32,

    /// How long the wrong codes count, from the first (default: 15 minutes)
    #[serde(default = "default_code_guess_window", with = "humantime_serde")]
    pub code_guess_window: Duration,

    /// How many reset mails the forgot page sends an account (default: 3). `0` turns the limit
    /// off. Resets which an administrator starts are not counted.
    #[serde(default = "default_recovery_mail_limit")]
    pub recovery_mail_limit: u32,

    /// How long the reset mails count, from the first (default: 15 minutes)
    #[serde(default = "default_recovery_mail_window", with = "humantime_serde")]
    pub recovery_mail_window: Duration,
}

impl Default for RegistrationConfig {
    fn default() -> Self {
        Self {
            new_account_ttl: default_new_account_ttl(),
            reset_account_ttl: default_reset_account_ttl(),
            add_passkey_ttl: default_new_passkey_ttl(),
            password_reset_ttl: default_reset_password_ttl(),
            allow_insecure: false,
            allow_password_accounts: false,
            recovery_enabled: false,
            password_guess_limit: default_password_guess_limit(),
            password_guess_window: default_password_guess_window(),
            code_guess_limit: default_code_guess_limit(),
            code_guess_window: default_code_guess_window(),
            recovery_mail_limit: default_recovery_mail_limit(),
            recovery_mail_window: default_recovery_mail_window(),
        }
    }
}

fn default_password_guess_limit() -> u32 {
    10
}

fn default_password_guess_window() -> Duration {
    Duration::from_mins(15)
}

fn default_code_guess_limit() -> u32 {
    10
}

fn default_code_guess_window() -> Duration {
    Duration::from_mins(15)
}

fn default_recovery_mail_limit() -> u32 {
    3
}

fn default_recovery_mail_window() -> Duration {
    Duration::from_mins(15)
}

fn default_new_account_ttl() -> Duration {
    Duration::from_hours(24 * 7)
}

fn default_reset_account_ttl() -> Duration {
    Duration::from_mins(15)
}

fn default_new_passkey_ttl() -> Duration {
    Duration::from_mins(10)
}

fn default_reset_password_ttl() -> Duration {
    Duration::from_mins(30)
}

/// WebAuthn configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebAuthnConfig {
    /// Relying Party name
    pub rp_name: String,

    /// Relying Party ID (domain)
    pub rp_id: String,

    /// Origin URL (must match server origin)
    pub origin: String,

    /// Session timeout
    #[serde(default = "default_session_timeout", with = "humantime_serde")]
    pub session_timeout: Duration,

    /// Session Cleanup
    #[serde(default = "default_session_cleanup", with = "humantime_serde")]
    pub session_cleanup: Duration,
}

fn default_session_cleanup() -> Duration {
    Duration::from_hours(12)
}

fn default_session_timeout() -> Duration {
    Duration::from_mins(10)
}

impl Default for WebAuthnConfig {
    fn default() -> Self {
        Self {
            rp_name: "Bastion OAuth".to_string(),
            rp_id: "localhost".to_string(),
            origin: "http://localhost:3000".to_string(),
            session_timeout: default_session_timeout(),
            session_cleanup: default_session_cleanup(),
        }
    }
}

/// OAuth2 configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthConfig {
    /// Issuer URL
    pub issuer: String,

    /// Access token lifetime (default: 12 hours)
    #[serde(default = "default_access_token_ttl", with = "humantime_serde")]
    pub access_token_ttl: Duration,

    /// Refresh token lifetime (default: 14 days)
    #[serde(default = "default_refresh_token_ttl", with = "humantime_serde")]
    pub refresh_token_ttl: Duration,

    /// Authorization code lifetime (default: 10 minutes)
    #[serde(default = "default_authorization_code_ttl", with = "humantime_serde")]
    pub authorization_code_ttl: Duration,

    /// How long a device code and its user code last (default: 15 minutes)
    #[serde(default = "default_device_code_ttl", with = "humantime_serde")]
    pub device_code_ttl: Duration,

    /// The least time a device waits between polls of the token endpoint (default: 5
    /// seconds). A device which polls sooner is told to slow down, and waits 5 seconds
    /// longer from then on.
    #[serde(default = "default_device_poll_interval", with = "humantime_serde")]
    pub device_poll_interval: Duration,

    /// How many wrong user codes an account may enter on the device page before it is
    /// refused further tries (default: 5). `0` turns the limit off.
    #[serde(default = "default_device_guess_limit")]
    pub device_guess_limit: u32,

    /// How long the wrong guesses count, from an account's first (default: 15 minutes)
    #[serde(default = "default_device_guess_window", with = "humantime_serde")]
    pub device_guess_window: Duration,

    /// ID token lifetime (default: 1 hour)
    #[serde(default = "default_id_token_ttl", with = "humantime_serde")]
    pub id_token_ttl: Duration,

    /// Not used (default: 1 hour)
    #[serde(default = "default_grant_token_ttl", with = "humantime_serde")]
    pub grant_token_ttl: Duration,

    /// Not used: see [`RegistrationConfig`] for how long links last (default: 7 days)
    #[serde(default = "default_registration_link_ttl", with = "humantime_serde")]
    pub registration_link_ttl: Duration,

    /// Who may register a client without an administrator (RFC 7591). Off by default.
    #[serde(default)]
    pub registration: ClientRegistrationConfig,
}

/// Who may register an OAuth client by themselves (RFC 7591): see
/// `reference/DYNAMIC_REGISTRATION.md`.
///
/// Both ways may be on. A request with a bearer token is judged by the token alone, and one
/// without is judged by the network.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
// An unknown key is an error, so that a misspelled `tailscale` can't let more people register.
#[serde(default, deny_unknown_fields)]
pub struct ClientRegistrationConfig {
    /// Let an administrator register with a bearer token holding `bastion:admin:clients`: the
    /// "initial access token" of RFC 7591. With no bearer and no `network`, a signed-in
    /// administrator may also.
    pub token: bool,

    /// Let a request register with no credential if its address is in `allowed_cidrs`.
    pub network: bool,

    /// For `network`: the addresses a request may come from, such as `100.64.0.0/10`, which is
    /// the range Tailscale uses.
    pub allowed_cidrs: Vec<String>,

    /// For `network`: also ask Tailscale about the request's address, and require a node of one
    /// of `tailscale.allowed_tailnets`. Needs `tailscale.enabled`.
    pub tailscale: bool,

    /// For `network`: where to read the client's address from. All but `connection` trust a
    /// header, so only use them when Bastion is reachable only through a reverse proxy which
    /// **replaces** it.
    pub client_addr: ClientAddrConfig,
}

fn default_access_token_ttl() -> Duration {
    Duration::from_hours(12)
}

fn default_refresh_token_ttl() -> Duration {
    Duration::from_hours(24 * 14)
}

fn default_authorization_code_ttl() -> Duration {
    Duration::from_mins(10)
}

fn default_device_code_ttl() -> Duration {
    Duration::from_mins(15)
}

fn default_device_poll_interval() -> Duration {
    Duration::from_secs(5)
}

fn default_device_guess_limit() -> u32 {
    5
}

fn default_device_guess_window() -> Duration {
    Duration::from_mins(15)
}

fn default_id_token_ttl() -> Duration {
    Duration::from_hours(1)
}

fn default_grant_token_ttl() -> Duration {
    Duration::from_hours(1)
}

fn default_registration_link_ttl() -> Duration {
    Duration::from_hours(24 * 7)
}

impl Default for OAuthConfig {
    fn default() -> Self {
        Self {
            issuer: "http://localhost:3000".to_string(),
            access_token_ttl: default_access_token_ttl(),
            refresh_token_ttl: default_refresh_token_ttl(),
            authorization_code_ttl: default_authorization_code_ttl(),
            device_code_ttl: default_device_code_ttl(),
            device_poll_interval: default_device_poll_interval(),
            device_guess_limit: default_device_guess_limit(),
            device_guess_window: default_device_guess_window(),
            id_token_ttl: default_id_token_ttl(),
            grant_token_ttl: default_grant_token_ttl(),
            registration_link_ttl: default_registration_link_ttl(),
            registration: ClientRegistrationConfig::default(),
        }
    }
}

/// Where outgoing mail goes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MailBackend {
    /// Record mail in the database's outbox (nothing is delivered). Read it with
    /// `bastion mail outbox`.
    Database,
}

impl MailBackend {
    pub async fn build(&self, db: &Database) -> Result<Arc<dyn Mailer + Send + Sync>> {
        match self {
            MailBackend::Database => Ok(Arc::new(DatabaseMailer::new(db.clone()))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailConfig {
    pub from: String,
    pub backend: MailBackend,
}

impl Default for MailConfig {
    fn default() -> Self {
        Self {
            from: "noreply@localhost".to_string(),
            backend: MailBackend::Database,
        }
    }
}

/// The API documentation: a Swagger UI at `/docs`, and the OpenAPI document at
/// `/api/openapi.json`. Both are always served.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DocsConfig {
    /// Whether reading them needs a signed-in session, of any account. On by default.
    pub require_login: bool,
}

impl Default for DocsConfig {
    fn default() -> Self {
        Self {
            require_login: true,
        }
    }
}

/// Signing in with Tailscale: see `reference/TAILSCALE.md`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TailscaleConfig {
    /// Whether a person can sign in with Tailscale. Off by default.
    pub enabled: bool,

    /// How to reach the local Tailscale.
    pub transport: TailscaleTransport,

    /// The unix socket of the local `tailscaled`, for `transport = "socket"`.
    pub socket: PathBuf,

    /// The tailnets whose people may sign in, such as `example.ts.net`. There is no default,
    /// and it may not be empty when Tailscale is enabled: a node shared in from another
    /// tailnet must not be taken for one of ours.
    pub allowed_tailnets: Vec<String>,

    /// Treat a request that comes from this machine's own loopback address as coming from
    /// this machine's node, and so from the person who owns it. For trying Tailscale on one
    /// machine, browsing Bastion at `localhost`. **Off by default, and not for production**:
    /// behind a reverse proxy on this machine every request is from loopback, and this would
    /// sign everyone in as that person. It applies only to a direct connection with
    /// `client_addr.kind = "connection"` and no forwarding headers.
    pub loopback_is_this_node: bool,

    /// Where to read a client's address from, which is what `tailscaled` is asked about.
    ///
    /// All but `connection` trust a header, so only use them when Bastion is reachable
    /// only through a reverse proxy which sets or overwrites it.
    pub client_addr: ClientAddrConfig,
}

impl Default for TailscaleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            transport: TailscaleTransport::default(),
            socket: PathBuf::from("/var/run/tailscale/tailscaled.sock"),
            allowed_tailnets: Vec::new(),
            loopback_is_this_node: false,
            client_addr: ClientAddrConfig::default(),
        }
    }
}

pub use tailscale_whois::Transport as TailscaleTransport;

impl TailscaleConfig {
    /// Refuse a configuration that would let in people it should not.
    pub fn validate(&self) -> Result<()> {
        if self.enabled && self.allowed_tailnets.is_empty() {
            return Err(Error::config(
                "tailscale.allowed_tailnets must name at least one tailnet when Tailscale is enabled",
            ));
        }
        Ok(())
    }
}

impl From<&Config> for TokenSettings {
    fn from(config: &Config) -> Self {
        let oauth = &config.oauth;
        Self {
            issuer: oauth.issuer.clone(),
            access_token_ttl: oauth.access_token_ttl,
            refresh_token_ttl: oauth.refresh_token_ttl,
            id_token_ttl: oauth.id_token_ttl,
            grant_token_ttl: oauth.grant_token_ttl,
        }
    }
}

/// A token lifetime which is longer than the signing key rotation interval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutlastingLifetime {
    /// The setting which gives the lifetime, as named in the configuration.
    pub setting: &'static str,
    /// The lifetime.
    pub lifetime: Duration,
}

/// The longest token lifetime which outlasts `keys.rotation_interval`, if there is one.
///
/// A key signs for one rotation interval and is published for one more, so a token
/// signed late in an interval must not live longer than the interval. A lifetime equal
/// to the interval is fine. Rotation off (a zero interval) has no interval to outlast.
/// Bastion signs no token for longer than [`MAX_TOKEN_LIFETIME`], so a longer setting
/// counts as that.
/// Trusted publisher tokens count only when trusted publishing is configured.
pub fn longest_lifetime_outlasting_rotation(config: &Config) -> Option<OutlastingLifetime> {
    let interval = config.keys.rotation_interval;
    if interval.is_zero() {
        return None;
    }

    let oauth = &config.oauth;
    let mut lifetimes = vec![
        ("oauth.access_token_ttl", oauth.access_token_ttl),
        ("oauth.refresh_token_ttl", oauth.refresh_token_ttl),
        ("oauth.id_token_ttl", oauth.id_token_ttl),
        ("oauth.grant_token_ttl", oauth.grant_token_ttl),
    ];
    if !config.trusted.issuers.is_empty() {
        lifetimes.push((
            "trusted publisher tokens",
            bastion_publishing::oauth::trust::MAX_PUBLISHER_LIFETIME,
        ));
    }

    lifetimes
        .into_iter()
        .map(|(setting, lifetime)| (setting, lifetime.min(MAX_TOKEN_LIFETIME)))
        .filter(|(_, lifetime)| *lifetime > interval)
        .max_by_key(|(_, lifetime)| *lifetime)
        .map(|(setting, lifetime)| OutlastingLifetime { setting, lifetime })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::TrustedIssuer;
    use bastion_publishing::config::GITHUB_ISS;

    fn parse<T: serde::de::DeserializeOwned>(toml: &str) -> T {
        toml::from_str(toml).expect("valid configuration")
    }

    #[test]
    fn registrar_files_are_a_directory_for_each_namespace() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bastion.toml");
        std::fs::write(
            &path,
            "[registrar.files]\nprd = \"/ceilings/prd\"\n\"stg.app\" = \"/ceilings/app\"\n",
        )
        .unwrap();

        let directories = Config::from_file(path).unwrap().config.registrar.files;

        assert_eq!(directories.len(), 2, "{directories:?}");
        assert_eq!(directories["prd"], PathBuf::from("/ceilings/prd"));
        assert_eq!(directories["stg.app"], PathBuf::from("/ceilings/app"));
    }

    #[test]
    fn backups_name_their_storage() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bastion.toml");
        let load = |storage: &str| {
            let text = format!(
                "[database]\npath = \"a.db\"\n[database.backup]\n{storage}\n\
                 bucket = \"b\"\ninterval = \"6h\"\n"
            );
            std::fs::write(&path, text).unwrap();
            let loaded = Config::from_file(&path).unwrap();
            assert!(loaded.unknown.is_empty(), "{:?}", loaded.unknown);
            loaded.config.database.backup.expect("configured")
        };

        let backup = load("storage = \"b2-env\"");
        assert!(matches!(backup.storage, storage::StorageConfig::B2Env));
        assert_eq!(backup.interval, Duration::from_hours(6));
        assert_eq!(backup.prefix, ".db-backups/bastion");
        assert_eq!(backup.keep_at_least, 30);

        let backup = load("storage = { local = { path = \"/backups\" } }");
        assert!(matches!(
            backup.storage,
            storage::StorageConfig::Local { .. }
        ));
    }

    #[test]
    fn unknown_settings_are_named() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bastion.toml");
        std::fs::write(&path, "[storage]\nb2 = 1\n[server]\nprot = 80\nport = 81\n").unwrap();

        let loaded = Config::from_file(path).unwrap();

        assert_eq!(loaded.config.server.port, 81);
        let unknown: Vec<_> = loaded.unknown.iter().collect();
        assert_eq!(unknown.len(), 2, "{unknown:?}");
        assert!(unknown.contains(&"storage") && unknown.contains(&"server.prot"));
    }

    /// Ignoring it would let a client register without the check it asks for.
    #[test]
    fn a_misspelled_registration_requirement_is_an_error() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bastion.toml");
        let load = |key: &str| {
            let text = format!("[oauth]\nissuer = \"i\"\n[oauth.registration]\n{key} = true\n");
            std::fs::write(&path, text).unwrap();
            Config::from_file(&path)
        };
        assert!(
            load("tailscale")
                .unwrap()
                .config
                .oauth
                .registration
                .tailscale
        );

        let error = load("tailscle").unwrap_err();
        assert!(error.to_string().contains("tailscle"), "{error}");
    }

    #[test]
    fn arguments_of_apply_are_not_settings() {
        use clap::CommandFactory as _;

        let cli = crate::Cli::command();
        let arguments = cli.find_subcommand("apply").unwrap().get_arguments();
        let mut vars: config::Map<String, String> = arguments
            .filter_map(|argument| argument.get_env()?.to_str())
            .map(|name| (name.to_owned(), String::new()))
            .collect();
        assert!(!vars.is_empty());
        vars.insert("BASTION_SERVER__PORT".into(), "80".into());

        let settings = Settings(env_source().source(Some(vars)));
        let settings = config::Source::collect(&settings).unwrap();

        assert_eq!(settings.keys().collect::<Vec<_>>(), ["server.port"]);
    }

    #[test]
    fn tailscale_is_off_unless_it_names_a_tailnet() {
        let off: Config = parse("");
        assert!(!off.tailscale.enabled && off.tailscale.validate().is_ok());

        let nobody: TailscaleConfig = parse("enabled = true");
        assert!(nobody.validate().is_err());

        let ours: TailscaleConfig =
            parse("enabled = true\nallowed_tailnets = [\"example.ts.net\"]");
        assert!(ours.validate().is_ok());
    }

    #[test]
    fn tailscale_is_reached_by_socket_unless_it_says_macos() {
        let default: TailscaleConfig = parse("");
        assert_eq!(default.transport, TailscaleTransport::Socket);

        let mac: TailscaleConfig = parse("transport = \"macos\"");
        assert_eq!(mac.transport, TailscaleTransport::Macos);
    }

    #[test]
    fn a_socket_can_be_added_by_itself() {
        let server: ServerConfig = parse("socket = \"/run/bastion.sock\"");

        assert_eq!(server.socket, Some("/run/bastion.sock".into()));
        assert!(server.tcp && !server.systemd);
        assert_eq!(server.port, ServerConfig::default().port);
    }

    #[test]
    fn the_client_address_source_is_named_by_kind() {
        let kinds = [
            ("kind = \"connection\"", ClientAddrConfig::Connection),
            ("kind = \"forwarded\"", ClientAddrConfig::Forwarded),
            (
                "kind = \"x-forwarded-for\"",
                ClientAddrConfig::XForwardedFor,
            ),
            (
                "kind = \"trusted-header\"\nheader = \"x-real-ip\"",
                ClientAddrConfig::TrustedHeader {
                    header: "x-real-ip".into(),
                },
            ),
        ];

        for (toml, expected) in kinds {
            assert_eq!(parse::<ClientAddrConfig>(toml), expected);
        }
        let bootstrap: BootstrapConfig = parse("require_local = true");
        assert_eq!(bootstrap.client_addr, ClientAddrConfig::Connection);
    }

    #[test]
    fn environment_overrides_nested_settings() {
        let vars = [
            ("BASTION_SERVER__PORT", "4100"),
            ("BASTION_OAUTH__ISSUER", "https://idp.example.com"),
            ("BASTION_REGISTRATION__ALLOW_INSECURE", "true"),
            ("BASTION_TRACING__CONSOLE__FILTER", "debug"),
            ("BASTION_TRACING__FILE__DIRECTORY", "/tmp/logs"),
        ];
        let config: Config = config::Config::builder()
            .add_source(config::File::from_str(
                "[server]\nhost = \"127.0.0.1\"\nport = 3000\norigin = \"http://localhost:3000\"",
                config::FileFormat::Toml,
            ))
            .add_source(
                env_source().source(Some(
                    vars.iter()
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .collect(),
                )),
            )
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();

        assert_eq!(config.server.port, 4100, "env beats the file");
        assert_eq!(
            config.server.host, "127.0.0.1",
            "the rest of the file stands"
        );
        assert_eq!(config.oauth.issuer, "https://idp.example.com");
        assert!(config.registration.allow_insecure);
        assert_eq!(config.tracing.console.filter, "debug");
        assert_eq!(
            config
                .tracing
                .file
                .expect("file output turned on")
                .directory,
            std::path::PathBuf::from("/tmp/logs")
        );
    }

    #[test]
    fn local_access_can_be_turned_on_by_itself() {
        let vars = [("BASTION_BOOTSTRAP__ENABLED", "true")];
        let config: Config = config::Config::builder()
            .add_source(config::File::from_str(
                "[bootstrap]\nttl = \"10m\"",
                config::FileFormat::Toml,
            ))
            .add_source(
                env_source().source(Some(
                    vars.iter()
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .collect(),
                )),
            )
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();

        assert!(config.bootstrap.enabled);
        assert_eq!(config.bootstrap.ttl, Duration::from_secs(600));
        assert_eq!(config.bootstrap.token_file, PathBuf::from("bastion.token"));
        assert!(!config.bootstrap.scopes.is_empty());
        assert!(!Config::default().bootstrap.enabled);
    }

    fn with_rotation(interval: Duration) -> Config {
        let mut config = Config::default();
        config.keys.rotation_interval = interval;
        config
    }

    #[test]
    fn default_lifetimes_and_rotation_give_no_warning() {
        assert_eq!(
            longest_lifetime_outlasting_rotation(&Config::default()),
            None
        );
    }

    #[test]
    fn a_rotation_interval_shorter_than_the_refresh_lifetime_warns() {
        let mut config = with_rotation(Duration::from_hours(24 * 2));
        config.oauth.refresh_token_ttl = Duration::from_hours(24 * 5);
        assert_eq!(
            longest_lifetime_outlasting_rotation(&config),
            Some(OutlastingLifetime {
                setting: "oauth.refresh_token_ttl",
                lifetime: Duration::from_hours(24 * 5),
            })
        );
    }

    #[test]
    fn a_rotation_interval_equal_to_the_refresh_lifetime_does_not_warn() {
        let mut config = with_rotation(Duration::from_hours(24 * 5));
        config.oauth.refresh_token_ttl = Duration::from_hours(24 * 5);
        assert_eq!(longest_lifetime_outlasting_rotation(&config), None);
    }

    #[test]
    fn a_lifetime_counts_as_no_longer_than_the_longest_bastion_signs() {
        let mut config = with_rotation(MAX_TOKEN_LIFETIME);
        config.oauth.refresh_token_ttl = MAX_TOKEN_LIFETIME * 2;
        assert_eq!(longest_lifetime_outlasting_rotation(&config), None);

        config.keys.rotation_interval = MAX_TOKEN_LIFETIME - Duration::from_secs(1);
        assert_eq!(
            longest_lifetime_outlasting_rotation(&config),
            Some(OutlastingLifetime {
                setting: "oauth.refresh_token_ttl",
                lifetime: MAX_TOKEN_LIFETIME,
            })
        );
    }

    #[test]
    fn a_zero_rotation_interval_does_not_warn() {
        let config = with_rotation(Duration::ZERO);
        assert_eq!(longest_lifetime_outlasting_rotation(&config), None);
    }

    #[test]
    fn the_longest_lifetime_outlasting_the_interval_is_named() {
        let mut config = with_rotation(Duration::from_hours(1));
        config.oauth.refresh_token_ttl = Duration::from_hours(2);
        config.oauth.access_token_ttl = Duration::from_hours(5);
        config.oauth.id_token_ttl = Duration::from_hours(3);
        config.oauth.grant_token_ttl = Duration::from_hours(4);
        assert_eq!(
            longest_lifetime_outlasting_rotation(&config),
            Some(OutlastingLifetime {
                setting: "oauth.access_token_ttl",
                lifetime: Duration::from_hours(5),
            })
        );
    }

    #[test]
    fn trusted_publisher_tokens_count_only_when_publishing_is_configured() {
        let mut config = with_rotation(Duration::from_hours(12));
        config.oauth.access_token_ttl = Duration::from_hours(6);
        config.oauth.refresh_token_ttl = Duration::from_hours(6);
        assert_eq!(longest_lifetime_outlasting_rotation(&config), None);

        config.trusted.issuers.insert(
            TrustedIssuer::GITHUB,
            bastion_publishing::config::TrustedIssuerConfig::default(),
        );
        assert_eq!(
            longest_lifetime_outlasting_rotation(&config),
            Some(OutlastingLifetime {
                setting: "trusted publisher tokens",
                lifetime: bastion_publishing::oauth::trust::MAX_PUBLISHER_LIFETIME,
            })
        );
    }

    #[test]
    fn issuers_are_added_by_naming_them() {
        let load = |toml: &str| -> std::result::Result<Config, config::ConfigError> {
            let server =
                "[server]\nhost = \"127.0.0.1\"\nport = 3000\norigin = \"http://localhost:3000\"\n";
            config::Config::builder()
                .add_source(config::File::from_str(
                    &format!("{server}{toml}"),
                    config::FileFormat::Toml,
                ))
                .build()?
                .try_deserialize()
        };

        let config = load(
            "[trusted.issuers.github]\n\
             [trusted.issuers.my-gitlab]\niss = \"https://gitlab.example.com\"\n",
        )
        .unwrap();
        let iss = |name: &str| {
            let name: TrustedIssuer = name.parse().unwrap();
            config.trusted.issuers[&name].iss_for(&name)
        };
        assert_eq!(iss("github"), Some(GITHUB_ISS));
        assert_eq!(iss("my-gitlab"), Some("https://gitlab.example.com"));

        let error = load("[trusted.issuers.\"not:a:name\"]\n").unwrap_err();
        assert!(error.to_string().contains("not:a:name"), "{error}");
    }

    #[test]
    fn test_default_config() {
        let config = Config::default();

        assert_eq!(config.server.host, "127.0.0.1");
        assert_eq!(config.server.port, 3000);
        assert_eq!(config.oauth.access_token_ttl.as_secs(), 43200);
        assert_eq!(config.oauth.refresh_token_ttl.as_secs(), 1209600);
        assert_eq!(config.oauth.device_code_ttl.as_secs(), 900);
        assert_eq!(config.oauth.device_poll_interval.as_secs(), 5);
        assert_eq!(config.oauth.device_guess_limit, 5);
        assert_eq!(config.oauth.device_guess_window.as_secs(), 900);
        assert_eq!(config.registration.password_guess_limit, 10);
        assert_eq!(config.registration.password_guess_window.as_secs(), 900);
    }

    #[test]
    fn test_config_serialization() {
        let config = Config::default();
        let toml = toml::to_string(&config).unwrap();

        // Verify it contains expected sections
        assert!(toml.contains("[server]"));
        assert!(toml.contains("[database]"));
        assert!(toml.contains("[webauthn]"));
        assert!(toml.contains("[oauth]"));
    }
}

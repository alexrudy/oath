//! Authorization model for OAuth2 grants

use crate::models::AccountId;
use crate::models::AuthorizationCode;
use crate::models::redirect::host_matches;
use crate::passwords::HashSecret as _;
use std::collections::BTreeMap;
use std::time::Duration;

use crate::scope::BastionScope as _;
use jiff::Timestamp;
use oath_types::{Scope, ScopeSet};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::passwords::{Password, PasswordHash};

/// An authorization grant for a client application
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Authorization {
    /// Unique ID for this authorization
    pub id: Uuid,

    /// The account that granted authorization
    pub account_id: AccountId,

    /// Client ID of the authorized application
    pub client_id: String,

    /// When authorization was granted
    pub granted_at: Timestamp,

    /// When authorization was last used
    pub last_used: Timestamp,

    /// Scopes granted, by the latest approval
    pub scopes: ScopeSet,

    /// The scopes approved at each resource (RFC 8707), by every approval so far.
    #[serde(default)]
    pub resources: BTreeMap<String, ScopeSet>,
}

impl Authorization {
    /// Create a new authorization
    pub fn new(account_id: AccountId, client_id: String) -> Self {
        let now = Timestamp::now();
        Self {
            id: Uuid::now_v7(),
            account_id,
            client_id,
            granted_at: now,
            last_used: now,
            scopes: [Scope::OPENID].into_iter().collect(),
            resources: BTreeMap::new(),
        }
    }

    /// Whether the person has approved a request for `scopes` at `resources`. A request which
    /// names no scopes asks for none, and one which names no resources is for the client itself.
    pub fn covers(&self, scopes: Option<&ScopeSet>, resources: &[String]) -> bool {
        let permits = |approved: &ScopeSet| {
            scopes.is_none_or(|requested| approved.permits_scope_set(requested))
        };
        if resources.is_empty() {
            return permits(&self.scopes);
        }
        resources
            .iter()
            .all(|resource| self.resources.get(resource).is_some_and(permits))
    }

    /// Add the approval of `scopes` at each of `resources` to those there are.
    pub fn approve_resources(&mut self, scopes: &ScopeSet, resources: &[String]) {
        for resource in resources {
            let approved = self.resources.entry(resource.clone()).or_default();
            for scope in scopes.iter() {
                if !approved.has(scope) {
                    approved.push(scope.clone());
                }
            }
        }
    }

    /// Update last used timestamp
    pub fn touch(&mut self, now: Timestamp) {
        self.last_used = now;
    }
}

/// An authorization a person has given, as they are shown it.
#[derive(Debug, Serialize, Deserialize)]
pub struct AuthorizationInfo {
    /// Names the authorization.
    pub id: Uuid,
    /// The client's display name.
    pub client_name: String,
    /// When the person approved the client.
    pub granted_at: Timestamp,
    /// When the client last used the authorization.
    pub last_used: Timestamp,
    /// What the person approved the client for.
    pub scopes: ScopeSet,
}

/// An authorization grant that can be exchanged for tokens
///
/// This is a short-lived, single-use code provided during the OAuth2 flow
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationGrant {
    /// The authorization code
    pub code: AuthorizationCode,

    /// The account the code was issued to
    pub account_id: AccountId,

    /// Client ID
    pub client_id: String,

    /// Redirect URI that was used
    pub redirect_uri: String,

    /// When this code was created
    pub created_at: Timestamp,

    /// When this code expires
    pub expires_at: Timestamp,

    /// Requested scope (space-delimited), if any
    #[serde(default)]
    pub scope: Option<ScopeSet>,

    /// The resources (RFC 8707) the authorization request asked for. The tokens are for them
    /// and nothing else.
    #[serde(default)]
    pub resources: Vec<String>,

    /// OIDC nonce to echo into the issued ID token
    #[serde(default)]
    pub nonce: Option<String>,

    /// PKCE code challenge
    #[serde(default)]
    pub code_challenge: Option<String>,

    /// PKCE code challenge method ("S256" or "plain")
    #[serde(default)]
    pub code_challenge_method: Option<String>,

    /// When the person signed in, for the ID token. `None` if they did so in a way that does
    /// not count.
    #[serde(default)]
    pub auth_time: Option<Timestamp>,
}

impl AuthorizationGrant {
    /// Create a new authorization grant
    pub fn new(
        code: AuthorizationCode,
        account_id: AccountId,
        client_id: String,
        redirect_uri: String,
        ttl: Duration,
        now: Timestamp,
    ) -> Self {
        Self {
            code,
            account_id,
            client_id,
            redirect_uri,
            created_at: now,
            expires_at: now + ttl,
            scope: None,
            resources: Vec::new(),
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            auth_time: None,
        }
    }

    /// Check if the grant is expired
    pub fn is_expired(&self, now: Timestamp) -> bool {
        now > self.expires_at
    }

    /// Check if the grant is valid (not expired and not used)
    pub fn is_valid(&self, now: Timestamp) -> bool {
        !self.is_expired(now)
    }
}

/// A pre-registered OAuth client that can use bastion to authenticate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClient {
    /// Internal identifier for the client
    pub client_id: String,

    /// Approved hostnames for oAuth redirects, or `*.example.com` for any host below one.
    /// Never empty: a redirect may go to any one of them.
    pub domains: Vec<String>,

    /// User-facing name for this client
    pub name: String,

    /// When this client was created.
    pub created_at: Timestamp,

    /// Hashed client secret for confidential clients (None for public clients).
    #[serde(default)]
    pub client_secret: Option<PasswordHash>,

    /// What the client may ask for itself with the client credentials grant. Empty
    /// if it may not use that grant. Never holds a reserved scope.
    #[serde(default)]
    pub service_scopes: ScopeSet,

    /// The resources (RFC 8707) the client may ask for tokens for: absolute URIs, as
    /// [`OAuthClient::may_request`] matches them exactly. Empty if it may ask for none.
    #[serde(default)]
    pub resources: Vec<String>,

    /// What an administrator allowed the client to do besides the authorization code
    /// flow: [`Scope::BASTION_DEVICE`] and [`Scope::BASTION_AUDIT_APPEND`]. Never in a token.
    #[serde(default)]
    pub capabilities: ScopeSet,

    /// Redirect URIs which are matched exactly (see [`OAuthClient::allows_redirect`]). Empty
    /// for a client which an administrator provisioned, which is matched by `domains`.
    #[serde(default)]
    pub redirect_uris: Vec<String>,

    /// How the client came to be registered.
    #[serde(default)]
    pub registered_via: RegisteredVia,

    /// The namespace of a client that a registrar made. Empty for any other.
    #[serde(default)]
    pub namespace: String,

    /// The registrar that made the client, if one did.
    #[serde(default)]
    pub registrar: Option<crate::models::RegistrarId>,

    /// When the secret was last made or rotated. `None` for a public client, and for a
    /// confidential one whose secret is older than this record.
    #[serde(default)]
    pub secret_set_at: Option<Timestamp>,

    /// A hashed secret with which a public client's own service authenticates to ask about
    /// its accounts. It plays no part in OAuth: the client stays public, and no token
    /// endpoint asks for it or is changed by it. `None` for a confidential client, whose
    /// `client_secret` does this.
    #[serde(default)]
    pub service_secret: Option<PasswordHash>,

    /// When the service secret was last made or rotated.
    #[serde(default)]
    pub service_secret_set_at: Option<Timestamp>,

    /// What the people who manage the client may configure for its trusted publishers. `None`
    /// if they may do nothing: self-service is off until someone sets one.
    #[serde(default)]
    pub publisher_ceiling: Option<bastion_api::PublisherCeiling>,

    /// Whether a registrar set the ceiling. A registrar may replace or remove one only if a
    /// registrar set it: an administrator's is the administrator's to change.
    #[serde(default)]
    pub publisher_ceiling_by_registrar: bool,

    /// When the client was disabled, and why. A disabled client is refused by every
    /// protocol endpoint, and only an administrator can enable it.
    #[serde(default)]
    pub disabled_at: Option<Timestamp>,

    /// Why it was disabled.
    #[serde(default)]
    pub disabled_reason: Option<String>,
}

/// How a client came to be registered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegisteredVia {
    /// An administrator provisioned it.
    #[default]
    Admin,
    /// It registered itself (RFC 7591). Its name is whatever it said it was.
    Dynamic,
}

impl RegisteredVia {
    /// The name stored in the database.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Dynamic => "dynamic",
        }
    }
}

impl std::str::FromStr for RegisteredVia {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "admin" => Ok(Self::Admin),
            "dynamic" => Ok(Self::Dynamic),
            other => Err(format!("unknown registration kind {other:?}")),
        }
    }
}

impl OAuthClient {
    /// The `sub` of a token the client holds for itself (the client credentials grant).
    /// Not an account id, a `workload:` subject, or the local token's, so it is nobody
    /// Bastion would let in.
    pub fn subject(client_id: &str) -> String {
        format!("client:{client_id}")
    }

    /// Create a new public client (no secret; relies on PKCE + redirect domain).
    pub fn new(client_id: String, domain: String, name: String) -> Self {
        Self {
            client_id,
            domains: vec![domain],
            name,
            created_at: Timestamp::now(),
            client_secret: None,
            service_scopes: ScopeSet::new(),
            resources: Vec::new(),
            capabilities: ScopeSet::new(),
            redirect_uris: Vec::new(),
            registered_via: RegisteredVia::Admin,
            namespace: String::new(),
            registrar: None,
            secret_set_at: None,
            service_secret: None,
            service_secret_set_at: None,
            disabled_at: None,
            publisher_ceiling: None,
            publisher_ceiling_by_registrar: false,
            disabled_reason: None,
        }
    }

    /// Whether the client may ask for tokens for `resource`.
    pub fn may_request(&self, resource: &str) -> bool {
        self.resources.iter().any(|allowed| allowed == resource)
    }

    /// Whether the client has been disabled.
    pub fn is_disabled(&self) -> bool {
        self.disabled_at.is_some()
    }

    /// Create a new confidential client, hashing the provided secret.
    pub async fn new_confidential(
        client_id: String,
        domain: String,
        name: String,
        secret: &Password,
    ) -> Result<Self, crate::error::Error> {
        let client = Self::new(client_id, domain, name);
        Ok(Self {
            client_secret: Some(secret.hash().await?),
            secret_set_at: Some(client.created_at),
            ..client
        })
    }

    /// Whether the client registered itself.
    pub fn is_dynamic(&self) -> bool {
        self.registered_via == RegisteredVia::Dynamic
    }

    /// Whether the client may be sent to `redirect_uri`.
    ///
    /// A client with `redirect_uris` is matched against them exactly, except that a loopback
    /// URI ignores the port (RFC 8252 §7.3). A URI with no host passes only if it is one of
    /// them. A client without them is matched by the host alone, as an administrator's are, so
    /// a URI with no host is refused: there is no host to match. Such a client may be sent only
    /// to http or https, since no other scheme was vetted for it. A wildcard domain counts only
    /// for https, and only for a confidential client (see
    /// [`check_redirect_domain`](super::redirect::check_redirect_domain)).
    pub fn allows_redirect(&self, redirect_uri: &http::Uri) -> bool {
        if self.redirect_uris.is_empty() {
            let wildcards = match redirect_uri.scheme_str() {
                Some("https") => self.is_confidential(),
                Some("http") => false,
                _ => return false,
            };
            return redirect_uri.host().is_some_and(|host| {
                self.domains
                    .iter()
                    .filter(|domain| wildcards || !domain.starts_with("*."))
                    .any(|domain| host_matches(domain, host))
            });
        }
        self.redirect_uris
            .iter()
            .any(|registered| redirect_matches(registered, redirect_uri))
    }

    /// Whether an administrator allowed this client to issue device codes (RFC 8628).
    pub fn may_use_device_flow(&self) -> bool {
        self.capabilities.has(&Scope::BASTION_DEVICE)
    }

    /// Whether this client's service may add to Bastion's audit log.
    pub fn may_append_audit(&self) -> bool {
        self.capabilities.has(&Scope::BASTION_AUDIT_APPEND)
    }

    /// Whether this client authenticates with a secret.
    pub fn is_confidential(&self) -> bool {
        self.client_secret.is_some()
    }

    /// Verify a presented plaintext secret against the stored hash.
    ///
    /// Returns `false` for public clients (which have no secret) and on mismatch.
    pub async fn verify_secret(&self, secret: &str) -> bool {
        match &self.client_secret {
            Some(hash) => hash.verify_str(secret).await.is_ok(),
            None => false,
        }
    }

    /// Whether `secret` shows that a request is from the client's own service: a
    /// confidential client's secret, or a public client's service secret.
    pub async fn verify_service(&self, secret: &str) -> bool {
        match self.client_secret.as_ref().or(self.service_secret.as_ref()) {
            Some(hash) => hash.verify_str(secret).await.is_ok(),
            None => false,
        }
    }
}

/// The address of a loopback host, with or without the brackets of an IPv6 literal.
fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "[::1]" | "::1")
}

/// Whether `requested` is `registered`: the same, character for character, unless both are
/// `http` loopback addresses, which may differ in port.
fn redirect_matches(registered: &str, requested: &http::Uri) -> bool {
    if requested == registered {
        return true;
    }
    let Ok(registered) = registered.parse::<http::Uri>() else {
        return false;
    };
    let loopback = |uri: &http::Uri| {
        uri.scheme_str() == Some("http") && uri.host().is_some_and(is_loopback_host)
    };
    loopback(&registered)
        && loopback(requested)
        && registered.host() == requested.host()
        && registered.path() == requested.path()
        && registered.query() == requested.query()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::passwords::GenerateSecret as _;

    #[test]
    fn test_new_authorization() {
        let account_id = AccountId::generate();
        let auth = Authorization::new(account_id, "my-app".to_string());

        assert_eq!(auth.account_id, account_id);
        assert_eq!(auth.client_id, "my-app");
        assert_eq!(auth.scopes, "openid".parse().unwrap());
        assert_eq!(auth.granted_at, auth.last_used);
    }

    #[test]
    fn test_authorization_touch() {
        let mut auth = Authorization::new(AccountId::generate(), "my-app".to_string());
        let original_last_used = auth.last_used;

        auth.touch(original_last_used + std::time::Duration::from_secs(1));

        assert!(auth.last_used > original_last_used);
    }

    #[test]
    fn test_authorization_grant() {
        let grant = AuthorizationGrant::new(
            "code123".to_string().into(),
            AccountId::generate(),
            "my-app".to_string(),
            "https://app.example.com/callback".to_string(),
            Duration::from_mins(10),
            Timestamp::now(),
        );

        assert_eq!(grant.code.reveal(), "code123");
        assert!(grant.is_valid(Timestamp::now()));
        assert!(!grant.is_expired(Timestamp::now()));
    }

    #[test]
    fn test_authorization_grant_expiry() {
        let mut grant = AuthorizationGrant::new(
            "code123".to_string().into(),
            AccountId::generate(),
            "my-app".to_string(),
            "https://app.example.com/callback".to_string(),
            Duration::ZERO,
            Timestamp::now(),
        );

        // Expired 1 minute ago
        grant.expires_at -= Duration::from_mins(1);

        assert!(grant.is_expired(Timestamp::now()));
        assert!(!grant.is_valid(Timestamp::now()));
    }

    #[test]
    fn test_authorization_serialization() {
        let auth = Authorization::new(AccountId::generate(), "my-app".to_string());
        let json = serde_json::to_string(&auth).unwrap();
        let deserialized: Authorization = serde_json::from_str(&json).unwrap();

        assert_eq!(auth.id, deserialized.id);
        assert_eq!(auth.account_id, deserialized.account_id);
        assert_eq!(auth.client_id, deserialized.client_id);
    }

    #[test]
    fn a_client_may_not_use_the_device_flow_until_it_is_allowed() {
        let mut client = OAuthClient::new("c".into(), "app.example.com".into(), "C".into());
        assert!(!client.may_use_device_flow());

        client.capabilities = "publish:library".parse().unwrap();
        assert!(
            !client.may_use_device_flow(),
            "another scope is not the capability"
        );

        client.capabilities = "bastion:admin:device".parse().unwrap();
        assert!(client.may_use_device_flow());
    }

    #[tokio::test]
    async fn test_public_client_has_no_secret() {
        let client = OAuthClient::new("c".into(), "app.example.com".into(), "C".into());
        assert!(!client.is_confidential());
        assert!(!client.verify_secret("anything").await);
    }

    #[tokio::test]
    async fn test_confidential_client_secret() {
        let secret = Password::generate();
        let presented = secret.as_ref().to_string();
        let client = OAuthClient::new_confidential(
            "c".into(),
            "app.example.com".into(),
            "C".into(),
            &secret,
        )
        .await
        .unwrap();

        assert!(client.is_confidential());
        assert!(client.verify_secret(&presented).await);
        assert!(!client.verify_secret("wrong-secret").await);
    }

    #[test]
    fn test_grant_oidc_fields_default_none() {
        let grant = AuthorizationGrant::new(
            "code".to_string().into(),
            AccountId::generate(),
            "c".into(),
            "https://app.example.com/cb".into(),
            Duration::from_mins(10),
            Timestamp::now(),
        );
        assert!(grant.scope.is_none());
        assert!(grant.nonce.is_none());
        assert!(grant.code_challenge.is_none());
        assert!(grant.code_challenge_method.is_none());
    }

    fn uri(s: &str) -> http::Uri {
        s.parse().unwrap()
    }

    #[test]
    fn a_client_matched_by_host_is_sent_only_to_http_or_https() {
        let client = OAuthClient::new("web".into(), "app.example.com".into(), "Web".into());

        for allowed in [
            "https://app.example.com/callback",
            "http://app.example.com/callback",
            "https://app.example.com",
        ] {
            assert!(client.allows_redirect(&uri(allowed)), "{allowed}");
        }
        for refused in [
            "javascript://app.example.com/%0aalert(1)",
            "custom://app.example.com/",
            "com.example.app://app.example.com/callback",
        ] {
            assert!(!client.allows_redirect(&uri(refused)), "{refused}");
        }
    }

    #[tokio::test]
    async fn a_wildcard_domain_is_for_https_and_confidential_clients() {
        let secret = Password::generate();
        let mut client = OAuthClient::new_confidential(
            "web".into(),
            "*.example.com".into(),
            "Web".into(),
            &secret,
        )
        .await
        .unwrap();
        client.domains.push("plain.test".into());

        assert!(client.allows_redirect(&uri("https://app.example.com/callback")));
        assert!(client.allows_redirect(&uri("http://plain.test/callback")));
        for refused in [
            "http://app.example.com/callback",
            "https://example.com/callback",
            "https://app.example.com.evil.test/callback",
            "https://app.example.com@evil.test/callback",
        ] {
            assert!(!client.allows_redirect(&uri(refused)), "{refused}");
        }

        client.client_secret = None;
        assert!(!client.allows_redirect(&uri("https://app.example.com/callback")));
    }

    #[test]
    fn a_client_with_redirect_uris_is_matched_exactly_whatever_the_scheme() {
        let mut client = OAuthClient::new("app".into(), "app.example.com".into(), "App".into());
        client.redirect_uris = vec!["com.example.app://callback/done".into()];

        assert!(client.allows_redirect(&uri("com.example.app://callback/done")));
        assert!(!client.allows_redirect(&uri("com.example.app://callback/other")));
        assert!(!client.allows_redirect(&uri("https://app.example.com/callback")));
    }
}

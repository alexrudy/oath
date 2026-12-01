//! OAuth2 authorization code flow implementation

use crate::models::AccountId;
use crate::passwords::{GenerateSecret as _, HashSecret as _};
use std::time::Duration;

use crate::config::Config;
use crate::db::Database;
use crate::error::{AuthError, AuthErrorKind, Error, OAuthError, Result};
use crate::models::authorization::AuthorizationInfo;
use crate::models::{Authorization, AuthorizationGrant, OAuthClient};
use crate::oauth::access::{AuthenticatedClient, ValidatedClient};
use crate::passwords::Password;
use crate::scope::BastionScopeSet as _;
use http::Uri;
use http::uri::Authority;
use moka::future::Cache;
use oath_types::ScopeSet;
use oath_types::grant::ClientCredentials;
use oath_types::token::OAuthErrorCode;
use rand::RngExt as _;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;

pub const BASTION_CLIENT_PREFIX: &str = "bastion:";

/// Client-supplied parameters captured at authorization time and persisted into the
/// authorization grant, so the token endpoint can honour them (OIDC scope/nonce, PKCE).
#[derive(Debug, Default, Clone)]
pub struct GrantParameters {
    pub scope: Option<ScopeSet>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) enum UpsertClient {
    /// The client was registered. A confidential client's secret is returned once.
    Created(Option<Password>),
    /// A client with this id, redirect domains and type was already registered.
    Exists,
    /// The id belongs to a client with other redirect domains or another type.
    Conflict,
}

/// Manages OAuth2 authorization flows
#[derive(Debug, Clone)]
pub struct OAuth2Manager {
    authorization_code_ttl: Duration,
    clients: Cache<String, OAuthClient>,
}

impl OAuth2Manager {
    /// Create a new OAuth2 manager
    pub fn new(config: &Config) -> Self {
        Self {
            authorization_code_ttl: config.oauth.authorization_code_ttl,
            clients: Cache::builder()
                .max_capacity(128)
                .time_to_live(Duration::from_secs(60))
                .build(),
        }
    }

    async fn get_client(&self, db: &Database, client_id: &str) -> Result<OAuthClient> {
        self.clients
            .try_get_with(client_id.to_string(), async {
                db.clients().get(client_id).await?.ok_or_else(|| {
                    OAuthError::builder(OAuthErrorCode::InvalidClient)
                        .client_id(client_id)
                        .context("client not found")
                        .build()
                        .into()
                })
            })
            .await
            .map_err(|e: std::sync::Arc<Error>| (*e).clone())
    }

    /// Look up a registered client (cached). Errors with `InvalidClient` if unknown.
    pub async fn client(&self, db: &Database, client_id: &str) -> Result<OAuthClient> {
        self.get_client(db, client_id).await
    }

    pub async fn validate_client(
        &self,
        db: &Database,
        credentials: &ClientCredentials,
    ) -> Result<ValidatedClient> {
        let client =
            self.get_client(db, &credentials.client_id)
                .await
                .map_err(|error| match error {
                    Error::OAuth(ref oauth) if *oauth.kind() == OAuthErrorCode::InvalidClient => {
                        Error::unauthorized()
                    }
                    other => other,
                })?;

        if client.is_confidential()
            && !credentials
                .client_secret
                .as_deref()
                .is_some_and(|s| client.verify_secret(s))
        {
            tracing::debug!(client_id=%credentials.client_id, "Confidential client failed to authenticate");
            return Err(Error::unauthorized());
        }

        Ok(ValidatedClient {
            client_id: credentials.client_id.clone(),
            confidential: client.is_confidential(),
        })
    }

    pub async fn authenticate_client(
        &self,
        db: &Database,
        credentials: &ClientCredentials,
    ) -> Result<AuthenticatedClient> {
        // A client that does not exist is refused like one with the wrong secret.
        let client =
            self.get_client(db, &credentials.client_id)
                .await
                .map_err(|error| match error {
                    Error::OAuth(ref oauth) if *oauth.kind() == OAuthErrorCode::InvalidClient => {
                        Error::unauthorized()
                    }
                    other => other,
                })?;

        if !client.is_confidential()
            || !credentials
                .client_secret
                .as_deref()
                .is_some_and(|secret| client.verify_secret(secret))
        {
            tracing::debug!(client_id=%credentials.client_id, "Client failed to authenticate");
            return Err(Error::unauthorized());
        }

        Ok(AuthenticatedClient {
            client_id: credentials.client_id.clone(),
        })
    }

    /// Check, before anything is shown or sent to it, that `redirect_uri` may receive
    /// responses for `client_id`.
    ///
    /// Until this passes the IdP must not redirect to the URI, not even to report an
    /// error: an unregistered URI belongs to whoever crafted the link (RFC 6749 section
    /// 3.1.2.4). Failures are plain bad requests, so they are shown to the user and
    /// never mistaken for an authentication problem.
    pub async fn validate_redirect(
        &self,
        db: &Database,
        client_id: &str,
        redirect_uri: &str,
    ) -> Result<()> {
        let redirect_uri: Uri = redirect_uri
            .parse()
            .map_err(|_| Error::invalid_request("redirect_uri is not a valid URI"))?;
        let client = self
            .get_client(db, client_id)
            .await
            .map_err(|_| Error::invalid_request("unknown client"))?;
        check_redirect(&client, &redirect_uri)
            .map_err(|_| Error::invalid_request("redirect_uri is not registered for this client"))
    }

    /// Create an authorization grant (authorization code)
    #[tracing::instrument(skip(self, db, params))]
    pub async fn create_authorization_code(
        &self,
        db: &Database,
        account_id: AccountId,
        client_id: String,
        redirect_uri: Uri,
        params: GrantParameters,
    ) -> Result<String> {
        let client = self.get_client(db, &client_id).await?;

        check_redirect(&client, &redirect_uri)?;

        tracing::info!(
            %account_id,
            client_id = %client_id,
            "Creating authorization code"
        );

        // Generate random authorization code
        let code = generate_authorization_code();

        let redirect_uri = if redirect_uri.host().is_none() {
            let mut parts = redirect_uri.into_parts();
            // A redirect without a host goes to the client's first domain.
            parts.authority = Some(
                client
                    .domains
                    .first()
                    .and_then(|domain| domain.parse().ok())
                    .ok_or_else(|| Error::internal("client has no valid redirect domain"))?,
            );
            Uri::from_parts(parts).unwrap()
        } else {
            redirect_uri
        };

        // Create authorization grant, recording OIDC/PKCE parameters
        let mut grant = AuthorizationGrant::new(
            code.clone(),
            account_id,
            client_id,
            redirect_uri.to_string(),
            self.authorization_code_ttl,
        );
        grant.scope = params.scope;
        grant.nonce = params.nonce;
        grant.code_challenge = params.code_challenge;
        grant.code_challenge_method = params.code_challenge_method;

        db.grants().create(&grant).await?;

        Ok(code)
    }

    /// Exchange authorization code for an authorization grant
    ///
    /// A code can be exchanged only once, even when requests race: taking it
    /// removes it. That holds even if the exchange then fails (the code has
    /// expired, or was issued to a different client), so a stolen or guessed code
    /// cannot be retried against other clients.
    #[tracing::instrument(skip(self, db))]
    pub async fn exchange_authorization_code(
        &self,
        db: &Database,
        code: &str,
        client_id: &str,
    ) -> Result<AuthorizationGrant> {
        // Validate the client
        let _ = self.get_client(db, client_id).await?;

        tracing::info!(client_id = %client_id, "Exchanging authorization code");

        let grant = db.grants().take(code).await?.ok_or_else(|| {
            OAuthError::builder(OAuthErrorCode::InvalidGrant)
                .client_id(client_id)
                .context("authorization code not found")
                .build()
        })?;

        // Validate the grant
        if !grant.is_valid() {
            return Err(OAuthError::builder(OAuthErrorCode::InvalidGrant)
                .client_id(client_id)
                .context("authorization code expired")
                .build()
                .into());
        }

        // Verify client_id matches
        if grant.client_id != client_id {
            return Err(OAuthError::builder(OAuthErrorCode::InvalidGrant)
                .client_id(client_id)
                .context(format!(
                    "client_id mismatch: expected {}, got {}",
                    grant.client_id, client_id
                ))
                .build()
                .into());
        }

        Ok(grant)
    }

    /// Create or update authorization for a client, recording the granted scopes.
    #[tracing::instrument(skip(self, db))]
    pub async fn authorize_client(
        &self,
        db: &Database,
        account_id: AccountId,
        client_id: String,
        scopes: &ScopeSet,
    ) -> Result<Authorization> {
        // Validate the client
        let _ = self.get_client(db, &client_id).await?;

        tracing::info!(
            %account_id,
            client_id = %client_id,
            "Authorizing client"
        );

        // Scopes are kept as they were when none are requested
        db.authorizations()
            .grant(account_id, &client_id, scopes)
            .await?
            .ok_or_else(|| {
                AuthError::builder(AuthErrorKind::AccountNotFound)
                    .account_id(account_id)
                    .context("account not found to authorize a client")
                    .build()
                    .into()
            })
    }

    /// Whether the user has already approved this client for everything in `scopes`, so that
    /// there is nothing to ask them. A request that names no scopes asks for nothing new.
    #[tracing::instrument(skip(self, db))]
    pub async fn is_client_authorized(
        &self,
        db: &Database,
        account_id: AccountId,
        client_id: &str,
        scopes: Option<&ScopeSet>,
    ) -> Result<bool> {
        // Validate the client
        let _ = self.get_client(db, client_id).await?;

        let authorization = db.authorizations().get(account_id, client_id).await?;
        Ok(authorization.is_some_and(|authorization| {
            scopes.is_none_or(|scopes| authorization.scopes.permits_scope_set(scopes))
        }))
    }

    /// Get authorization for a client
    #[tracing::instrument(skip(self, db))]
    #[allow(dead_code)]
    pub async fn get_authorization(
        &self,
        db: &Database,
        account_id: AccountId,
        client_id: &str,
    ) -> Result<Authorization> {
        // Validate the client
        let _ = self.get_client(db, client_id).await?;

        db.authorizations()
            .get(account_id, client_id)
            .await?
            .ok_or_else(|| {
                OAuthError::builder(OAuthErrorCode::AuthorizationNotFound)
                    .client_id(client_id)
                    .context("authorization not found for user")
                    .build()
                    .into()
            })
    }

    async fn new_client(
        &self,
        client_id: &str,
        redirect_domains: &[String],
        name: &str,
        confidential: bool,
        service_scopes: ScopeSet,
    ) -> Result<(OAuthClient, Option<Password>)> {
        let redirect_domains = clean_domains(redirect_domains)?;

        if client_id.starts_with(BASTION_CLIENT_PREFIX) {
            tracing::warn!(
                "client id starts with '{}', refusing to register",
                BASTION_CLIENT_PREFIX
            );
            return Err(Error::invalid_request(format!(
                "client id starts with '{}', refusing to register",
                BASTION_CLIENT_PREFIX
            )));
        }

        // The client credentials grant has no person to consent, so what it may get is
        // only ever what an administrator allowed here, and never an administrative scope.
        if let Some(reserved) = service_scopes.reserved() {
            return Err(Error::invalid_request(format!(
                "service_scopes cannot include the reserved scope '{reserved}'"
            )));
        }
        if !service_scopes.is_empty() && !confidential {
            return Err(Error::invalid_request(
                "service_scopes need a confidential client: a public client has no secret to prove who it is",
            ));
        }

        let first = redirect_domains[0].clone();
        let (mut client, secret) = if confidential {
            let secret = Password::generate();
            let client =
                OAuthClient::new_confidential(client_id.into(), first, name.into(), &secret)?;
            (client, Some(secret))
        } else {
            (OAuthClient::new(client_id.into(), first, name.into()), None)
        };

        client.domains = redirect_domains;
        client.service_scopes = service_scopes;
        Ok((client, secret))
    }

    /// Register a client unless it is already registered. An existing client is
    /// never changed.
    #[tracing::instrument(skip(self, db))]
    pub(crate) async fn upsert_client(
        &self,
        db: &Database,
        client_id: &str,
        redirect_domains: &[String],
        name: &str,
        confidential: bool,
        service_scopes: ScopeSet,
    ) -> Result<UpsertClient> {
        let (client, secret) = self
            .new_client(
                client_id,
                redirect_domains,
                name,
                confidential,
                service_scopes,
            )
            .await?;

        if db.clients().create(&client).await? {
            self.clients.invalidate(&client.client_id).await;
            return Ok(UpsertClient::Created(secret));
        }

        // Compare with what is stored, not with a cached copy that may be stale.
        let existing = db.clients().get(client_id).await?.ok_or_else(|| {
            Error::internal(format!("client {client_id} was removed while registering"))
        })?;
        if same_domains(&existing.domains, &client.domains)
            && existing.is_confidential() == confidential
            && existing.service_scopes == client.service_scopes
        {
            Ok(UpsertClient::Exists)
        } else {
            Ok(UpsertClient::Conflict)
        }
    }

    pub async fn rotate_secret(&self, db: &Database, client_id: &str) -> Result<Option<Password>> {
        let client = self.client(db, client_id).await?;
        if client.client_secret.is_some() {
            let secret = Password::generate();
            db.clients()
                .update_secret(&client.client_id, Some(secret.hash()?))
                .await?;
            // The old secret must stop working now, not when its cache entry ages out.
            self.clients.invalidate(&client.client_id).await;
            Ok(Some(secret))
        } else {
            Ok(None)
        }
    }

    /// Register a client. When `confidential` is set, a random secret is generated,
    /// hashed, and stored; the plaintext secret is returned so it can be shown once.
    #[tracing::instrument(skip(self, db))]
    pub async fn register_client(
        &self,
        db: &Database,
        client_id: &str,
        redirect_domain: &str,
        name: &str,
        confidential: bool,
    ) -> Result<Option<Password>> {
        self.register_service_client(
            db,
            client_id,
            &[redirect_domain.to_string()],
            name,
            confidential,
            ScopeSet::new(),
        )
        .await
    }

    /// Register a client which may also use the client credentials grant, for
    /// `service_scopes`.
    #[tracing::instrument(skip(self, db))]
    pub async fn register_service_client(
        &self,
        db: &Database,
        client_id: &str,
        redirect_domains: &[String],
        name: &str,
        confidential: bool,
        service_scopes: ScopeSet,
    ) -> Result<Option<Password>> {
        let (client, secret) = self
            .new_client(
                client_id,
                redirect_domains,
                name,
                confidential,
                service_scopes,
            )
            .await?;

        if !db.clients().create(&client).await? {
            return Err(Error::invalid_request(format!(
                "a client named '{client_id}' is already registered"
            )));
        }
        // A cache entry for this id, from a client since deleted, must not outlive it.
        self.clients.invalidate(&client.client_id).await;
        Ok(secret)
    }

    /// Unregister a client, revoking every user's authorization of it. Returns
    /// whether the client existed.
    #[tracing::instrument(skip(self, db))]
    pub async fn delete_client(&self, db: &Database, client_id: &str) -> Result<bool> {
        let existed = db.clients().delete(client_id).await?;
        // A revoked client must stop working now, not when its cache entry ages out.
        self.clients.invalidate(client_id).await;
        Ok(existed)
    }

    /// Revoke authorization for a client
    #[tracing::instrument(skip(self, db))]
    #[allow(dead_code)]
    pub async fn revoke_authorization(
        &self,
        db: &Database,
        account_id: AccountId,
        client_id: &str,
    ) -> Result<()> {
        tracing::info!(
            %account_id,
            client_id = %client_id,
            "Revoking authorization"
        );

        if db.authorizations().revoke(account_id, client_id).await? {
            Ok(())
        } else {
            Err(OAuthError::builder(OAuthErrorCode::AuthorizationNotFound)
                .client_id(client_id)
                .context("authorization not found for deletion")
                .build()
                .into())
        }
    }

    /// List all authorizations for a user
    #[tracing::instrument(skip(self, db))]
    pub async fn list_authorizations(
        &self,
        db: &Database,
        account_id: AccountId,
    ) -> Result<Vec<AuthorizationInfo>> {
        let mut authorizations = Vec::new();
        for auth in db.authorizations().list(account_id).await? {
            if let Ok(client) = self.get_client(db, &auth.client_id).await {
                authorizations.push(AuthorizationInfo {
                    id: auth.id,
                    client_name: client.name,
                    granted_at: auth.granted_at,
                    last_used: auth.last_used,
                });
            }
        }

        Ok(authorizations)
    }
}

/// Check a client's redirect domains and drop repeats, keeping the order: the first is
/// where a redirect with no host goes. At least one is needed.
fn clean_domains(domains: &[String]) -> Result<Vec<String>> {
    let mut cleaned: Vec<String> = Vec::with_capacity(domains.len());
    for domain in domains {
        if let Err(error) = domain.parse::<Authority>() {
            tracing::warn!("invalid redirect domain: {}", error);
            return Err(Error::invalid_request(format!(
                "invalid redirect domain: {domain}"
            )));
        }
        if !cleaned.contains(domain) {
            cleaned.push(domain.clone());
        }
    }
    if cleaned.is_empty() {
        return Err(Error::invalid_request(
            "a client needs at least one redirect domain",
        ));
    }
    Ok(cleaned)
}

/// Whether two lists name the same domains. The order does not matter.
fn same_domains(a: &[String], b: &[String]) -> bool {
    a.len() == b.len() && a.iter().all(|domain| b.contains(domain))
}

/// Every client, confidential or not, may only be sent to one of its registered redirect hosts.
fn check_redirect(client: &OAuthClient, redirect_uri: &Uri) -> Result<()> {
    match redirect_uri.host() {
        Some(host) if !client.allows_host(host) => {
            let domains = client.domains.join(", ");
            tracing::debug!(
                client = %client.client_id,
                %domains,
                "Invalid client redirect host in request: {host}",
            );
            Err(OAuthError::builder(OAuthErrorCode::InvalidRedirect)
                .client_id(&client.client_id)
                .redirect_uri(redirect_uri.to_string())
                .context(format!(
                    "redirect host {host} does not match a registered domain ({domains})"
                ))
                .build()
                .into())
        }
        _ => Ok(()),
    }
}

fn generate_authorization_code() -> String {
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const CODE_LEN: usize = 32;

    let mut rng = UnwrapErr(SysRng);
    (0..CODE_LEN)
        .map(|_| {
            let idx = rng.random_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Account;
    use uuid::Uuid;

    const EMAIL: &str = "test@example.com";
    const ACCOUNT: AccountId = AccountId::new(Uuid::from_u128(1));

    /// A migrated in-memory database holding one account and one public client.
    async fn setup() -> (OAuth2Manager, Database, OAuthClient) {
        let manager = OAuth2Manager::new(&Config::default());
        let db = Database::in_memory().await.unwrap();
        db.migrate().await.unwrap();
        db.accounts()
            .save(&Account::with_id(ACCOUNT, EMAIL.to_string()))
            .await
            .unwrap();

        let client = OAuthClient::new(
            "my-client".into(),
            "app.example.com".into(),
            "My Client".into(),
        );
        db.clients().save(&client).await.unwrap();
        (manager, db, client)
    }

    async fn issue_code(manager: &OAuth2Manager, db: &Database, client: &OAuthClient) -> String {
        manager
            .create_authorization_code(
                db,
                ACCOUNT,
                client.client_id.clone(),
                "https://app.example.com/callback".parse().unwrap(),
                GrantParameters::default(),
            )
            .await
            .unwrap()
    }

    #[test]
    fn test_generate_authorization_code() {
        let code = generate_authorization_code();
        assert_eq!(code.len(), 32);
        assert!(code.chars().all(|c| c.is_alphanumeric()));
    }

    #[tokio::test]
    async fn test_authorization_flow() {
        let (manager, db, client) = setup().await;

        let code = issue_code(&manager, &db, &client).await;
        assert_eq!(code.len(), 32);

        // Exchange code
        let grant = manager
            .exchange_authorization_code(&db, &code, &client.client_id)
            .await
            .unwrap();

        assert_eq!(grant.account_id, ACCOUNT);
        assert_eq!(grant.client_id, client.client_id);

        // Code should be invalid after use
        let result = manager
            .exchange_authorization_code(&db, &code, &client.client_id)
            .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_unknown_code_is_invalid_grant() {
        let (manager, db, client) = setup().await;

        let error = manager
            .exchange_authorization_code(&db, "not-a-code", &client.client_id)
            .await
            .unwrap_err();
        assert_eq!(error.oauth_error_code(), OAuthErrorCode::InvalidGrant);
    }

    #[tokio::test]
    async fn test_code_for_another_client_is_spent_by_the_attempt() {
        let (manager, db, client) = setup().await;
        let other = OAuthClient::new("other".into(), "other.example.com".into(), "Other".into());
        db.clients().save(&other).await.unwrap();

        let code = issue_code(&manager, &db, &client).await;

        let error = manager
            .exchange_authorization_code(&db, &code, &other.client_id)
            .await
            .unwrap_err();
        assert_eq!(error.oauth_error_code(), OAuthErrorCode::InvalidGrant);

        // The rightful client cannot use it afterwards either.
        assert!(
            manager
                .exchange_authorization_code(&db, &code, &client.client_id)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn test_unknown_client_is_rejected() {
        let (manager, db, _) = setup().await;

        let error = manager
            .create_authorization_code(
                &db,
                ACCOUNT,
                "nobody".to_string(),
                "https://app.example.com/callback".parse().unwrap(),
                GrantParameters::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.oauth_error_code(), OAuthErrorCode::InvalidClient);
    }

    #[tokio::test]
    async fn test_client_authorization() {
        let (manager, db, client) = setup().await;

        // Initially not authorized
        let is_authorized = manager
            .is_client_authorized(&db, ACCOUNT, &client.client_id, None)
            .await
            .unwrap();
        assert!(!is_authorized);

        // Authorize client
        manager
            .authorize_client(
                &db,
                ACCOUNT,
                client.client_id.clone(),
                &"openid".parse().unwrap(),
            )
            .await
            .unwrap();

        // Now authorized
        let is_authorized = manager
            .is_client_authorized(&db, ACCOUNT, &client.client_id, None)
            .await
            .unwrap();
        assert!(is_authorized);

        // It is listed, under the client's name
        let listed = manager.list_authorizations(&db, ACCOUNT).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].client_name, "My Client");

        // Revoke authorization
        manager
            .revoke_authorization(&db, ACCOUNT, &client.client_id)
            .await
            .unwrap();

        // No longer authorized
        let is_authorized = manager
            .is_client_authorized(&db, ACCOUNT, &client.client_id, None)
            .await
            .unwrap();
        assert!(!is_authorized);

        // Revoking again says there was nothing to revoke
        let error = manager
            .revoke_authorization(&db, ACCOUNT, &client.client_id)
            .await
            .unwrap_err();
        assert_eq!(error.status_code(), axum::http::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_authorizing_for_an_unknown_account_fails() {
        let (manager, db, client) = setup().await;

        let error = manager
            .authorize_client(
                &db,
                AccountId::generate(),
                client.client_id.clone(),
                &ScopeSet::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.status_code(), axum::http::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_authorization_code_persists_oidc_params() {
        let (manager, db, client) = setup().await;

        let code = manager
            .create_authorization_code(
                &db,
                ACCOUNT,
                client.client_id.clone(),
                "https://app.example.com/callback".parse().unwrap(),
                GrantParameters {
                    scope: Some("openid email".parse().unwrap()),
                    nonce: Some("n-123".to_string()),
                    code_challenge: Some("chal".to_string()),
                    code_challenge_method: Some("S256".to_string()),
                },
            )
            .await
            .unwrap();

        let grant = manager
            .exchange_authorization_code(&db, &code, &client.client_id)
            .await
            .unwrap();

        assert_eq!(grant.scope.as_ref(), Some(&"openid email".parse().unwrap()));
        assert_eq!(grant.nonce.as_deref(), Some("n-123"));
        assert_eq!(grant.code_challenge.as_deref(), Some("chal"));
        assert_eq!(grant.code_challenge_method.as_deref(), Some("S256"));
    }

    #[tokio::test]
    async fn test_register_confidential_client() {
        let (manager, db, _) = setup().await;

        let secret = manager
            .register_client(&db, "conf-client", "app.example.com", "Conf", true)
            .await
            .unwrap();
        assert!(secret.is_some());

        let client = manager.client(&db, "conf-client").await.unwrap();
        assert!(client.is_confidential());
        assert!(client.verify_secret(secret.unwrap().as_ref()));

        // Public registration returns no secret
        let none = manager
            .register_client(&db, "pub-client", "app.example.com", "Pub", false)
            .await
            .unwrap();
        assert!(none.is_none());
    }

    /// A client's id is its identity. Registering over it would hand over a
    /// client that users have authorized, so it is refused and nothing changes.
    #[tokio::test]
    async fn test_a_client_id_that_is_taken_is_refused() {
        let (manager, db, _) = setup().await;

        let secret = manager
            .register_client(&db, "app", "old.example.com", "Old", true)
            .await
            .unwrap()
            .unwrap();
        // Prime the cache.
        manager.client(&db, "app").await.unwrap();

        for confidential in [true, false] {
            let error = manager
                .register_client(&db, "app", "evil.example.com", "Evil", confidential)
                .await
                .unwrap_err();
            assert_eq!(error.oauth_error_code(), OAuthErrorCode::InvalidRequest);
            assert!(error.public_description().contains("already registered"));
        }

        let client = manager.client(&db, "app").await.unwrap();
        assert_eq!(client.domains, ["old.example.com"]);
        assert_eq!(client.name, "Old");
        assert!(client.verify_secret(secret.as_ref()), "the secret is kept");
    }

    /// To change a client, delete it and register it again. The new one must be
    /// seen at once, not the deleted one from the cache.
    #[tokio::test]
    async fn test_a_deleted_client_can_be_registered_again_immediately() {
        let (manager, db, _) = setup().await;

        manager
            .register_client(&db, "app", "old.example.com", "Old", false)
            .await
            .unwrap();
        // Prime the cache.
        assert_eq!(
            manager.client(&db, "app").await.unwrap().domains,
            ["old.example.com"]
        );

        assert!(manager.delete_client(&db, "app").await.unwrap());
        manager
            .register_client(&db, "app", "new.example.com", "New", false)
            .await
            .unwrap();
        assert_eq!(
            manager.client(&db, "app").await.unwrap().domains,
            ["new.example.com"]
        );
    }

    #[tokio::test]
    async fn test_deleting_a_client_stops_it_working_immediately() {
        let (manager, db, client) = setup().await;
        manager
            .authorize_client(&db, ACCOUNT, client.client_id.clone(), &ScopeSet::default())
            .await
            .unwrap();
        // Prime the cache.
        manager.client(&db, &client.client_id).await.unwrap();

        assert!(manager.delete_client(&db, &client.client_id).await.unwrap());
        assert!(!manager.delete_client(&db, &client.client_id).await.unwrap());

        let error = manager.client(&db, &client.client_id).await.unwrap_err();
        assert_eq!(error.oauth_error_code(), OAuthErrorCode::InvalidClient);
        assert!(
            !db.authorizations()
                .exists(ACCOUNT, &client.client_id)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_validate_redirect_accepts_the_registered_host() {
        let (manager, db, client) = setup().await;
        for uri in [
            "https://app.example.com/callback",
            "https://app.example.com/callback?tenant=a",
            // No host: the registered one is filled in when the code is issued.
            "/callback",
        ] {
            manager
                .validate_redirect(&db, &client.client_id, uri)
                .await
                .unwrap_or_else(|e| panic!("{uri}: {e}"));
        }
    }

    #[tokio::test]
    async fn test_a_client_may_be_sent_to_any_of_its_domains() {
        let (manager, db, _) = setup().await;
        let domains = ["a.example.com".to_string(), "b.example.com".to_string()];
        manager
            .register_service_client(&db, "multi", &domains, "Multi", false, ScopeSet::new())
            .await
            .unwrap();

        for uri in ["https://a.example.com/cb", "https://b.example.com/cb"] {
            manager
                .validate_redirect(&db, "multi", uri)
                .await
                .unwrap_or_else(|e| panic!("{uri}: {e}"));
        }
        manager
            .validate_redirect(&db, "multi", "https://c.example.com/cb")
            .await
            .unwrap_err();

        let client = manager.client(&db, "multi").await.unwrap();
        assert_eq!(client.domains, domains);
    }

    #[tokio::test]
    async fn test_registering_again_with_the_same_domains_in_any_order_is_not_a_conflict() {
        let (manager, db, _) = setup().await;
        let register = |domains: Vec<String>| {
            let (manager, db) = (manager.clone(), db.clone());
            async move {
                manager
                    .upsert_client(&db, "multi", &domains, "Multi", false, ScopeSet::new())
                    .await
                    .unwrap()
            }
        };
        let (a, b) = ("a.example.com".to_string(), "b.example.com".to_string());

        assert!(matches!(
            register(vec![a.clone(), b.clone()]).await,
            UpsertClient::Created(_)
        ));
        assert!(matches!(
            register(vec![b.clone(), a.clone()]).await,
            UpsertClient::Exists
        ));
        assert!(matches!(
            register(vec![a.clone()]).await,
            UpsertClient::Conflict
        ));
        assert!(matches!(
            register(vec![a, b, "c.example.com".into()]).await,
            UpsertClient::Conflict
        ));
    }

    #[tokio::test]
    async fn test_a_client_needs_a_valid_domain() {
        let (manager, db, _) = setup().await;
        for domains in [
            vec![],
            vec!["ok.example.com".to_string(), "not a host".to_string()],
        ] {
            manager
                .register_service_client(&db, "bad", &domains, "Bad", false, ScopeSet::new())
                .await
                .unwrap_err();
        }
    }

    #[tokio::test]
    async fn test_validate_redirect_refuses_everything_else() {
        let (manager, db, client) = setup().await;
        manager
            .register_client(&db, "conf", "app.example.com", "Conf", true)
            .await
            .unwrap();

        // Public and confidential clients alike.
        for client_id in [client.client_id.as_str(), "conf"] {
            for uri in [
                "https://evil.test/callback",
                "https://app.example.com.evil.test/callback",
                "https://evil.test@app.example.com.evil.test/",
                "not a uri",
            ] {
                let error = manager
                    .validate_redirect(&db, client_id, uri)
                    .await
                    .expect_err(uri);
                assert_eq!(
                    error.status_code(),
                    axum::http::StatusCode::BAD_REQUEST,
                    "{client_id} {uri}"
                );
            }
        }

        let unknown = manager
            .validate_redirect(&db, "nobody", "https://app.example.com/callback")
            .await
            .unwrap_err();
        assert_eq!(unknown.status_code(), axum::http::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_a_confidential_client_gets_no_code_for_an_unregistered_host() {
        let (manager, db, _) = setup().await;
        manager
            .register_client(&db, "conf", "app.example.com", "Conf", true)
            .await
            .unwrap();

        let error = manager
            .create_authorization_code(
                &db,
                ACCOUNT,
                "conf".into(),
                "https://evil.test/callback".parse().unwrap(),
                GrantParameters::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.oauth_error_code(), OAuthErrorCode::InvalidRedirect);
    }
}

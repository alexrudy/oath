//! OAuth2 authorization code flow implementation

use crate::models::AccountId;
use crate::models::{AuthorizationCode, DeviceCode, UserCode};
use crate::passwords::{GenerateSecret as _, HashSecret as _};
use std::time::Duration;

use crate::config::Config;
use crate::db::Database;
use crate::db::repos::{Decided, Decision, Polled};
use crate::error::{AuthError, AuthErrorKind, Error, OAuthError, Result};
use crate::models::authorization::AuthorizationInfo;
use crate::models::device::{self, DeviceGrant};
use crate::models::{Authorization, AuthorizationGrant, OAuthClient};
use crate::oauth::access::{AuthenticatedClient, ValidatedClient};
use crate::oauth::guesses::GuessLimiter;
use crate::passwords::Password;
use crate::scope::{BastionScope as _, BastionScopeSet as _};
use http::Uri;
use http::uri::Authority;
use moka::future::Cache;
use oath_types::grant::ClientCredentials;
use oath_types::token::OAuthErrorCode;
use oath_types::{Scope, ScopeSet};
use rand::RngExt as _;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;

pub const BASTION_CLIENT_PREFIX: &str = "bastion:";

/// Client-supplied parameters captured at authorization time and persisted into the
/// authorization grant, so the token endpoint can honour them (OIDC scope/nonce, PKCE).
#[derive(Debug, Default, Clone)]
pub struct GrantParameters {
    pub scope: Option<ScopeSet>,
    /// The resources (RFC 8707) the tokens are for.
    pub resources: Vec<String>,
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

/// What an administrator lets a client do besides the authorization code flow.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ClientScopes {
    /// What the client may get for itself with the client credentials grant
    pub service: ScopeSet,

    /// Capabilities of the client, such as `bastion:admin:device`
    pub capabilities: ScopeSet,

    /// The resource servers the client may ask for tokens for (RFC 8707)
    pub resources: Vec<String>,

    /// Exact redirect URIs. Empty means any URI on the client's domains.
    pub redirect_uris: Vec<String>,
}

/// Who a client made by a registrar belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    /// The namespace it is in.
    pub namespace: String,
    /// The registrar that made it.
    pub registrar: crate::models::RegistrarId,
}

/// Manages OAuth2 authorization flows
#[derive(Debug, Clone)]
pub struct OAuth2Manager {
    authorization_code_ttl: Duration,
    device_code_ttl: Duration,
    device_poll_interval: Duration,
    device_guesses: GuessLimiter,
    clients: Cache<String, OAuthClient>,
}

impl OAuth2Manager {
    /// Create a new OAuth2 manager
    pub fn new(config: &Config) -> Self {
        Self {
            authorization_code_ttl: config.oauth.authorization_code_ttl,
            device_code_ttl: config.oauth.device_code_ttl,
            device_poll_interval: config.oauth.device_poll_interval,
            device_guesses: GuessLimiter::new(
                config.oauth.device_guess_limit,
                config.oauth.device_guess_window,
            ),
            clients: Cache::builder()
                .max_capacity(128)
                .time_to_live(Duration::from_secs(60))
                .build(),
        }
    }

    /// A client for the protocol endpoints: a disabled one is refused as if it were unknown.
    async fn get_client(&self, db: &Database, client_id: &str) -> Result<OAuthClient> {
        let client = self.get_client_any(db, client_id).await?;
        if client.is_disabled() {
            tracing::debug!(client_id, reason = ?client.disabled_reason, "Client is disabled");
            return Err(OAuthError::builder(OAuthErrorCode::InvalidClient)
                .client_id(client_id)
                .context("client is disabled")
                .build()
                .into());
        }
        Ok(client)
    }

    /// A client, disabled or not (cached). For administration: nothing a person or a client
    /// can reach should use it.
    async fn get_client_any(&self, db: &Database, client_id: &str) -> Result<OAuthClient> {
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

    /// Look up a registered client (cached). Errors with `InvalidClient` if it is unknown or
    /// disabled.
    pub async fn client(&self, db: &Database, client_id: &str) -> Result<OAuthClient> {
        self.get_client(db, client_id).await
    }

    /// Look up a registered client even if it is disabled (cached). Errors with
    /// `InvalidClient` if unknown. For administration.
    pub async fn client_any(&self, db: &Database, client_id: &str) -> Result<OAuthClient> {
        self.get_client_any(db, client_id).await
    }

    /// Drop what is cached of a client, after a change made outside the manager.
    pub async fn forget_client(&self, client_id: &str) {
        self.clients.invalidate(client_id).await;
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
                .as_ref()
                .map(secret::Secret::revealed)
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
                .as_ref()
                .map(secret::Secret::revealed)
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
    #[tracing::instrument(skip_all, fields(account_id = %account_id, client_id = %client_id))]
    pub async fn create_authorization_code(
        &self,
        db: &Database,
        account_id: AccountId,
        client_id: String,
        redirect_uri: Uri,
        params: GrantParameters,
    ) -> Result<AuthorizationCode> {
        let client = self.get_client(db, &client_id).await?;

        check_redirect(&client, &redirect_uri)?;
        super::resource::permit(&client, &params.resources)?;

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
            db.clock().now(),
        );
        grant.scope = params.scope;
        grant.resources = params.resources;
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
    #[tracing::instrument(skip_all, fields(client_id = %client_id))]
    pub async fn exchange_authorization_code(
        &self,
        db: &Database,
        code: &AuthorizationCode,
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
        if !grant.is_valid(db.clock().now()) {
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
    #[tracing::instrument(skip_all, fields(account_id = %account_id, client_id = %client_id, scopes = ?scopes))]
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
    #[tracing::instrument(skip_all, fields(account_id = %account_id, client_id = %client_id, scopes = ?scopes))]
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
    #[tracing::instrument(skip_all, fields(account_id = %account_id, client_id = %client_id))]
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
        scopes: ClientScopes,
        owner: Option<&Owner>,
    ) -> Result<(OAuthClient, Option<Password>)> {
        let ClientScopes {
            service: service_scopes,
            capabilities,
            resources,
            redirect_uris,
        } = scopes;
        check_resources(&resources)?;
        let redirect_domains = clean_domains(redirect_domains)?;
        let redirect_uris = clean_redirect_uris(&redirect_uris)?;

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

        check_service_scopes(&service_scopes, confidential)?;

        // Only the capabilities Bastion defines mean anything, and a typo must not pass for
        // one.
        if let Some(unknown) = capabilities
            .iter()
            .find(|capability| **capability != Scope::BASTION_DEVICE)
        {
            return Err(Error::invalid_request(format!(
                "'{unknown}' is not a capability of a client"
            )));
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
        client.capabilities = capabilities;
        client.resources = resources;
        client.redirect_uris = redirect_uris;
        if let Some(owner) = owner {
            client.namespace = owner.namespace.clone();
            client.registrar = Some(owner.registrar);
        }
        Ok((client, secret))
    }

    /// Register a client unless it is already registered. An existing client is
    /// never changed.
    #[cfg(test)]
    #[tracing::instrument(skip_all, fields(client_id = %client_id, confidential, scopes = ?scopes))]
    pub(crate) async fn upsert_client(
        &self,
        db: &Database,
        client_id: &str,
        redirect_domains: &[String],
        name: &str,
        confidential: bool,
        scopes: ClientScopes,
    ) -> Result<UpsertClient> {
        self.upsert_client_for(
            db,
            client_id,
            redirect_domains,
            name,
            confidential,
            scopes,
            None,
            false,
        )
        .await
    }

    /// Make or replace a client, for one that belongs to `owner` if there is one. With
    /// `dry_run`, every check is made and nothing is stored: a client which would be made is
    /// answered as `Created` with no secret.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn upsert_client_for(
        &self,
        db: &Database,
        client_id: &str,
        redirect_domains: &[String],
        name: &str,
        confidential: bool,
        scopes: ClientScopes,
        owner: Option<&Owner>,
        dry_run: bool,
    ) -> Result<UpsertClient> {
        let (client, secret) = self
            .new_client(
                client_id,
                redirect_domains,
                name,
                confidential,
                scopes,
                owner,
            )
            .await?;

        if dry_run {
            if db.clients().get(client_id).await?.is_none() {
                return Ok(UpsertClient::Created(None));
            }
        } else if db.clients().create(&client).await? {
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
            && existing.capabilities == client.capabilities
            && same_domains(&existing.resources, &client.resources)
            && same_domains(&existing.redirect_uris, &client.redirect_uris)
            && existing.namespace == client.namespace
        {
            Ok(UpsertClient::Exists)
        } else {
            Ok(UpsertClient::Conflict)
        }
    }

    pub async fn rotate_secret(&self, db: &Database, client_id: &str) -> Result<Option<Password>> {
        let client = self.client_any(db, client_id).await?;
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

    /// Give a public client a service secret, replacing any it has. The plaintext is returned
    /// so it can be shown once. `None` for a client which is not there.
    ///
    /// Refused for a confidential client, which has a secret already, and for one which
    /// registered itself, since anyone may have done that.
    #[tracing::instrument(skip_all, fields(client_id = %client_id))]
    pub async fn set_service_secret(
        &self,
        db: &Database,
        client_id: &str,
    ) -> Result<Option<Password>> {
        let Some(client) = db.clients().get(client_id).await? else {
            return Ok(None);
        };
        check_service_secret_allowed(&client)?;
        let secret = Password::generate();
        db.clients()
            .update_service_secret(client_id, Some(secret.hash()?))
            .await?;
        // The old secret must stop working now, not when its cache entry ages out.
        self.clients.invalidate(client_id).await;
        Ok(Some(secret))
    }

    /// Take away a client's service secret. Returns whether it had one.
    #[tracing::instrument(skip_all, fields(client_id = %client_id))]
    pub async fn remove_service_secret(&self, db: &Database, client_id: &str) -> Result<bool> {
        let Some(client) = db.clients().get(client_id).await? else {
            return Ok(false);
        };
        if client.service_secret.is_none() {
            return Ok(false);
        }
        db.clients().update_service_secret(client_id, None).await?;
        self.clients.invalidate(client_id).await;
        Ok(true)
    }

    /// Authenticate a client's own service: a confidential client by its secret, and a
    /// public one by its service secret.
    ///
    /// For questions a service asks about its own accounts. It is not client authentication
    /// in the OAuth sense: the token, revocation and introspection endpoints use
    /// [`authenticate_client`](Self::authenticate_client), which a service secret never
    /// satisfies.
    pub async fn authenticate_service(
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

        if !credentials
            .client_secret
            .as_ref()
            .map(secret::Secret::revealed)
            .is_some_and(|secret| client.verify_service(secret))
        {
            tracing::debug!(client_id=%credentials.client_id, "Service failed to authenticate");
            return Err(Error::unauthorized());
        }

        Ok(AuthenticatedClient {
            client_id: credentials.client_id.clone(),
        })
    }

    /// Register a client. When `confidential` is set, a random secret is generated,
    /// hashed, and stored; the plaintext secret is returned so it can be shown once.
    #[tracing::instrument(skip_all, fields(client_id = %client_id, confidential))]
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
            ClientScopes::default(),
        )
        .await
    }

    /// Register a client with `scopes`: the service scopes it may get with the client
    /// credentials grant, and its capabilities, such as the device flow.
    #[tracing::instrument(skip_all, fields(client_id = %client_id, confidential, scopes = ?scopes))]
    pub async fn register_service_client(
        &self,
        db: &Database,
        client_id: &str,
        redirect_domains: &[String],
        name: &str,
        confidential: bool,
        scopes: ClientScopes,
    ) -> Result<Option<Password>> {
        self.register_client_for(
            db,
            client_id,
            redirect_domains,
            name,
            confidential,
            scopes,
            None,
            false,
        )
        .await
    }

    /// As [`register_service_client`](Self::register_service_client), for a client that
    /// belongs to `owner`. With `dry_run`, every check is made and nothing is stored, and no
    /// secret is returned.
    #[allow(clippy::too_many_arguments)]
    pub async fn register_client_for(
        &self,
        db: &Database,
        client_id: &str,
        redirect_domains: &[String],
        name: &str,
        confidential: bool,
        scopes: ClientScopes,
        owner: Option<&Owner>,
        dry_run: bool,
    ) -> Result<Option<Password>> {
        let (client, secret) = self
            .new_client(
                client_id,
                redirect_domains,
                name,
                confidential,
                scopes,
                owner,
            )
            .await?;

        let taken = || {
            Error::invalid_request(format!(
                "a client named '{client_id}' is already registered"
            ))
        };
        if dry_run {
            return match db.clients().get(client_id).await? {
                Some(_) => Err(taken()),
                None => Ok(None),
            };
        }
        if !db.clients().create(&client).await? {
            return Err(taken());
        }
        // A cache entry for this id, from a client since deleted, must not outlive it.
        self.clients.invalidate(&client.client_id).await;
        Ok(secret)
    }

    /// Enable a client which was disabled. A confidential client's secret, or a public one's
    /// service secret, is replaced first, unless `keep_secret`, since whoever held the registrar's credential may have read it:
    /// the new secret is returned. Returns `None` for a client that is not there.
    #[tracing::instrument(skip_all, fields(client_id = %client_id, keep_secret))]
    pub async fn enable_client(
        &self,
        db: &Database,
        client_id: &str,
        keep_secret: bool,
    ) -> Result<Option<Option<Password>>> {
        let Some(client) = db.clients().get(client_id).await? else {
            return Ok(None);
        };
        let secret = if keep_secret {
            None
        } else if client.is_confidential() {
            self.rotate_secret(db, client_id).await?
        } else if client.service_secret.is_some() {
            self.set_service_secret(db, client_id).await?
        } else {
            None
        };
        db.registrars().enable_client(client_id).await?;
        self.clients.invalidate(client_id).await;
        Ok(Some(secret))
    }

    /// Allow or forbid a client to issue device codes (RFC 8628). Returns whether the
    /// client exists. Requests the client has under way are ended by a refusal: they are not
    /// answered or collected while it may not use the flow.
    #[tracing::instrument(skip_all, fields(client_id = %client_id, allowed))]
    pub async fn set_device_flow(
        &self,
        db: &Database,
        client_id: &str,
        allowed: bool,
    ) -> Result<bool> {
        let Some(client) = db.clients().get(client_id).await? else {
            return Ok(false);
        };
        let mut capabilities = client.capabilities;
        if allowed {
            if !capabilities.has(&Scope::BASTION_DEVICE) {
                capabilities.push(Scope::BASTION_DEVICE);
            }
        } else {
            capabilities = capabilities
                .iter()
                .filter(|capability| **capability != Scope::BASTION_DEVICE)
                .cloned()
                .collect();
        }
        db.clients()
            .update_capabilities(client_id, &capabilities)
            .await?;
        // The change must apply now, not when the cache entry ages out.
        self.clients.invalidate(client_id).await;
        Ok(true)
    }

    /// Replace a client's capabilities. Only the capabilities Bastion defines mean anything.
    /// Returns whether the client exists.
    #[tracing::instrument(skip_all, fields(client_id = %client_id))]
    pub async fn set_capabilities(
        &self,
        db: &Database,
        client_id: &str,
        capabilities: &ScopeSet,
    ) -> Result<bool> {
        if let Some(unknown) = capabilities
            .iter()
            .find(|capability| **capability != Scope::BASTION_DEVICE)
        {
            return Err(Error::invalid_request(format!(
                "'{unknown}' is not a capability of a client"
            )));
        }
        if db.clients().get(client_id).await?.is_none() {
            return Ok(false);
        }
        db.clients()
            .update_capabilities(client_id, capabilities)
            .await?;
        self.clients.invalidate(client_id).await;
        Ok(true)
    }

    /// Change only what is given of a client's name, redirect domains, service scopes and
    /// capabilities, held to the same rules as registration. Everything is checked before
    /// anything is written. Returns whether the client exists.
    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(skip_all, fields(client_id = %client_id))]
    pub async fn patch_client(
        &self,
        db: &Database,
        client_id: &str,
        name: Option<&str>,
        domains: Option<&[String]>,
        redirect_uris: Option<&[String]>,
        service_scopes: Option<ScopeSet>,
        capabilities: Option<ScopeSet>,
        resources: Option<&[String]>,
        dry_run: bool,
    ) -> Result<bool> {
        let Some(client) = db.clients().get(client_id).await? else {
            return Ok(false);
        };
        let name = match name.map(str::trim) {
            Some("") => return Err(Error::invalid_request("a client needs a name")),
            Some(name) => name.to_owned(),
            None => client.name.clone(),
        };
        let domains = match domains {
            Some(domains) => clean_domains(domains)?,
            None => client.domains.clone(),
        };
        let service_scopes = service_scopes.unwrap_or_else(|| client.service_scopes.clone());
        check_service_scopes(&service_scopes, client.is_confidential())?;
        if let Some(capabilities) = &capabilities
            && let Some(unknown) = capabilities
                .iter()
                .find(|capability| **capability != Scope::BASTION_DEVICE)
        {
            return Err(Error::invalid_request(format!(
                "'{unknown}' is not a capability of a client"
            )));
        }

        if let Some(resources) = resources {
            check_resources(resources)?;
        }
        let redirect_uris = redirect_uris.map(clean_redirect_uris).transpose()?;

        if dry_run {
            return Ok(true);
        }
        db.clients()
            .update_settings(client_id, &domains, &name, &service_scopes)
            .await?;
        if let Some(resources) = resources {
            db.clients().update_resources(client_id, resources).await?;
        }
        if let Some(capabilities) = capabilities {
            db.clients()
                .update_capabilities(client_id, &capabilities)
                .await?;
        }
        if let Some(redirect_uris) = redirect_uris {
            db.clients()
                .update_redirect_uris(client_id, &redirect_uris)
                .await?;
        }
        self.clients.invalidate(client_id).await;
        Ok(true)
    }

    /// Change a registered client's name, redirect domains, service scopes and resources,
    /// held to the same rules as registration. Returns whether the client exists.
    ///
    /// Its id, type, secret and users' authorizations are kept. Tokens already issued
    /// keep their scopes until they expire, and a refresh token which names a resource the
    /// client no longer has is refused.
    #[tracing::instrument(skip_all, fields(client_id = %client_id))]
    pub async fn update_client(
        &self,
        db: &Database,
        client_id: &str,
        redirect_domains: &[String],
        name: &str,
        service_scopes: ScopeSet,
        resources: &[String],
    ) -> Result<bool> {
        let Some(client) = db.clients().get(client_id).await? else {
            return Ok(false);
        };
        check_resources(resources)?;
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::invalid_request("a client needs a name"));
        }
        let redirect_domains = clean_domains(redirect_domains)?;
        check_service_scopes(&service_scopes, client.is_confidential())?;

        tracing::info!(
            old_domains = ?client.domains,
            new_domains = ?redirect_domains,
            old_service_scopes = %client.service_scopes,
            new_service_scopes = %service_scopes,
            "Updating client"
        );
        db.clients()
            .update_settings(client_id, &redirect_domains, name, &service_scopes)
            .await?;
        db.clients().update_resources(client_id, resources).await?;
        // A removed domain or scope must stop working now, not when the entry ages out.
        self.clients.invalidate(client_id).await;
        Ok(true)
    }

    /// Unregister a client, revoking every user's authorization of it. Returns
    /// whether the client existed.
    #[tracing::instrument(skip_all, fields(client_id = %client_id))]
    pub async fn delete_client(&self, db: &Database, client_id: &str) -> Result<bool> {
        let existed = db.clients().delete(client_id).await?;
        // A revoked client must stop working now, not when its cache entry ages out.
        self.clients.invalidate(client_id).await;
        Ok(existed)
    }

    /// Revoke authorization for a client
    #[tracing::instrument(skip_all, fields(account_id = %account_id, client_id = %client_id))]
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
    #[tracing::instrument(skip_all, fields(account_id = %account_id))]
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
                    scopes: auth.scopes,
                });
            }
        }

        Ok(authorizations)
    }
}

/// Check a client's redirect domains and drop repeats, keeping the order: the first is
/// where a redirect with no host goes. At least one is needed.
/// A device's request, started and stored. Hand `device_code` to the device and show the
/// person `user_code`.
#[derive(Debug, Clone)]
pub struct DeviceAuthorization {
    /// What the device polls with. Not stored: only its hash is.
    pub device_code: DeviceCode,

    /// What the person types, as stored. Show it with [`device::display_user_code`].
    pub user_code: UserCode,

    /// How long both codes work.
    pub expires_in: Duration,

    /// The least time the device waits between polls.
    pub interval: Duration,
}

/// A device's request as the person who is asked to answer it sees it.
#[derive(Debug, Clone)]
pub struct DeviceRequest {
    /// The user code, as stored
    pub user_code: UserCode,

    /// The client the device runs
    pub client: OAuthClient,

    /// What the device asks for
    pub scope: Option<ScopeSet>,

    /// The resource servers the device asks for tokens for
    pub resources: Vec<String>,
}

/// Why a person's answer to a device's request was not recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceAnswerError {
    /// No live request has this code.
    Unknown,

    /// Somebody answered already.
    Answered,

    /// The account has guessed wrong too often, and is not let answer for a while.
    Locked,
}

/// What looking up the request for a typed code found.
#[derive(Debug, Clone)]
pub enum DeviceLookup {
    /// A live request nobody has answered.
    Found(Box<DeviceRequest>),

    /// No such request: a wrong code, or one that is spent, expired or not a code. It counted
    /// as a wrong guess.
    Unknown,

    /// The account has guessed wrong too often. Nothing was looked up.
    Locked,
}

fn not_allowed_the_device_flow(client_id: &str) -> Error {
    OAuthError::builder(OAuthErrorCode::UnauthorizedClient)
        .client_id(client_id)
        .context("the client may not use the device flow")
        .build()
        .into()
}

impl OAuth2Manager {
    /// Start a device's request (RFC 8628 section 3.1).
    ///
    /// Only a client which an administrator allowed the device flow (the
    /// `bastion:admin:device` capability) may ask, and is refused with `unauthorized_client`
    /// otherwise. Whether the client is who it says is the caller's to check, if it is
    /// confidential. Asking for a reserved scope is refused with `invalid_scope`.
    #[tracing::instrument(skip_all, fields(client_id = %client_id, scope = ?scope))]
    pub async fn start_device_authorization(
        &self,
        db: &Database,
        client_id: &str,
        scope: Option<ScopeSet>,
        resources: Vec<String>,
    ) -> Result<DeviceAuthorization> {
        // An unknown client is an unauthenticated one.
        let client = self
            .get_client(db, client_id)
            .await
            .map_err(|error| match error {
                Error::OAuth(ref oauth) if *oauth.kind() == OAuthErrorCode::InvalidClient => {
                    Error::unauthorized()
                }
                other => other,
            })?;
        if !client.may_use_device_flow() {
            return Err(not_allowed_the_device_flow(client_id));
        }

        if let Some(reserved) = scope.as_ref().and_then(|scope| scope.reserved()) {
            tracing::debug!(%reserved, "Device authorization asked for a reserved scope");
            return Err(OAuthError::builder(OAuthErrorCode::InvalidScope)
                .client_id(client_id)
                .context("scope not permitted")
                .build()
                .into());
        }

        super::resource::permit(&client, &resources)?;

        // A collision of 2.6e10 codes is rare, and a few more tries are plenty.
        for _ in 0..8 {
            let device_code = device::generate_device_code();
            let user_code = device::generate_user_code();
            let mut grant = DeviceGrant::new(
                &device_code,
                user_code.clone(),
                client_id.to_string(),
                scope.clone(),
                self.device_code_ttl,
                self.device_poll_interval,
                db.clock().now(),
            );
            grant.resources = resources.clone();
            if db.device_grants().create(&grant).await? {
                tracing::info!(client_id, "Device authorization started");
                return Ok(DeviceAuthorization {
                    device_code,
                    user_code,
                    expires_in: self.device_code_ttl,
                    interval: self.device_poll_interval,
                });
            }
        }
        Err(Error::internal("could not find an unused user code"))
    }

    /// The request `account_id` typed the code of, if it is live and nobody has answered it.
    ///
    /// `typed` is what the person typed. Anything which cannot be a user code is as
    /// unknown as a code nobody was given, and counts as a wrong guess. An account which has
    /// guessed wrong too often is not let look anything up for a while, however right the
    /// code: see [`GuessLimiter`].
    pub async fn device_request(
        &self,
        db: &Database,
        account_id: AccountId,
        typed: &str,
    ) -> Result<DeviceLookup> {
        if self.device_guesses.is_locked(account_id) {
            tracing::warn!(%account_id, "Too many wrong device codes");
            return Ok(DeviceLookup::Locked);
        }

        let found = self.find_device_request(db, typed).await?;
        match found {
            Some(request) => Ok(DeviceLookup::Found(Box::new(request))),
            None => {
                self.device_guesses.record_miss(account_id);
                Ok(DeviceLookup::Unknown)
            }
        }
    }

    async fn find_device_request(
        &self,
        db: &Database,
        typed: &str,
    ) -> Result<Option<DeviceRequest>> {
        let Some(user_code) = device::normalize_user_code(typed) else {
            return Ok(None);
        };
        let Some(grant) = db.device_grants().find_by_user_code(&user_code).await? else {
            return Ok(None);
        };
        if grant.status != device::DeviceStatus::Pending {
            return Ok(None);
        }
        // A client which was deleted, or may not use the flow any more, leaves a request
        // nobody should answer.
        let Ok(client) = self.get_client(db, &grant.client_id).await else {
            return Ok(None);
        };
        if !client.may_use_device_flow() {
            return Ok(None);
        }
        Ok(Some(DeviceRequest {
            user_code,
            client,
            scope: grant.scope,
            resources: grant.resources,
        }))
    }

    /// Record `account_id`'s answer to the device's request which has this user code.
    ///
    /// An approval records the authorization, as the consent page of the authorization
    /// code flow does, so the person finds the client among the applications they
    /// authorized and can revoke it there.
    #[tracing::instrument(skip_all, fields(account_id = %account_id, approve))]
    pub async fn answer_device_request(
        &self,
        db: &Database,
        account_id: AccountId,
        typed: &str,
        approve: bool,
    ) -> Result<std::result::Result<(), DeviceAnswerError>> {
        let request = match self.device_request(db, account_id, typed).await? {
            DeviceLookup::Found(request) => request,
            DeviceLookup::Unknown => return Ok(Err(DeviceAnswerError::Unknown)),
            DeviceLookup::Locked => return Ok(Err(DeviceAnswerError::Locked)),
        };

        let decision = if approve {
            self.authorize_client(
                db,
                account_id,
                request.client.client_id.clone(),
                &request.scope.clone().unwrap_or_default(),
            )
            .await?;
            Decision::Approve(account_id)
        } else {
            Decision::Deny
        };

        Ok(
            match db
                .device_grants()
                .decide(&request.user_code, decision)
                .await?
            {
                Decided::Recorded(_) => {
                    tracing::info!(%account_id, client_id = %request.client.client_id, approve, "Device request answered");
                    Ok(())
                }
                Decided::Unknown | Decided::Expired => Err(DeviceAnswerError::Unknown),
                Decided::Answered => Err(DeviceAnswerError::Answered),
            },
        )
    }

    /// A device polls the token endpoint (RFC 8628 section 3.5).
    ///
    /// Returns the approved request, which is spent: the caller issues the tokens. Every
    /// other state is the error RFC 8628 names for it.
    #[tracing::instrument(skip_all, fields(client_id))]
    pub async fn poll_device_request(
        &self,
        db: &Database,
        device_code: &DeviceCode,
        client_id: &str,
    ) -> Result<DeviceGrant> {
        let polled = db
            .device_grants()
            .poll(
                &device::hash_device_code(device_code),
                client_id,
                db.clock().now(),
            )
            .await?;

        let (code, context) = match polled {
            Polled::Approved(grant) => return Ok(*grant),
            Polled::Pending => (
                OAuthErrorCode::AuthorizationPending,
                "the person has not answered yet",
            ),
            Polled::SlowDown => (OAuthErrorCode::SlowDown, "polling too fast"),
            Polled::Denied => {
                // RFC 8628 section 3.5 answers 400, not the 403 which access_denied
                // usually has.
                return Err(OAuthError::builder(OAuthErrorCode::AccessDenied)
                    .client_id(client_id)
                    .status(http::StatusCode::BAD_REQUEST)
                    .context("the person refused")
                    .build()
                    .into());
            }
            Polled::Expired => (OAuthErrorCode::ExpiredToken, "the device code has expired"),
            Polled::Unknown => (OAuthErrorCode::InvalidGrant, "the device code is not valid"),
            Polled::OtherClient => (
                OAuthErrorCode::InvalidGrant,
                "the device code was issued to another client",
            ),
        };
        Err(OAuthError::builder(code)
            .client_id(client_id)
            .context(context)
            .build()
            .into())
    }
}

/// The client credentials grant has no person to consent, so what it may get is only
/// ever what an administrator allowed, and never an administrative scope.
fn check_service_scopes(service_scopes: &ScopeSet, confidential: bool) -> Result<()> {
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
    Ok(())
}

/// Refuse a service secret for a client which may not have one.
pub(crate) fn check_service_secret_allowed(client: &OAuthClient) -> Result<()> {
    if client.is_confidential() {
        return Err(Error::invalid_request(
            "a confidential client's own secret already does what a service secret would",
        ));
    }
    if client.is_dynamic() {
        return Err(Error::invalid_request(
            "a client which registered itself cannot have a service secret",
        ));
    }
    Ok(())
}

fn check_resources(resources: &[String]) -> Result<()> {
    super::resource::check_list(resources)
        .map_err(|problem| Error::invalid_request(format!("invalid resources: {problem}")))
}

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

/// Check and de-duplicate the exact redirect URIs a registrar or administrator gave: the same
/// rules as for a client that registers itself.
fn clean_redirect_uris(uris: &[String]) -> Result<Vec<String>> {
    let mut cleaned: Vec<String> = Vec::with_capacity(uris.len());
    for uri in uris {
        crate::oauth::register::check_redirect_uri(uri)
            .map_err(|_| Error::invalid_request(format!("invalid redirect URI: {uri}")))?;
        if !cleaned.contains(uri) {
            cleaned.push(uri.clone());
        }
    }
    Ok(cleaned)
}

/// Whether two lists name the same domains. The order does not matter.
fn same_domains(a: &[String], b: &[String]) -> bool {
    a.len() == b.len() && a.iter().all(|domain| b.contains(domain))
}

/// Every client, confidential or not, may only be sent to a redirect it registered: one of
/// its redirect hosts, or, for a client that registered itself, one of its redirect URIs.
fn check_redirect(client: &OAuthClient, redirect_uri: &Uri) -> Result<()> {
    if client.allows_redirect(redirect_uri) {
        return Ok(());
    }
    let context = if client.redirect_uris.is_empty() {
        let domains = client.domains.join(", ");
        tracing::debug!(
            client = %client.client_id,
            %domains,
            "Invalid client redirect host in request: {redirect_uri}",
        );
        format!(
            "redirect host {} does not match a registered domain ({domains})",
            redirect_uri.host().unwrap_or_default()
        )
    } else {
        tracing::debug!(
            client = %client.client_id,
            "Redirect URI in request is not registered: {redirect_uri}",
        );
        "redirect URI does not match a registered redirect URI".to_string()
    };
    Err(OAuthError::builder(OAuthErrorCode::InvalidRedirect)
        .client_id(&client.client_id)
        .redirect_uri(redirect_uri.to_string())
        .context(context)
        .build()
        .into())
}

fn generate_authorization_code() -> AuthorizationCode {
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const CODE_LEN: usize = 32;

    let mut rng = UnwrapErr(SysRng);
    (0..CODE_LEN)
        .map(|_| {
            let idx = rng.random_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect::<String>()
        .into()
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

        let mut client = OAuthClient::new(
            "my-client".into(),
            "app.example.com".into(),
            "My Client".into(),
        );
        client.capabilities = [Scope::BASTION_DEVICE].into_iter().collect();
        db.clients().save(&client).await.unwrap();
        (manager, db, client)
    }

    async fn issue_code(
        manager: &OAuth2Manager,
        db: &Database,
        client: &OAuthClient,
    ) -> AuthorizationCode {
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
        let code = code.reveal();
        assert_eq!(code.len(), 32);
        assert!(code.chars().all(|c| c.is_alphanumeric()));
    }

    #[tokio::test]
    async fn test_authorization_flow() {
        let (manager, db, client) = setup().await;

        let code = issue_code(&manager, &db, &client).await;
        assert_eq!(code.reveal().len(), 32);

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
            .exchange_authorization_code(&db, &"not-a-code".to_string().into(), &client.client_id)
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

    fn error_code(error: Error) -> OAuthErrorCode {
        match error {
            Error::OAuth(oauth) => oauth.kind().clone(),
            other => panic!("not an OAuth error: {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_device_request_is_started_answered_and_collected() {
        let (manager, db, client) = setup().await;
        let scope: ScopeSet = "openid email".parse().unwrap();

        let started = manager
            .start_device_authorization(&db, &client.client_id, Some(scope.clone()), Vec::new())
            .await
            .unwrap();
        assert_eq!(started.expires_in, Config::default().oauth.device_code_ttl);
        assert_eq!(
            started.interval,
            Config::default().oauth.device_poll_interval
        );

        // The person sees who asks and for what, however they type the code.
        let request = manager
            .device_request(
                &db,
                ACCOUNT,
                &device::display_user_code(&started.user_code).to_lowercase(),
            )
            .await
            .unwrap();
        let DeviceLookup::Found(request) = request else {
            panic!("no request for that code: {request:?}");
        };
        assert_eq!(request.client.client_id, client.client_id);
        assert_eq!(request.scope, Some(scope.clone()));

        // Approving records the authorization, as the consent page does.
        let answered = manager
            .answer_device_request(&db, ACCOUNT, started.user_code.reveal(), true)
            .await
            .unwrap();
        assert_eq!(answered, Ok(()));
        assert!(
            manager
                .is_client_authorized(&db, ACCOUNT, &client.client_id, Some(&scope))
                .await
                .unwrap()
        );

        let grant = manager
            .poll_device_request(&db, &started.device_code, &client.client_id)
            .await
            .unwrap();
        assert_eq!(grant.status, device::DeviceStatus::Approved(ACCOUNT));
        assert_eq!(grant.scope, Some(scope));
    }

    #[tokio::test]
    async fn a_device_which_polls_hears_what_rfc_8628_says() {
        let (manager, db, client) = setup().await;
        let id = client.client_id.as_str();
        let started = manager
            .start_device_authorization(&db, id, None, Vec::new())
            .await
            .unwrap();
        let polled = |code: &DeviceCode| {
            let (manager, db, code) = (manager.clone(), db.clone(), code.clone());
            async move { manager.poll_device_request(&db, &code, id).await }
        };

        let pending = polled(&started.device_code).await.unwrap_err();
        assert_eq!(error_code(pending), OAuthErrorCode::AuthorizationPending);

        // The default interval is not up.
        let early = polled(&started.device_code).await.unwrap_err();
        assert_eq!(error_code(early), OAuthErrorCode::SlowDown);

        let unknown = polled(&"never-issued".to_string().into())
            .await
            .unwrap_err();
        assert_eq!(error_code(unknown), OAuthErrorCode::InvalidGrant);
    }

    #[tokio::test]
    async fn a_refusal_reaches_the_device_once() {
        let (manager, db, client) = setup().await;
        let id = client.client_id.as_str();
        let started = manager
            .start_device_authorization(&db, id, None, Vec::new())
            .await
            .unwrap();

        let answered = manager
            .answer_device_request(&db, ACCOUNT, started.user_code.reveal(), false)
            .await
            .unwrap();
        assert_eq!(answered, Ok(()));
        assert!(
            !manager
                .is_client_authorized(&db, ACCOUNT, id, None)
                .await
                .unwrap(),
            "refusing authorizes nothing"
        );

        let denied = manager
            .poll_device_request(&db, &started.device_code, id)
            .await
            .unwrap_err();
        assert_eq!(error_code(denied), OAuthErrorCode::AccessDenied);
    }

    #[tokio::test]
    async fn a_request_cannot_be_answered_twice_or_by_a_wrong_code() {
        let (manager, db, client) = setup().await;
        let started = manager
            .start_device_authorization(&db, &client.client_id, None, Vec::new())
            .await
            .unwrap();

        assert_eq!(
            manager
                .answer_device_request(&db, ACCOUNT, "BCDFGHJK", true)
                .await
                .unwrap(),
            Err(DeviceAnswerError::Unknown)
        );
        assert_eq!(
            manager
                .answer_device_request(&db, ACCOUNT, "nonsense", true)
                .await
                .unwrap(),
            Err(DeviceAnswerError::Unknown)
        );

        manager
            .answer_device_request(&db, ACCOUNT, started.user_code.reveal(), false)
            .await
            .unwrap()
            .unwrap();
        // Once answered, a request is not shown to anyone, and so not answered again.
        assert!(matches!(
            manager
                .device_request(&db, ACCOUNT, started.user_code.reveal())
                .await
                .unwrap(),
            DeviceLookup::Unknown
        ));
        assert_eq!(
            manager
                .answer_device_request(&db, ACCOUNT, started.user_code.reveal(), true)
                .await
                .unwrap(),
            Err(DeviceAnswerError::Unknown)
        );
    }

    #[tokio::test]
    async fn a_client_needs_the_capability_to_start_a_request() {
        let (manager, db, client) = setup().await;
        let started = manager
            .start_device_authorization(&db, &client.client_id, None, Vec::new())
            .await
            .unwrap();

        // Taking the capability away stops the new, and the old: nobody is asked to answer.
        assert!(
            manager
                .set_device_flow(&db, &client.client_id, false)
                .await
                .unwrap()
        );
        let refused = manager
            .start_device_authorization(&db, &client.client_id, None, Vec::new())
            .await
            .unwrap_err();
        assert_eq!(error_code(refused), OAuthErrorCode::UnauthorizedClient);
        assert!(matches!(
            manager
                .device_request(&db, ACCOUNT, started.user_code.reveal())
                .await
                .unwrap(),
            DeviceLookup::Unknown
        ));

        // And giving it back restores them.
        manager
            .set_device_flow(&db, &client.client_id, true)
            .await
            .unwrap();
        assert!(matches!(
            manager
                .device_request(&db, ACCOUNT, started.user_code.reveal())
                .await
                .unwrap(),
            DeviceLookup::Found(_)
        ));
        assert!(!manager.set_device_flow(&db, "nobody", true).await.unwrap());
    }

    #[tokio::test]
    async fn only_the_capabilities_bastion_defines_are_accepted() {
        let (manager, db, _) = setup().await;
        let domains = ["app.example.com".to_string()];

        for capabilities in [
            "publish:library",
            "bastion:admin:clients",
            "bastion:admin:device typo",
        ] {
            let error = manager
                .register_service_client(
                    &db,
                    "odd",
                    &domains,
                    "Odd",
                    false,
                    ClientScopes {
                        capabilities: capabilities.parse().unwrap(),
                        ..Default::default()
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(
                error.status_code(),
                axum::http::StatusCode::BAD_REQUEST,
                "{capabilities}"
            );
        }

        // The device capability is for public clients too.
        manager
            .register_service_client(
                &db,
                "cli",
                &domains,
                "Cli",
                false,
                ClientScopes {
                    capabilities: "bastion:admin:device".parse().unwrap(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(
            manager
                .client(&db, "cli")
                .await
                .unwrap()
                .may_use_device_flow()
        );
    }

    #[tokio::test]
    async fn an_account_which_guesses_wrong_too_often_is_locked_out() {
        let mut config = Config::default();
        config.oauth.device_guess_limit = 3;
        let (_, db, client) = setup().await;
        let manager = OAuth2Manager::new(&config);
        let started = manager
            .start_device_authorization(&db, &client.client_id, None, Vec::new())
            .await
            .unwrap();

        for typed in ["BCDFGHJK", "nonsense", "WXZWXZWX"] {
            let lookup = manager.device_request(&db, ACCOUNT, typed).await.unwrap();
            assert!(
                matches!(lookup, DeviceLookup::Unknown),
                "{typed}: {lookup:?}"
            );
        }

        // Even the right code is refused now, and says nothing of being right.
        let lookup = manager
            .device_request(&db, ACCOUNT, started.user_code.reveal())
            .await
            .unwrap();
        assert!(matches!(lookup, DeviceLookup::Locked), "{lookup:?}");
        let answered = manager
            .answer_device_request(&db, ACCOUNT, started.user_code.reveal(), true)
            .await
            .unwrap();
        assert_eq!(answered, Err(DeviceAnswerError::Locked));

        // Another account is not held to it.
        let other = AccountId::generate();
        assert!(matches!(
            manager
                .device_request(&db, other, started.user_code.reveal())
                .await
                .unwrap(),
            DeviceLookup::Found(_)
        ));
    }

    #[tokio::test]
    async fn a_limit_of_zero_allows_any_number_of_guesses() {
        let mut config = Config::default();
        config.oauth.device_guess_limit = 0;
        let (_, db, _) = setup().await;
        let manager = OAuth2Manager::new(&config);

        for _ in 0..20 {
            let lookup = manager
                .device_request(&db, ACCOUNT, "BCDFGHJK")
                .await
                .unwrap();
            assert!(matches!(lookup, DeviceLookup::Unknown));
        }
    }

    #[tokio::test]
    async fn an_unknown_client_or_a_reserved_scope_starts_nothing() {
        let (manager, db, client) = setup().await;

        let unknown = manager
            .start_device_authorization(&db, "nobody", None, Vec::new())
            .await
            .unwrap_err();
        assert_eq!(unknown.status_code(), axum::http::StatusCode::UNAUTHORIZED);

        let reserved = manager
            .start_device_authorization(
                &db,
                &client.client_id,
                Some("openid bastion:admin".parse().unwrap()),
                Vec::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(error_code(reserved), OAuthErrorCode::InvalidScope);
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
                    resources: Vec::new(),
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

    /// A client registered again after being deleted must be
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
            .register_service_client(
                &db,
                "multi",
                &domains,
                "Multi",
                false,
                ClientScopes::default(),
            )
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
                    .upsert_client(
                        &db,
                        "multi",
                        &domains,
                        "Multi",
                        false,
                        ClientScopes::default(),
                    )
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
                .register_service_client(
                    &db,
                    "bad",
                    &domains,
                    "Bad",
                    false,
                    ClientScopes::default(),
                )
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

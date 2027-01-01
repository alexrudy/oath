//! The registry of OAuth clients: looking them up, authenticating them, and every change to
//! them.
//!
//! Lookups are cached, so a change made through the registry applies at once.

use std::fmt;

use crate::log_fields;
use std::sync::Arc;
use std::time::Duration;

use bastion_api::PublisherCeiling;
use moka::future::Cache;
use oath_types::grant::ClientCredentials;
use oath_types::token::OAuthErrorCode;
use oath_types::{Scope, ScopeSet};
use serde::Serialize;

use crate::db::Database;
use crate::error::{Error, OAuthError, Result};
use crate::models::redirect::{check_redirect_domain, check_redirect_uri};
use crate::models::{OAuthClient, Owner};
use crate::passwords::{GenerateSecret as _, HashSecret as _, Password};
use crate::scope::{BastionScope as _, BastionScopeSet as _};

/// The namespace of client ids which Bastion reserves for itself.
pub const BASTION_CLIENT_PREFIX: &str = "bastion:";

/// What registering a client under a given id did.
#[derive(Debug, Clone)]
pub enum UpsertClient {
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

/// The form for logs: `service="..." capabilities="..." resources="..." redirect_uris="..."`,
/// leaving out what is empty.
impl fmt::Display for ClientScopes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        log_fields::write(
            f,
            &[
                ("service", self.service.to_string()),
                ("capabilities", self.capabilities.to_string()),
                ("resources", self.resources.join(" ")),
                ("redirect_uris", self.redirect_uris.join(" ")),
            ],
        )
    }
}

/// A registered client that has authenticated with its secret.
///
/// This is a client acting as itself (a resource server asking about a token it
/// was sent, say), not for a user: see [`AuthenticatedActor`](crate::auth::middleware::AuthenticatedActor) for that. Only
/// confidential clients can authenticate, with HTTP Basic (`client_secret_basic`,
/// RFC 6749 §2.3.1).
#[derive(Debug, Clone, Serialize)]
pub struct AuthenticatedClient {
    /// The client which authenticated.
    pub client_id: String,
}

/// A client which may be public, checked as far as it can be.
#[derive(Debug, Clone)]
pub struct ValidatedClient {
    /// The client's id.
    pub client_id: String,
    /// Whether it is confidential, and so has proved its secret.
    pub confidential: bool,
}

/// The registered OAuth clients.
#[derive(Debug, Clone)]
pub struct ClientRegistry {
    db: Database,
    cache: Cache<String, OAuthClient>,
}

impl ClientRegistry {
    /// The clients kept in `db`. Clones share one cache.
    pub fn new(db: Database) -> Self {
        Self {
            db,
            cache: Cache::builder()
                .max_capacity(128)
                .time_to_live(Duration::from_secs(60))
                .build(),
        }
    }

    /// Look up a registered client (cached). Errors with `InvalidClient` if it is unknown or
    /// disabled.
    pub async fn client(&self, client_id: &str) -> Result<OAuthClient> {
        let client = self.client_any(client_id).await?;
        if client.is_disabled() {
            tracing::debug!(
                client_id,
                reason = client.disabled_reason.as_deref(),
                "Client is disabled"
            );
            return Err(OAuthError::builder(OAuthErrorCode::InvalidClient)
                .client_id(client_id)
                .context("client is disabled")
                .build()
                .into());
        }
        Ok(client)
    }

    /// Look up a registered client even if it is disabled (cached). Errors with
    /// `InvalidClient` if unknown. For administration: nothing a person or a client can reach
    /// should use it.
    pub async fn client_any(&self, client_id: &str) -> Result<OAuthClient> {
        self.cache
            .try_get_with(client_id.to_string(), async {
                self.db.clients().get(client_id).await?.ok_or_else(|| {
                    OAuthError::builder(OAuthErrorCode::InvalidClient)
                        .client_id(client_id)
                        .context("client not found")
                        .build()
                        .into()
                })
            })
            .await
            .map_err(|e: Arc<Error>| (*e).clone())
    }

    /// Drop what is cached of a client, after a change made outside the registry.
    pub async fn forget_client(&self, client_id: &str) {
        self.cache.invalidate(client_id).await;
    }

    /// Check a client which may be public: a confidential client must present its secret, and a
    /// public one only has to exist and be enabled.
    ///
    /// Every refusal is [`Error::unauthorized`].
    pub async fn validate_client(
        &self,
        credentials: &ClientCredentials,
    ) -> Result<ValidatedClient> {
        let client = self
            .client(&credentials.client_id)
            .await
            .map_err(|error| match error {
                Error::OAuth(ref oauth) if *oauth.kind() == OAuthErrorCode::InvalidClient => {
                    Error::unauthorized()
                }
                other => other,
            })?;

        if client.is_confidential() {
            let presented = credentials
                .client_secret
                .as_ref()
                .map(secret::Secret::revealed);
            let verified = match presented {
                Some(s) => client.verify_secret(s).await,
                None => false,
            };
            if !verified {
                tracing::debug!(client_id=%credentials.client_id, "Confidential client failed to authenticate");
                return Err(Error::unauthorized());
            }
        }

        Ok(ValidatedClient {
            client_id: credentials.client_id.clone(),
            confidential: client.is_confidential(),
        })
    }

    /// Authenticate a confidential client by its secret.
    ///
    /// A public client, an unknown or disabled one, and a wrong secret are all refused with
    /// [`Error::unauthorized`].
    pub async fn authenticate_client(
        &self,
        credentials: &ClientCredentials,
    ) -> Result<AuthenticatedClient> {
        // A client that does not exist is refused like one with the wrong secret.
        let client = self
            .client(&credentials.client_id)
            .await
            .map_err(|error| match error {
                Error::OAuth(ref oauth) if *oauth.kind() == OAuthErrorCode::InvalidClient => {
                    Error::unauthorized()
                }
                other => other,
            })?;

        let verified = if client.is_confidential() {
            match credentials
                .client_secret
                .as_ref()
                .map(secret::Secret::revealed)
            {
                Some(secret) => client.verify_secret(secret).await,
                None => false,
            }
        } else {
            false
        };
        if !verified {
            tracing::debug!(client_id=%credentials.client_id, "Client failed to authenticate");
            return Err(Error::unauthorized());
        }

        Ok(AuthenticatedClient {
            client_id: credentials.client_id.clone(),
        })
    }

    /// Give a public client a service secret, replacing any it has. The plaintext is returned
    /// so it can be shown once. `None` for a client which is not there.
    ///
    /// Refused for a confidential client, which has a secret already, and for one which
    /// registered itself, since anyone may have done that.
    #[tracing::instrument(skip_all, fields(client_id = %client_id))]
    pub async fn set_service_secret(&self, client_id: &str) -> Result<Option<Password>> {
        let Some(client) = self.db.clients().get(client_id).await? else {
            return Ok(None);
        };
        check_service_secret_allowed(&client)?;
        let secret = Password::generate();
        let hash = secret.hash().await?;
        self.db
            .clients()
            .update_service_secret(client_id, Some(hash))
            .await?;
        // The old secret must stop working now, not when its cache entry ages out.
        self.cache.invalidate(client_id).await;
        Ok(Some(secret))
    }

    /// Take away a client's service secret. Returns whether it had one.
    #[tracing::instrument(skip_all, fields(client_id = %client_id))]
    pub async fn remove_service_secret(&self, client_id: &str) -> Result<bool> {
        let Some(client) = self.db.clients().get(client_id).await? else {
            return Ok(false);
        };
        if client.service_secret.is_none() {
            return Ok(false);
        }
        self.db
            .clients()
            .update_service_secret(client_id, None)
            .await?;
        self.cache.invalidate(client_id).await;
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
        credentials: &ClientCredentials,
    ) -> Result<AuthenticatedClient> {
        // A client that does not exist is refused like one with the wrong secret.
        let client = self
            .client(&credentials.client_id)
            .await
            .map_err(|error| match error {
                Error::OAuth(ref oauth) if *oauth.kind() == OAuthErrorCode::InvalidClient => {
                    Error::unauthorized()
                }
                other => other,
            })?;

        let verified = match credentials
            .client_secret
            .as_ref()
            .map(secret::Secret::revealed)
        {
            Some(secret) => client.verify_service(secret).await,
            None => false,
        };
        if !verified {
            tracing::debug!(client_id=%credentials.client_id, "Service failed to authenticate");
            return Err(Error::unauthorized());
        }

        Ok(AuthenticatedClient {
            client_id: credentials.client_id.clone(),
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
        let redirect_domains = clean_domains(redirect_domains, confidential)?;
        let redirect_uris = clean_redirect_uris(&redirect_uris)?;

        if client_id.starts_with(BASTION_CLIENT_PREFIX) {
            tracing::debug!(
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
                OAuthClient::new_confidential(client_id.into(), first, name.into(), &secret)
                    .await?;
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
    #[tracing::instrument(skip_all, fields(client_id = %client_id, confidential, scopes = %scopes))]
    pub async fn upsert_client(
        &self,
        client_id: &str,
        redirect_domains: &[String],
        name: &str,
        confidential: bool,
        scopes: ClientScopes,
    ) -> Result<UpsertClient> {
        self.upsert_client_for(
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
    pub async fn upsert_client_for(
        &self,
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
            if self.db.clients().get(client_id).await?.is_none() {
                return Ok(UpsertClient::Created(None));
            }
        } else if self.db.clients().create(&client).await? {
            self.cache.invalidate(&client.client_id).await;
            return Ok(UpsertClient::Created(secret));
        }

        // Compare with what is stored, not with a cached copy that may be stale.
        let existing = self.db.clients().get(client_id).await?.ok_or_else(|| {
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

    /// Replace the secret of a confidential client, and return the new one. `None` for a public
    /// client, which has none.
    pub async fn rotate_secret(&self, client_id: &str) -> Result<Option<Password>> {
        let client = self.client_any(client_id).await?;
        if client.client_secret.is_some() {
            let secret = Password::generate();
            let hash = secret.hash().await?;
            self.db
                .clients()
                .update_secret(&client.client_id, Some(hash))
                .await?;
            // The old secret must stop working now, not when its cache entry ages out.
            self.cache.invalidate(&client.client_id).await;
            Ok(Some(secret))
        } else {
            Ok(None)
        }
    }

    /// Register a client. When `confidential` is set, a random secret is generated,
    /// hashed, and stored; the plaintext secret is returned so it can be shown once.
    #[tracing::instrument(skip_all, fields(client_id = %client_id, confidential))]
    pub async fn register_client(
        &self,
        client_id: &str,
        redirect_domain: &str,
        name: &str,
        confidential: bool,
    ) -> Result<Option<Password>> {
        self.register_service_client(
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
    #[tracing::instrument(skip_all, fields(client_id = %client_id, confidential, scopes = %scopes))]
    pub async fn register_service_client(
        &self,
        client_id: &str,
        redirect_domains: &[String],
        name: &str,
        confidential: bool,
        scopes: ClientScopes,
    ) -> Result<Option<Password>> {
        self.register_client_for(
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
            return match self.db.clients().get(client_id).await? {
                Some(_) => Err(taken()),
                None => Ok(None),
            };
        }
        if !self.db.clients().create(&client).await? {
            return Err(taken());
        }
        // A cache entry for this id, from a client since deleted, must not outlive it.
        self.cache.invalidate(&client.client_id).await;
        Ok(secret)
    }

    /// Enable a client which was disabled. A confidential client's secret, or a public one's
    /// service secret, is replaced first, unless `keep_secret`, since whoever held the registrar's credential may have read it:
    /// the new secret is returned. Returns `None` for a client that is not there.
    #[tracing::instrument(skip_all, fields(client_id = %client_id, keep_secret))]
    pub async fn enable_client(
        &self,
        client_id: &str,
        keep_secret: bool,
    ) -> Result<Option<Option<Password>>> {
        let Some(client) = self.db.clients().get(client_id).await? else {
            return Ok(None);
        };
        let secret = if keep_secret {
            None
        } else if client.is_confidential() {
            self.rotate_secret(client_id).await?
        } else if client.service_secret.is_some() {
            self.set_service_secret(client_id).await?
        } else {
            None
        };
        self.db.registrars().enable_client(client_id).await?;
        self.cache.invalidate(client_id).await;
        Ok(Some(secret))
    }

    /// Allow or forbid a client to issue device codes (RFC 8628). Returns whether the
    /// client exists. Requests the client has under way are ended by a refusal: they are not
    /// answered or collected while it may not use the flow.
    #[tracing::instrument(skip_all, fields(client_id = %client_id, allowed))]
    pub async fn set_device_flow(&self, client_id: &str, allowed: bool) -> Result<bool> {
        let Some(client) = self.db.clients().get(client_id).await? else {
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
        self.db
            .clients()
            .update_capabilities(client_id, &capabilities)
            .await?;
        // The change must apply now, not when the cache entry ages out.
        self.cache.invalidate(client_id).await;
        Ok(true)
    }

    /// Replace a client's capabilities. Only the capabilities Bastion defines mean anything.
    /// Returns whether the client exists.
    #[tracing::instrument(skip_all, fields(client_id = %client_id))]
    pub async fn set_capabilities(&self, client_id: &str, capabilities: &ScopeSet) -> Result<bool> {
        if let Some(unknown) = capabilities
            .iter()
            .find(|capability| **capability != Scope::BASTION_DEVICE)
        {
            return Err(Error::invalid_request(format!(
                "'{unknown}' is not a capability of a client"
            )));
        }
        if self.db.clients().get(client_id).await?.is_none() {
            return Ok(false);
        }
        self.db
            .clients()
            .update_capabilities(client_id, capabilities)
            .await?;
        self.cache.invalidate(client_id).await;
        Ok(true)
    }

    /// Change only what is given of a client's name, redirect domains, service scopes and
    /// capabilities, held to the same rules as registration. Everything is checked before
    /// anything is written. Returns whether the client exists.
    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(skip_all, fields(client_id = %client_id))]
    pub async fn patch_client(
        &self,
        client_id: &str,
        name: Option<&str>,
        domains: Option<&[String]>,
        redirect_uris: Option<&[String]>,
        service_scopes: Option<ScopeSet>,
        capabilities: Option<ScopeSet>,
        resources: Option<&[String]>,
        dry_run: bool,
    ) -> Result<bool> {
        let Some(client) = self.db.clients().get(client_id).await? else {
            return Ok(false);
        };
        let name = match name.map(str::trim) {
            Some("") => return Err(Error::invalid_request("a client needs a name")),
            Some(name) => name.to_owned(),
            None => client.name.clone(),
        };
        let domains = match domains {
            Some(domains) => clean_domains(domains, client.is_confidential())?,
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
        self.db
            .clients()
            .update_settings(client_id, &domains, &name, &service_scopes)
            .await?;
        if let Some(resources) = resources {
            self.db
                .clients()
                .update_resources(client_id, resources)
                .await?;
        }
        if let Some(capabilities) = capabilities {
            self.db
                .clients()
                .update_capabilities(client_id, &capabilities)
                .await?;
        }
        if let Some(redirect_uris) = redirect_uris {
            self.db
                .clients()
                .update_redirect_uris(client_id, &redirect_uris)
                .await?;
        }
        self.cache.invalidate(client_id).await;
        Ok(true)
    }

    /// Change a registered client's name, redirect domains, redirect URIs, service scopes
    /// and resources, held to the same rules as registration. Returns whether the client
    /// exists.
    ///
    /// A client which registered itself keeps its redirect URIs and the domains taken from
    /// them: what is given for either is ignored.
    ///
    /// Its id, type, secret and users' authorizations are kept. Tokens already issued
    /// keep their scopes until they expire, and a refresh token which names a resource the
    /// client no longer has is refused.
    #[tracing::instrument(skip_all, fields(client_id = %client_id))]
    pub async fn update_client(
        &self,
        client_id: &str,
        redirect_domains: &[String],
        redirect_uris: &[String],
        name: &str,
        service_scopes: ScopeSet,
        resources: &[String],
    ) -> Result<bool> {
        let Some(client) = self.db.clients().get(client_id).await? else {
            return Ok(false);
        };
        check_resources(resources)?;
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::invalid_request("a client needs a name"));
        }
        // A client which registered itself may have no domain: its URIs may have no host.
        let (redirect_domains, redirect_uris) = if client.is_dynamic() {
            (client.domains.clone(), client.redirect_uris.clone())
        } else {
            (
                clean_domains(redirect_domains, client.is_confidential())?,
                clean_redirect_uris(redirect_uris)?,
            )
        };
        check_service_scopes(&service_scopes, client.is_confidential())?;

        tracing::info!(
            old_domains = ?client.domains,
            new_domains = ?redirect_domains,
            old_redirect_uris = ?client.redirect_uris,
            new_redirect_uris = ?redirect_uris,
            old_service_scopes = %client.service_scopes,
            new_service_scopes = %service_scopes,
            "Updating client"
        );
        self.db
            .clients()
            .update_settings(client_id, &redirect_domains, name, &service_scopes)
            .await?;
        self.db
            .clients()
            .update_redirect_uris(client_id, &redirect_uris)
            .await?;
        self.db
            .clients()
            .update_resources(client_id, resources)
            .await?;
        // A removed domain, URI or scope must stop working now, not when the entry ages out.
        self.cache.invalidate(client_id).await;
        Ok(true)
    }

    /// Unregister a client, revoking every user's authorization of it. Returns
    /// whether the client existed.
    #[tracing::instrument(skip_all, fields(client_id = %client_id))]
    pub async fn delete_client(&self, client_id: &str) -> Result<bool> {
        let existed = self.db.clients().delete(client_id).await?;
        // A revoked client must stop working now, not when its cache entry ages out.
        self.cache.invalidate(client_id).await;
        Ok(existed)
    }

    /// Store a client which was built elsewhere, unless its id is taken. Returns whether it
    /// was stored.
    pub async fn create(&self, client: &OAuthClient) -> Result<bool> {
        let created = self.db.clients().create(client).await?;
        if created {
            self.cache.invalidate(&client.client_id).await;
        }
        Ok(created)
    }

    /// Set or remove the ceiling on a client's trusted publishers. `by_registrar` says who
    /// set it.
    pub async fn set_publisher_ceiling(
        &self,
        client_id: &str,
        ceiling: Option<&PublisherCeiling>,
        by_registrar: bool,
    ) -> Result<()> {
        self.db
            .clients()
            .update_publisher_ceiling(client_id, ceiling, by_registrar)
            .await?;
        self.cache.invalidate(client_id).await;
        Ok(())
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
pub fn check_service_secret_allowed(client: &OAuthClient) -> Result<()> {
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
    crate::models::resource::check_list(resources)
        .map_err(|problem| Error::invalid_request(format!("invalid resources: {problem}")))
}

fn clean_domains(domains: &[String], confidential: bool) -> Result<Vec<String>> {
    let mut cleaned: Vec<String> = Vec::with_capacity(domains.len());
    for domain in domains {
        check_redirect_domain(domain, confidential).map_err(Error::invalid_request)?;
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
        check_redirect_uri(uri)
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

#[cfg(test)]
mod tests {
    use super::*;

    async fn setup() -> ClientRegistry {
        let db = Database::in_memory().await.unwrap();
        db.migrate().await.unwrap();
        ClientRegistry::new(db)
    }

    #[tokio::test]
    async fn only_the_capabilities_bastion_defines_are_accepted() {
        let registry = setup().await;
        let domains = ["app.example.com".to_string()];

        for capabilities in [
            "publish:library",
            "bastion:admin:clients",
            "bastion:admin:device typo",
        ] {
            let error = registry
                .register_service_client(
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
        registry
            .register_service_client(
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
        assert!(registry.client("cli").await.unwrap().may_use_device_flow());
    }

    #[tokio::test]
    async fn test_register_confidential_client() {
        let registry = setup().await;

        let secret = registry
            .register_client("conf-client", "app.example.com", "Conf", true)
            .await
            .unwrap();
        assert!(secret.is_some());

        let client = registry.client("conf-client").await.unwrap();
        assert!(client.is_confidential());
        assert!(client.verify_secret(secret.unwrap().as_ref()).await);

        // Public registration returns no secret
        let none = registry
            .register_client("pub-client", "app.example.com", "Pub", false)
            .await
            .unwrap();
        assert!(none.is_none());
    }

    /// A client's id is its identity. Registering over it would hand over a
    /// client that users have authorized, so it is refused and nothing changes.
    #[tokio::test]
    async fn test_a_client_id_that_is_taken_is_refused() {
        let registry = setup().await;

        let secret = registry
            .register_client("app", "old.example.com", "Old", true)
            .await
            .unwrap()
            .unwrap();
        // Prime the cache.
        registry.client("app").await.unwrap();

        for confidential in [true, false] {
            let error = registry
                .register_client("app", "evil.example.com", "Evil", confidential)
                .await
                .unwrap_err();
            assert_eq!(error.oauth_error_code(), OAuthErrorCode::InvalidRequest);
            assert!(error.public_description().contains("already registered"));
        }

        let client = registry.client("app").await.unwrap();
        assert_eq!(client.domains, ["old.example.com"]);
        assert_eq!(client.name, "Old");
        assert!(
            client.verify_secret(secret.as_ref()).await,
            "the secret is kept"
        );
    }

    #[tokio::test]
    async fn only_a_confidential_client_may_have_a_wildcard_domain() {
        let registry = setup().await;
        let wildcard = ["*.example.com".to_string()];
        for (id, confidential) in [("conf", true), ("pub", false)] {
            registry
                .register_client(id, "app.example.com", "App", confidential)
                .await
                .unwrap();

            let new = registry
                .register_client(&format!("{id}-new"), &wildcard[0], "New", confidential)
                .await;
            let patched = registry
                .patch_client(id, None, Some(&wildcard), None, None, None, None, false)
                .await;
            let updated = registry
                .update_client(id, &wildcard, &[], "App", ScopeSet::new(), &[])
                .await;
            assert_eq!(new.is_ok(), confidential);
            assert_eq!(patched.is_ok(), confidential);
            assert_eq!(updated.is_ok(), confidential);
        }
    }

    /// A client registered again after being deleted must be
    /// seen at once, not the deleted one from the cache.
    #[tokio::test]
    async fn test_a_deleted_client_can_be_registered_again_immediately() {
        let registry = setup().await;

        registry
            .register_client("app", "old.example.com", "Old", false)
            .await
            .unwrap();
        // Prime the cache.
        assert_eq!(
            registry.client("app").await.unwrap().domains,
            ["old.example.com"]
        );

        assert!(registry.delete_client("app").await.unwrap());
        registry
            .register_client("app", "new.example.com", "New", false)
            .await
            .unwrap();
        assert_eq!(
            registry.client("app").await.unwrap().domains,
            ["new.example.com"]
        );
    }

    #[tokio::test]
    async fn test_registering_again_with_the_same_domains_in_any_order_is_not_a_conflict() {
        let registry = setup().await;
        let register = |domains: Vec<String>| {
            let registry = registry.clone();
            async move {
                registry
                    .upsert_client("multi", &domains, "Multi", false, ClientScopes::default())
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
        let registry = setup().await;
        for domains in [
            vec![],
            vec!["ok.example.com".to_string(), "not a host".to_string()],
        ] {
            registry
                .register_service_client("bad", &domains, "Bad", false, ClientScopes::default())
                .await
                .unwrap_err();
        }
    }
}

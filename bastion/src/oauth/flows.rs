//! OAuth2 authorization code flow implementation

use crate::models::AccountId;
use crate::models::{AuthorizationCode, DeviceCode, UserCode};
use std::time::Duration;

use crate::clients::ClientRegistry;
use crate::config::Config;
use crate::db::Database;
use crate::db::repos::{Decided, Decision, Polled};
use crate::error::{AuthError, AuthErrorKind, Error, OAuthError, Result};
use crate::guesses::GuessLimiter;
use crate::models::authorization::AuthorizationInfo;
use crate::models::device::{self, DeviceGrant};
use crate::models::{Authorization, AuthorizationGrant, OAuthClient};
use crate::scope::BastionScopeSet as _;
use http::Uri;
use jiff::Timestamp;
use oath_types::ScopeSet;
use oath_types::token::OAuthErrorCode;
use rand::RngExt as _;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;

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
    /// When the person signed in, for the ID token's `auth_time`.
    pub auth_time: Option<Timestamp>,
}

/// Manages OAuth2 authorization flows
#[derive(Debug, Clone)]
pub struct OAuth2Manager {
    authorization_code_ttl: Duration,
    device_code_ttl: Duration,
    device_poll_interval: Duration,
    device_guesses: GuessLimiter<AccountId>,
    clients: ClientRegistry,
}

impl OAuth2Manager {
    /// Create a new OAuth2 manager
    pub fn new(config: &Config, clients: ClientRegistry) -> Self {
        Self {
            authorization_code_ttl: config.oauth.authorization_code_ttl,
            device_code_ttl: config.oauth.device_code_ttl,
            device_poll_interval: config.oauth.device_poll_interval,
            device_guesses: GuessLimiter::new(
                config.oauth.device_guess_limit,
                config.oauth.device_guess_window,
            ),
            clients,
        }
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
        _db: &Database,
        client_id: &str,
        redirect_uri: &str,
    ) -> Result<()> {
        let redirect_uri: Uri = redirect_uri
            .parse()
            .map_err(|_| Error::invalid_request("redirect_uri is not a valid URI"))?;
        let client = self
            .clients
            .client(client_id)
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
        let client = self.clients.client(&client_id).await?;

        check_redirect(&client, &redirect_uri)?;
        super::resource::permit(&client, &params.resources)?;

        tracing::info!(
            %account_id,
            client_id = %client_id,
            "Creating authorization code"
        );

        // Generate random authorization code
        let code = generate_authorization_code();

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
        grant.auth_time = params.auth_time;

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
        let _ = self.clients.client(client_id).await?;

        tracing::debug!(client_id = %client_id, "Exchanging authorization code");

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

    /// Create or update authorization for a client, recording the granted scopes and the
    /// resources they were granted at.
    #[tracing::instrument(skip_all, fields(account_id = %account_id, client_id = %client_id, scopes = %scopes))]
    pub async fn authorize_client(
        &self,
        db: &Database,
        account_id: AccountId,
        client_id: String,
        scopes: &ScopeSet,
        resources: &[String],
    ) -> Result<Authorization> {
        // Validate the client
        let _ = self.clients.client(&client_id).await?;

        tracing::info!(
            %account_id,
            client_id = %client_id,
            "Authorizing client"
        );

        // Scopes are kept as they were when none are requested
        db.authorizations()
            .grant(account_id, &client_id, scopes, resources)
            .await?
            .ok_or_else(|| {
                AuthError::builder(AuthErrorKind::AccountNotFound)
                    .account_id(account_id)
                    .context("account not found to authorize a client")
                    .build()
                    .into()
            })
    }

    /// Whether the user has already approved this client for everything in `scopes` at each of
    /// `resources`, so that there is nothing to ask them: see [`Authorization::covers`].
    #[tracing::instrument(skip_all, fields(account_id = %account_id, client_id = %client_id, scopes = scopes.map(tracing::field::display)))]
    pub async fn is_client_authorized(
        &self,
        db: &Database,
        account_id: AccountId,
        client_id: &str,
        scopes: Option<&ScopeSet>,
        resources: &[String],
    ) -> Result<bool> {
        // Validate the client
        let _ = self.clients.client(client_id).await?;

        let authorization = db.authorizations().get(account_id, client_id).await?;
        Ok(authorization.is_some_and(|authorization| authorization.covers(scopes, resources)))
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
        let _ = self.clients.client(client_id).await?;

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
            if let Ok(client) = self.clients.client(&auth.client_id).await {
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

/// Check a client's redirect domains and drop repeats, keeping the order. At least one is
/// needed.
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
    #[tracing::instrument(skip_all, fields(client_id = %client_id, scope = scope.as_ref().map(tracing::field::display)))]
    pub async fn start_device_authorization(
        &self,
        db: &Database,
        client_id: &str,
        scope: Option<ScopeSet>,
        resources: Vec<String>,
    ) -> Result<DeviceAuthorization> {
        // An unknown client is an unauthenticated one.
        let client = self
            .clients
            .client(client_id)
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
        let Some(guess) = self.device_guesses.guess(account_id) else {
            tracing::warn!(%account_id, "Too many wrong device codes");
            return Ok(DeviceLookup::Locked);
        };

        let found = self.find_device_request(db, typed).await;
        if !matches!(found, Ok(None)) {
            guess.forgive();
        }
        Ok(match found? {
            Some(request) => DeviceLookup::Found(Box::new(request)),
            None => DeviceLookup::Unknown,
        })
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
        let Ok(client) = self.clients.client(&grant.client_id).await else {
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
            // The store records the authorization with the approval, in the same
            // transaction, so only the client's existence is checked here.
            let _ = self.clients.client(&request.client.client_id).await?;
            Decision::Approve(account_id)
        } else {
            Decision::Deny
        };

        let decided = db
            .device_grants()
            .decide(&request.user_code, decision)
            .await?;
        Ok(match decided {
            Decided::Recorded(_) => {
                tracing::info!(%account_id, client_id = %request.client.client_id, approve, "Device request answered");
                Ok(())
            }
            Decided::Unknown | Decided::Expired => Err(DeviceAnswerError::Unknown),
            Decided::Answered => Err(DeviceAnswerError::Answered),
            Decided::AccountNotFound => {
                return Err(AuthError::builder(AuthErrorKind::AccountNotFound)
                    .account_id(account_id)
                    .context("account not found to authorize a client")
                    .build()
                    .into());
            }
        })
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
    use crate::clients::ClientScopes;
    use crate::models::Account;
    use crate::scope::BastionScope as _;
    use oath_types::Scope;
    use uuid::Uuid;

    const EMAIL: &str = "test@example.com";
    const ACCOUNT: AccountId = AccountId::new(Uuid::from_u128(1));

    /// A migrated in-memory database holding one account and one public client.
    async fn setup() -> (OAuth2Manager, Database, OAuthClient) {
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
        let manager = OAuth2Manager::new(&Config::default(), ClientRegistry::new(db.clone()));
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
            .is_client_authorized(&db, ACCOUNT, &client.client_id, None, &[])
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
                &[],
            )
            .await
            .unwrap();

        // Now authorized
        let is_authorized = manager
            .is_client_authorized(&db, ACCOUNT, &client.client_id, None, &[])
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
            .is_client_authorized(&db, ACCOUNT, &client.client_id, None, &[])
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
                &[],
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
                .is_client_authorized(&db, ACCOUNT, &client.client_id, Some(&scope), &[])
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
                .is_client_authorized(&db, ACCOUNT, id, None, &[])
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
                .clients
                .set_device_flow(&client.client_id, false)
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
            .clients
            .set_device_flow(&client.client_id, true)
            .await
            .unwrap();
        assert!(matches!(
            manager
                .device_request(&db, ACCOUNT, started.user_code.reveal())
                .await
                .unwrap(),
            DeviceLookup::Found(_)
        ));
        assert!(
            !manager
                .clients
                .set_device_flow("nobody", true)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn an_account_which_guesses_wrong_too_often_is_locked_out() {
        let mut config = Config::default();
        config.oauth.device_guess_limit = 3;
        let (_, db, client) = setup().await;
        let manager = OAuth2Manager::new(&config, ClientRegistry::new(db.clone()));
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
        let manager = OAuth2Manager::new(&config, ClientRegistry::new(db.clone()));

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
                    auth_time: None,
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
    async fn test_deleting_a_client_stops_it_working_immediately() {
        let (manager, db, client) = setup().await;
        manager
            .authorize_client(
                &db,
                ACCOUNT,
                client.client_id.clone(),
                &ScopeSet::default(),
                &[],
            )
            .await
            .unwrap();
        // Prime the cache.
        manager.clients.client(&client.client_id).await.unwrap();

        assert!(
            manager
                .clients
                .delete_client(&client.client_id)
                .await
                .unwrap()
        );
        assert!(
            !manager
                .clients
                .delete_client(&client.client_id)
                .await
                .unwrap()
        );

        let error = manager.clients.client(&client.client_id).await.unwrap_err();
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
            .clients
            .register_service_client("multi", &domains, "Multi", false, ClientScopes::default())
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

        let client = manager.clients.client("multi").await.unwrap();
        assert_eq!(client.domains, domains);
    }

    #[tokio::test]
    async fn test_validate_redirect_refuses_everything_else() {
        let (manager, db, client) = setup().await;
        manager
            .clients
            .register_client("conf", "app.example.com", "Conf", true)
            .await
            .unwrap();

        // Public and confidential clients alike.
        for client_id in [client.client_id.as_str(), "conf"] {
            for uri in [
                "https://evil.test/callback",
                "https://app.example.com.evil.test/callback",
                "https://evil.test@app.example.com.evil.test/",
                "/callback",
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
            .clients
            .register_client("conf", "app.example.com", "Conf", true)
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

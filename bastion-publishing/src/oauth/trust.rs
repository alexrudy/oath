use crate::config::TrustedPublishingConfig;
use crate::models::OidcTokenInfo;
use sha2::Digest as _;
use std::collections::HashMap;
use std::sync::{Mutex, RwLock};
use std::{collections::BTreeMap, fmt, sync::Arc};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jaws::Compact;
use jaws::Token;
use jaws::key::{JWKSetVerifyErrorKind, PublicWebKey, VerifyJWKSet};
use jaws::key::{JwkSet, VerifyingWebKey};
use jaws::token::{Signed, Unverified, formats::TokenParseError};
use jiff::Timestamp;
use secret::Secret;
use serde::{Deserialize, Serialize};

use crate::config::TrustedIssuerConfig;
use crate::db::Database;
use crate::error::{Error, OAuthError, Result};
use crate::lifetime::LIFETIME_PRINTER;
use crate::models::{RequestInfo, TrustedIssuer, TrustedPublisher, TrustedToken, WebKeySet};
use crate::parameters::{Parameters, ScalarValue};
use crate::scope::BastionScopeSet;
use bastion_api::ClaimRule;

use oath_types::token::{OAuthClaims, OAuthErrorCode};
use oath_types::{PreserveFields, ScopeSet};

use super::TokenManager;
use super::jwks::JwksFetcher;

/// The background task that refreshes issuer keys. Dropping it stops the task.
#[derive(Debug)]
pub struct RefreshTask(tokio::task::JoinHandle<()>);

impl Drop for RefreshTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A token minted for a trusted publisher, or from a client token.
#[derive(Debug, Clone)]
pub struct MintedToken {
    /// The token
    pub token: Secret,

    /// How long the token lives.
    pub lifetime: std::time::Duration,

    /// What the token was granted.
    pub scope: ScopeSet,
}

/// The longest lifetime a trusted publisher's tokens may have.
pub const MAX_PUBLISHER_LIFETIME: std::time::Duration = std::time::Duration::from_hours(24);

/// The settings of a trusted publisher, checked and ready to store.
///
/// The web form and the JSON API both build a publisher from this, so they hold
/// it to the same rules.
#[derive(Debug, Clone)]
pub struct PublisherValues {
    /// The OIDC service whose tokens the publisher trusts.
    pub issuer: TrustedIssuer,

    /// The claims that must be found in the OIDC token for it to be this
    /// publisher's.
    pub claims: BTreeMap<String, String>,

    /// The scopes of the trusted token that will be minted. Bastion does not
    /// interpret them: they are the vocabulary of the client that consumes the
    /// token. See [`crate::db::scope`].
    pub scopes: ScopeSet,

    /// The lifetime of the trusted token that will be minted.
    pub lifetime: std::time::Duration,
}

impl PublisherValues {
    /// What puts these settings over `ceiling`, in words for a person, or `None` if they are
    /// within it.
    pub fn over_ceiling(&self, ceiling: &bastion_api::PublisherCeiling) -> Option<String> {
        ceiling.violation(
            &self.issuer,
            &self.claims,
            &self.scopes,
            self.lifetime.as_secs(),
        )
    }

    /// Check the settings against the configured issuers, returning a message
    /// fit for the user when they are not acceptable.
    pub fn new(
        config: &TrustedPublishingConfig,
        issuer: &str,
        claim_rules: &[ClaimRule],
        scopes: ScopeSet,
        lifetime: std::time::Duration,
    ) -> Result<Self, String> {
        let issuer: TrustedIssuer = issuer
            .parse()
            .map_err(|_| format!("Unknown issuer {issuer:?}"))?;
        let issuer_config = config
            .issuers
            .get(&issuer)
            .ok_or_else(|| format!("The issuer {issuer} is not enabled on this server"))?;

        let mut claims = BTreeMap::new();
        for claim in claim_rules {
            let (name, value) = (claim.key.trim(), claim.value.trim());
            if name.is_empty() || value.is_empty() {
                return Err(format!("Claim {name}={value} must have a name and a value"));
            }
            if claims.insert(name.to_owned(), value.to_owned()).is_some() {
                return Err(format!("The claim {name} is given more than once"));
            }
        }

        if claims.is_empty() && issuer_config.claims.is_empty() {
            return Err(
                "At least one claim is required, or any token from the issuer \
                        would be trusted"
                    .into(),
            );
        }

        if let Some(reserved) = scopes.reserved() {
            return Err(format!("Reserved scope {reserved} is not allowed"));
        }

        if lifetime > MAX_PUBLISHER_LIFETIME {
            return Err(format!(
                "Lifetime must be less than or equal to {}",
                LIFETIME_PRINTER.unsigned_duration_to_string(&MAX_PUBLISHER_LIFETIME)
            ));
        }

        Ok(Self {
            issuer,
            claims,
            scopes,
            lifetime,
        })
    }
}

const CLOCK_SKEW_LEEWAY: std::time::Duration = std::time::Duration::from_secs(60);

/// How soon after a fetch (or an attempt) an unknown key may fetch again.
///
/// A token signed by a key Bastion has not seen is the cue to look for new keys,
/// and anyone can present such a token, so this bounds the requests it can cause.
const KEY_RETRY_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(60);

/// How often the background task looks for issuers whose keys are due.
const KEY_REFRESH_TICK: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// The keys of an issuer, as of some fetch.
#[derive(Debug, Clone)]
struct IssuerKeys {
    validator: OIDCValidator,
    fetched_at: Timestamp,
}

/// An issuer from the configuration, and what is known of its keys.
#[derive(Debug)]
struct Issuer {
    /// The `iss` its tokens carry.
    iss: String,
    config: TrustedIssuerConfig,
    keys: RwLock<Option<IssuerKeys>>,
    attempted_at: Mutex<Option<Timestamp>>,

    /// Held while fetching, so that concurrent callers fetch once.
    fetching: tokio::sync::Mutex<()>,
}

impl Issuer {
    fn new(name: &TrustedIssuer, config: TrustedIssuerConfig) -> Result<Self> {
        let iss = config
            .iss_for(name)
            .ok_or_else(|| Error::config(format!("The trusted issuer {name} needs an `iss`")))?
            .to_owned();
        let is_url = iss.parse::<http::Uri>().is_ok_and(|uri| {
            matches!(uri.scheme_str(), Some("https" | "http")) && uri.authority().is_some()
        });
        if !is_url {
            return Err(Error::config(format!(
                "The `iss` of the trusted issuer {name} is not a URL: {iss:?}"
            )));
        }

        Ok(Self {
            iss,
            config,
            keys: RwLock::new(None),
            attempted_at: Mutex::new(None),
            fetching: tokio::sync::Mutex::new(()),
        })
    }

    fn install(&self, set: &WebKeySet) {
        let keys = IssuerKeys {
            validator: OIDCValidator::new(set.keys.clone(), self.config.claims.clone()),
            fetched_at: set.fetched_at,
        };
        *self.keys.write().unwrap_or_else(|e| e.into_inner()) = Some(keys);
    }

    fn fetched_at(&self) -> Option<Timestamp> {
        self.keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|keys| keys.fetched_at)
    }

    fn attempted_at(&self) -> Option<Timestamp> {
        *self.attempted_at.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The issuers Bastion trusts, with their keys.
///
/// The set of issuers comes from the configuration. Their keys are fetched from
/// the issuer (see [`JwksFetcher`]) and kept in the database, so a restart does
/// not need the issuer to be reachable. They are fetched again on a schedule
/// (see [`TrustedPublisherManager::spawn_refresh`]), and at once when a token
/// presents a key that is not known, since issuers rotate their keys.
#[derive(Debug, Clone)]
pub struct TrustedPublisherManager {
    issuers: Arc<HashMap<TrustedIssuer, Issuer>>,
    fetcher: JwksFetcher,
    db: Database,

    /// The `aud` an external token must carry to be accepted: Bastion itself.
    /// An OIDC token is only good for the audience it was requested for, so a
    /// token obtained for some other service must not work here.
    audience: String,
}

impl TrustedPublisherManager {
    /// Set up the configured issuers, from the keys stored in the database.
    ///
    /// An issuer with no stored keys is fetched now. If that fails, Bastion
    /// still starts (the issuer's exchanges are refused until its keys arrive),
    /// since an issuer's outage must not keep Bastion from serving everyone else.
    pub async fn new(
        trusted: &TrustedPublishingConfig,
        audience: &str,
        db: &Database,
    ) -> Result<Self> {
        let mut issuers: HashMap<TrustedIssuer, Issuer> = HashMap::new();
        for (issuer, issuer_config) in trusted.issuers.iter() {
            let entry = Issuer::new(issuer, issuer_config.clone())?;
            // A token says only its `iss`, which must lead to one set of requirements.
            if let Some((other, _)) = issuers.iter().find(|(_, other)| other.iss == entry.iss) {
                return Err(Error::config(format!(
                    "The trusted issuers {other} and {issuer} have the same `iss`"
                )));
            }
            if let Some(set) = db.web_keys().get(&entry.iss).await? {
                entry.install(&set);
            }
            issuers.insert(issuer.clone(), entry);
        }

        let manager = Self {
            issuers: Arc::new(issuers),
            fetcher: JwksFetcher::new(),
            db: db.clone(),
            audience: audience.to_owned(),
        };

        for (issuer, entry) in manager.issuers.iter() {
            if entry.fetched_at().is_none()
                && let Err(error) = manager.refresh_if(issuer, |_, _| false).await
            {
                tracing::warn!(%issuer, %error, "Unable to fetch the keys of a trusted issuer");
            }
        }

        Ok(manager)
    }

    /// The `aud` an external token must carry.
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// The validator for `issuer`, if it is configured and its keys are known.
    fn validator(&self, issuer: &TrustedIssuer) -> Option<OIDCValidator> {
        self.issuers
            .get(issuer)?
            .keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|keys| keys.validator.clone())
    }

    /// Fetch the keys of `issuer` and install them, unless `skip` says not to.
    ///
    /// `skip` is asked once the fetch lock is held, so callers that waited on a
    /// fetch in flight do not repeat it. Returns whether a fetch was done.
    async fn refresh_if(
        &self,
        issuer: &TrustedIssuer,
        skip: impl Fn(&Issuer, Timestamp) -> bool,
    ) -> Result<bool> {
        let entry = self.issuers.get(issuer).ok_or_else(|| {
            Error::config(format!("The issuer {issuer} is not configured for trust"))
        })?;

        let _fetching = entry.fetching.lock().await;
        let now = self.db.clock().now();
        if skip(entry, now) {
            return Ok(false);
        }
        *entry.attempted_at.lock().unwrap_or_else(|e| e.into_inner()) = Some(now);

        let set = self
            .fetcher
            .fetch_keys(&entry.iss, entry.config.jwks_uri.as_deref())
            .await;
        bastion_web::measure::issuer_key_fetch(issuer, set.is_ok());
        let set = set?;
        self.db.web_keys().insert(set.clone()).await?;
        entry.install(&set);
        tracing::info!(%issuer, uri = %set.uri, keys = set.keys.len(), "Fetched issuer keys");
        Ok(true)
    }

    /// Look for new keys because a token was not verified by the ones known.
    /// Rate limited: returns whether new keys were fetched.
    async fn refresh_for_unknown_key(&self, issuer: &TrustedIssuer) -> bool {
        let result = self
            .refresh_if(issuer, |entry, now| {
                [entry.fetched_at(), entry.attempted_at()]
                    .into_iter()
                    .flatten()
                    .any(|last| last + KEY_RETRY_COOLDOWN > now)
            })
            .await;
        match result {
            Ok(fetched) => fetched,
            Err(error) => {
                tracing::warn!(%issuer, %error, "Unable to refresh the keys of a trusted issuer");
                false
            }
        }
    }

    /// Fetch the keys of every issuer whose keys are older than its `refresh`.
    pub async fn refresh_due(&self) {
        for (issuer, entry) in self.issuers.iter() {
            let refresh = entry.config.refresh;
            let result = self
                .refresh_if(issuer, |entry, now| {
                    entry.fetched_at().is_some_and(|at| at + refresh > now)
                })
                .await;
            if let Err(error) = result {
                tracing::warn!(%issuer, %error, "Unable to refresh the keys of a trusted issuer");
            }
        }
    }

    /// Keep issuer keys fresh until the returned task is dropped.
    pub fn spawn_refresh(&self) -> RefreshTask {
        let manager = self.clone();
        RefreshTask(tokio::spawn(async move {
            loop {
                manager.refresh_due().await;
                tokio::time::sleep(KEY_REFRESH_TICK).await;
            }
        }))
    }

    /// A publisher that could never be told apart from every other token of its
    /// issuer (it requires nothing, or repeats what the issuer already requires)
    /// is a mistake in its configuration. It is logged and matches nothing, rather
    /// than trusting every workload its issuer vouches for.
    fn publisher_claims(&self, publisher: &TrustedPublisher) -> Option<ExpectedParameters> {
        let validator = self.validator(&publisher.issuer)?;

        let mut expected = ExpectedParameters::default();
        for (name, value) in publisher.claims.iter() {
            if validator.parameters.get(name).is_some() {
                tracing::error!(
                    client = %publisher.client_id,
                    publisher = %publisher.id,
                    claim = %name,
                    "Trusted publisher repeats a claim already required by its issuer"
                );
                return None;
            }
            expected.insert(name.clone(), ExpectedParameter::equals(value.clone()));
        }

        if expected.is_empty() && validator.parameters.is_empty() {
            tracing::error!(
                client = %publisher.client_id,
                publisher = %publisher.id,
                "Trusted publisher has no required claims, so it would accept any token \
                 from its issuer"
            );
            return None;
        }

        Some(expected)
    }

    /// Exchange an OIDC token for a Bastion token for the client `client_id`.
    ///
    /// The token must be vouched for by an issuer one of the client's publishers
    /// trusts, and satisfy the claims of one of them. If it satisfies those of several,
    /// `scope` chooses between them: exactly one must allow everything it asks for. The
    /// token is good for one exchange, whichever publisher that is with. The minted token
    /// is for the client (it is its audience) and carries that publisher's scopes, or a
    /// subset the caller asks for. `audience` is the request's optional `audience`
    /// parameter. It selects nothing: if given, it must name the client, which is
    /// what the token is for anyway.
    ///
    /// Every way the exchange can be refused is reported to the caller as the
    /// same bare `invalid_grant`, so a caller cannot learn which check failed (or
    /// whether a client or publisher exists). The reason is logged by
    /// [`reject_exchange`]. The one exception is a request for scopes the publisher
    /// does not allow, which is `invalid_scope`: that is only reached by a caller
    /// whose token already passed every other check, so it reveals nothing to a
    /// stranger. Only genuine server faults (the database, signing) return anything
    /// else.
    #[allow(clippy::too_many_arguments)]
    pub async fn mint_publisher_token(
        &self,
        db: &Database,
        tokens: &TokenManager,
        client_id: &str,
        token: &str,
        audience: Option<&str>,
        scope: Option<&ScopeSet>,
        request: RequestInfo,
    ) -> Result<MintedToken> {
        let now = self.db.clock().now();
        let deny = |stage: &'static str, detail: &dyn fmt::Display| {
            reject_exchange(client_id, None, stage, detail)
        };

        if let Some(requested) = audience
            && requested != client_id
        {
            return Err(deny(
                "audience",
                &format_args!("requested '{requested}', but this exchange is for '{client_id}'"),
            ));
        }

        let publishers = db.trusted_publishers().for_client(client_id).await?;
        if publishers.is_empty() {
            return Err(deny("client", &"the client has no trusted publishers"));
        }

        let parsed: Token<Parameters, Unverified<()>, Compact> = token
            .parse()
            .map_err(|error: TokenParseError| deny("parse", &error))?;

        // Whose word is the token? Its `iss` is not yet to be believed, but picks the one
        // issuer, of those the client's publishers trust, whose keys could vouch for it. Other
        // issuers' keys are not tried, so their tokens cause no key fetches.
        let claimed = unverified_issuer(token);
        let mut found = None;
        for publisher in &publishers {
            match self.issuers.get(&publisher.issuer) {
                Some(entry) if Some(&entry.iss) == claimed.as_ref() => {
                    found = Some((publisher.issuer.clone(), entry.iss.as_str()));
                }
                Some(_) => {}
                None => tracing::error!(
                    client = %client_id,
                    issuer = %publisher.issuer,
                    "Trusted publisher uses an issuer that is not configured"
                ),
            }
        }
        let Some((issuer, iss)) = found else {
            return Err(deny(
                "issuer",
                &format_args!("no publisher trusts the token's iss {claimed:?}"),
            ));
        };

        // A key the issuer has rotated in since the last fetch fails to
        // verify once; fetch again (rate limited) and give it one more try.
        let mut refreshed = false;
        let (validator, token) = loop {
            let Some(validator) = self.validator(&issuer) else {
                if !refreshed && self.refresh_for_unknown_key(&issuer).await {
                    refreshed = true;
                    continue;
                }
                return Err(deny("signature", &"the issuer's keys are not known"));
            };

            match validator.validate_token(parsed.clone()) {
                Ok(token) => break (validator, token),
                Err(error) => {
                    let unknown_key = matches!(error, OIDCError::InvalidToken(_));
                    if unknown_key && !refreshed && self.refresh_for_unknown_key(&issuer).await {
                        refreshed = true;
                        continue;
                    }
                    return Err(deny("signature", &error));
                }
            }
        };

        let Some(parameters) = token.payload() else {
            return Err(deny("payload", &"token has no payload"));
        };

        let Some(jti) = parameters.string("jti") else {
            return Err(deny("jti", &"token has no jti"));
        };

        validator
            .validate_required(parameters, iss, &self.audience, now)
            .map_err(|error| deny("required claims", &error))?;

        validator
            .validate_parameters(parameters)
            .map_err(|error| deny("issuer claims", &error))?;

        // Whose is it? A publisher whose claims it satisfies.
        let mut matching = Vec::new();
        let mut misses = Vec::new();
        for publisher in publishers.iter().filter(|p| p.issuer == issuer) {
            let Some(expected) = self.publisher_claims(publisher) else {
                continue;
            };
            match expected.matches(parameters) {
                Ok(()) => matching.push(publisher),
                Err(error) => misses.push(format!("{}: {error}", publisher.id)),
            }
        }
        if matching.is_empty() {
            return Err(deny(
                "publisher claims",
                &format_args!("no publisher matches: {}", misses.join("; ")),
            ));
        }

        // A token is good for one exchange, not one with each publisher it matches: otherwise
        // one spent on a harmless scope could be replayed for another publisher's.
        for &publisher in &matching {
            let Some(mut record) = db.trusted_tokens().find(publisher.id, jti).await? else {
                continue;
            };
            // Keep the record for longer if necessary, so that the token can't be used again.
            if record.expires_at < (now + publisher.lifetime) {
                record.expires_at = now + publisher.lifetime;
                db.trusted_tokens().store(record).await?;
            }

            return Err(reject_exchange(
                client_id,
                Some(publisher),
                "replay",
                &format_args!("jti {jti} was already used"),
            ));
        }

        let publisher = select_publisher(client_id, &matching, scope)?;
        let deny = |stage: &'static str, detail: &dyn fmt::Display| {
            reject_exchange(client_id, Some(publisher), stage, detail)
        };

        let oidc = oidc_token_info(&token)
            .ok_or_else(|| deny("payload", &"token lacks a usable jti, exp or sub"))?;
        let record = TrustedToken::new(publisher, oidc, request, now);
        record_use(db, publisher, &record).await?;

        // The unique index only covers one publisher, so another exchange of this token may have
        // been recorded with a different one since the check above. Each looks after it has
        // written its own record, so at least one of them sees the other and is refused.
        for other in matching.iter().filter(|p| p.id != publisher.id) {
            if db.trusted_tokens().find(other.id, jti).await?.is_some() {
                return Err(deny(
                    "replay",
                    &format_args!(
                        "jti {jti} was used concurrently with publisher {}",
                        other.id
                    ),
                ));
            }
        }

        let scope = match scope {
            Some(requested) if publisher.scopes.permits_scope_set(requested) => requested.clone(),
            Some(requested) => {
                return Err(reject_scope(
                    client_id,
                    Some(publisher),
                    &format_args!(
                        "requested '{requested}' exceeds permitted '{}'",
                        publisher.scopes
                    ),
                ));
            }
            None => publisher.scopes.clone(),
        };

        // A publisher may not be configured with a reserved scope, but this does
        // not rely on every stored publisher having been checked.
        if let Some(reserved) = scope.reserved() {
            return Err(reject_scope(
                client_id,
                Some(publisher),
                &format_args!("'{reserved}' is reserved"),
            ));
        }

        let claims = OAuthClaims::access_token(
            publisher.subject(),
            publisher.client_id.clone(),
            Some(scope.clone()),
        );

        let mut claims = PreserveFields::new(claims);
        if let Some(entry) = self.issuers.get(&issuer) {
            claims.extra = entry
                .config
                .forward_claims
                .iter()
                .filter_map(|name| Some((format!("fwd:{name}"), parameters.get(name)?.clone())))
                .collect();
        }

        // The grants go in as RFC 9396 `authorization_details`. They were checked against the
        // client's schema when they were set, and the service which reads them checks them
        // again against its own.
        if !publisher.grants.is_empty() {
            claims.extra.insert(
                "authorization_details".into(),
                serde_json::to_value(&publisher.grants).map_err(|e| {
                    Error::internal(format!("publisher grants do not serialize: {e}"))
                })?,
            );
        }

        let claims = tokens.prepare_claims_with_ttl(claims, publisher.lifetime);
        let token = tokens.issue(db, claims.clone()).await?;

        db.trusted_tokens()
            .store(record.with_mint(claims.into()))
            .await?;

        tracing::info!(
            client = %client_id,
            publisher = %publisher.id,
            jti = %jti,
            "Trusted publisher token issued"
        );
        Ok(MintedToken {
            token: token.into(),
            lifetime: publisher.lifetime,
            scope,
        })
    }

    /// List the publishers associated with a particular client ID.
    pub async fn list_publishers(&self, client_id: &str) -> Result<Vec<TrustedPublisher>> {
        let publishers = self.db.trusted_publishers().for_client(client_id).await?;
        Ok(publishers)
    }
}

/// The publisher to mint for, of those whose claims a token satisfies.
///
/// If there are several, it is the one whose scopes allow everything `requested`. The caller
/// chooses what to request, but that gives it nothing it was not trusted with, as its token
/// satisfies the claims of every publisher here. Choosing without a request, or between two
/// which both allow it, would be a guess at which grants to give, so it is refused.
fn select_publisher<'p>(
    client_id: &str,
    matching: &[&'p TrustedPublisher],
    requested: Option<&ScopeSet>,
) -> Result<&'p TrustedPublisher> {
    if let [publisher] = matching {
        return Ok(publisher);
    }

    let ids = |publishers: &[&TrustedPublisher]| {
        let ids: Vec<String> = publishers.iter().map(|p| p.id.to_string()).collect();
        ids.join(", ")
    };

    let candidates = match requested {
        Some(requested) => matching
            .iter()
            .copied()
            .filter(|p| p.scopes.permits_scope_set(requested))
            .collect(),
        None => matching.to_vec(),
    };

    match candidates.as_slice() {
        [publisher] => Ok(publisher),
        [] => Err(reject_scope(
            client_id,
            None,
            &format_args!(
                "no one publisher of those that match permits '{}': {}",
                requested.map(ToString::to_string).unwrap_or_default(),
                ids(matching)
            ),
        )),
        several => {
            tracing::error!(
                client = %client_id,
                publishers = %ids(several),
                "Several trusted publishers match one token; they should be told apart by \
                 their claims, or by the scope the job requests"
            );
            Err(reject_exchange(
                client_id,
                None,
                "publisher claims",
                &format_args!("{} publishers match: {}", several.len(), ids(several)),
            ))
        }
    }
}

/// Record that an OIDC token has been presented, so it cannot be presented again.
///
/// The caller has already checked the token is not recorded, but another exchange
/// of the same token can record it between that check and this write. The unique
/// index then refuses this write; that is a replay like any other, not a server
/// fault, so it is refused the same way.
async fn record_use(
    db: &Database,
    publisher: &TrustedPublisher,
    record: &TrustedToken,
) -> Result<()> {
    let Err(error) = db.trusted_tokens().store(record.clone()).await else {
        return Ok(());
    };

    if db
        .trusted_tokens()
        .find(publisher.id, &record.jti)
        .await?
        .is_some()
    {
        return Err(reject_exchange(
            &publisher.client_id,
            Some(publisher),
            "replay",
            &format_args!("jti {} was used concurrently", record.jti),
        ));
    }
    Err(error.into())
}

/// The error for any refused exchange: a bare `invalid_grant`, with no context
/// or source, so nothing about *why* reaches the caller.
pub fn exchange_failed() -> Error {
    Error::OAuth(OAuthError::new(OAuthErrorCode::InvalidGrant))
}

/// Refuse a token exchange: log why, and return [`exchange_failed`].
///
/// `stage` names the check that failed and `detail` says how. They are logged
/// with the client and publisher but never sent to the caller. Callers must
/// not pass the subject token itself.
pub fn reject_exchange(
    client_id: &str,
    publisher: Option<&TrustedPublisher>,
    stage: &'static str,
    detail: &dyn fmt::Display,
) -> Error {
    log_rejection(client_id, publisher, stage, detail);
    exchange_failed()
}

/// The `iss` a compact JWT claims, read **without verifying anything**. Only good for choosing
/// whose keys to verify the token with.
fn unverified_issuer(token: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct Claimed {
        iss: String,
    }

    let payload = token.split('.').nth(1)?;
    let payload = URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice::<Claimed>(&payload)
        .ok()
        .map(|claimed| claimed.iss)
}

/// Refuse a token exchange because it asks for scopes the publisher, or every publisher the
/// token matches, does not allow: `invalid_scope`, logged like any other refusal. Only call
/// this once the subject token has been fully validated.
fn reject_scope(
    client_id: &str,
    publisher: Option<&TrustedPublisher>,
    detail: &dyn fmt::Display,
) -> Error {
    log_rejection(client_id, publisher, "scope", detail);
    Error::OAuth(OAuthError::new(OAuthErrorCode::InvalidScope))
}

fn log_rejection(
    client_id: &str,
    publisher: Option<&TrustedPublisher>,
    stage: &'static str,
    detail: &dyn fmt::Display,
) {
    bastion_web::measure::exchange_refused(stage);
    tracing::info!(
        client = %client_id,
        publisher = publisher.map(|p| p.id.to_string()),
        issuer = publisher.map(|p| p.issuer.to_string()),
        stage,
        detail = %detail,
        "Trusted publisher exchange rejected"
    );
}

/// Errors that can occur during OIDC token validation.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OIDCError {
    /// The token failed to parse as a JWT
    #[error("unable to parse token: {0}")]
    TokenParse(#[from] TokenParseError),

    /// The token failed to verify against the set of public JWKs
    #[error("unable to validate token: {0}")]
    InvalidToken(#[from] JWKSetVerifyErrorKind),

    /// The token is missing claims
    #[error("token missing claim {0}")]
    MissingClaim(&'static str),

    /// The named claim is present but not usable, for the reason given.
    #[error("invalid claim {0}: {1}")]
    InvalidClaim(&'static str, String),

    /// The token's parameters do not match the expected parameters.
    #[error("invalid token parameters: {0}")]
    InvalidParameters(#[from] ParameterError),
}

/// Validates an OIDC token using the provider's JWK Set.
#[derive(Debug, Clone)]
pub struct OIDCValidator {
    keys: Arc<JwkSet<PublicWebKey>>,
    parameters: ExpectedParameters,
}

impl OIDCValidator {
    /// Construct a new OIDC validator
    pub fn new(keys: impl Into<Arc<JwkSet<PublicWebKey>>>, parameters: ExpectedParameters) -> Self {
        Self {
            keys: keys.into(),
            parameters,
        }
    }

    /// Validates a JWT token against the JWK Set.
    pub fn validate_token<P: Serialize + Clone>(
        &self,
        token: Token<P, Unverified<()>, Compact>,
    ) -> Result<Token<P, Signed<(), VerifyingWebKey>, Compact>, OIDCError> {
        let algorithm = *token.header().algorithm();
        if !algorithm.is_asymmetric() {
            return Err(OIDCError::InvalidToken(
                JWKSetVerifyErrorKind::UnsupportedAlgorithm(algorithm.into()),
            ));
        }

        self.keys
            .verify_token_any(token)
            .map_err(|error| error.kind.into())
    }

    /// Validates the given parameters against the expected parameters.
    pub fn validate_parameters(&self, params: &Parameters) -> Result<(), ParameterError> {
        self.parameters.matches(params)
    }

    /// Validates the given token against the expected parameters and the provider's keys.
    pub fn validate_required(
        &self,
        parameters: &Parameters,
        issuer: &str,
        audience: &str,
        now: Timestamp,
    ) -> Result<(), OIDCError> {
        let iat = parameters
            .timestamp("iat")
            .ok_or_else(|| OIDCError::MissingClaim("iat"))?;

        if iat > (now + CLOCK_SKEW_LEEWAY) {
            return Err(OIDCError::InvalidClaim(
                "iat",
                format!("{} is after current time", iat),
            ));
        }

        let exp = parameters
            .timestamp("exp")
            .ok_or_else(|| OIDCError::MissingClaim("exp"))?;

        if (exp + CLOCK_SKEW_LEEWAY) < now {
            return Err(OIDCError::InvalidClaim(
                "exp",
                format!("{} is before current time", exp),
            ));
        }

        let nbf = parameters
            .timestamp("nbf")
            .ok_or_else(|| OIDCError::MissingClaim("nbf"))?;

        if nbf > (now + CLOCK_SKEW_LEEWAY) {
            return Err(OIDCError::InvalidClaim(
                "nbf",
                format!("{} is after current time", nbf),
            ));
        }

        let iss = parameters
            .string("iss")
            .ok_or_else(|| OIDCError::MissingClaim("iss"))?;

        if iss != issuer {
            return Err(OIDCError::InvalidClaim(
                "iss",
                format!("recieved {} does not match {}", iss, issuer),
            ));
        }

        // A list need only include us (RFC 7519 section 4.1.3).
        let aud = parameters
            .audience()
            .ok_or_else(|| OIDCError::MissingClaim("aud"))?;

        if !aud.contains(audience) {
            return Err(OIDCError::InvalidClaim(
                "aud",
                format!("recieved {:?} does not include {}", aud, audience),
            ));
        }

        Ok(())
    }
}

/// An error that occurs when validating token parameters.
#[derive(Debug, Clone, Serialize, Deserialize, thiserror::Error)]
pub enum ParameterError {
    /// A parameter is missing from the token.
    #[error("missing parameter: {0}")]
    Missing(String),

    /// A parameter does not match the expected value.
    #[error("parameter {key}: {actual} does not match {expected:?}")]
    Unexpected {
        /// The key of the parameter that did not match.
        key: String,

        /// The expected value of the parameter.
        expected: ExpectedParameter,

        /// The actual value of the parameter.
        actual: serde_json::Value,
    },
}

/// A single expected parameter for a token.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "value")]
pub enum ExpectedParameter {
    /// A string value that must contain a specific substring.
    Contains(String),

    /// A value that must be equal to a specific scalar value.
    Equals(ScalarValue),
}

impl ExpectedParameter {
    /// Returns whether the given value matches this expected parameter. A rule is about a
    /// scalar: a list or an object satisfies none, even one that holds the expected value.
    fn matches(&self, value: &serde_json::Value) -> bool {
        match self {
            ExpectedParameter::Contains(substr) => {
                value.as_str().is_some_and(|s| s.contains(substr))
            }
            ExpectedParameter::Equals(expected) => {
                ScalarValue::try_from(value.clone()).is_ok_and(|value| *expected == value)
            }
        }
    }

    /// Expect the parameter to be exactly `value`.
    pub fn equals(value: impl Into<ScalarValue>) -> Self {
        ExpectedParameter::Equals(value.into())
    }

    /// Expect the parameter to contain `value`.
    pub fn contains(value: impl Into<String>) -> Self {
        ExpectedParameter::Contains(value.into())
    }
}

/// A map of expected parameters for a token.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ExpectedParameters(BTreeMap<String, ExpectedParameter>);

impl ExpectedParameters {
    /// Returns whether the given parameters match this expected parameters map.
    fn matches(&self, params: &Parameters) -> Result<(), ParameterError> {
        for (name, expected) in self.0.iter() {
            if let Some(value) = params.get(name) {
                if !expected.matches(value) {
                    return Err(ParameterError::Unexpected {
                        key: name.clone(),
                        expected: expected.clone(),
                        actual: value.clone(),
                    });
                }
            } else {
                return Err(ParameterError::Missing(name.clone()));
            }
        }
        Ok(())
    }

    /// Set what is expected of the parameter `name`, returning what was expected before.
    pub fn insert(&mut self, name: String, value: ExpectedParameter) -> Option<ExpectedParameter> {
        self.0.insert(name, value)
    }

    /// What is expected of the parameter `name`, if anything.
    pub fn get(&self, name: &str) -> Option<&ExpectedParameter> {
        self.0.get(name)
    }

    /// Whether nothing is expected of any parameter.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// What is kept of a presented OIDC token. `None` if it lacks a usable `jti`, `exp` or `sub`.
fn oidc_token_info<A>(token: &Token<Parameters, Signed<(), A>>) -> Option<OidcTokenInfo>
where
    A: jaws::algorithms::DynJsonWebAlgorithm,
{
    let payload = token.payload()?;
    let jti = payload.string("jti")?.to_owned();
    let expires_at = payload.timestamp("exp")?;
    let subject = payload.string("sub")?.to_owned();
    let token_sha256 = {
        let mut digest = sha2::Sha256::new();
        digest.update(token.message().expect("OIDC token re-serializes"));
        digest
            .finalize()
            .iter()
            .map(|byte| format!("{:02x}", byte))
            .collect::<String>()
    };

    Some(OidcTokenInfo {
        jti,
        subject,
        expires_at,
        token: token_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{GITHUB_ISS, TrustedPublishingConfig};
    use crate::models::OidcTokenInfo;
    use oath_types::token::TokenClaims;
    use serde_json::json;

    use crate::{
        models::keys::PEMKey,
        testing::{TrustedKeySet as _, publisher, trust_keys},
    };
    use bastion_web::oauth::token::TokenSettings;
    use jaws::crypto::rsa;
    use oath_testing::{jwt::KeySet, log::capture_logs};

    const AUDIENCE: &str = "http://localhost:3000";

    fn token_settings() -> TokenSettings {
        let hour = std::time::Duration::from_secs(3600);
        TokenSettings {
            issuer: AUDIENCE.into(),
            access_token_ttl: hour,
            refresh_token_ttl: hour,
            id_token_ttl: hour,
            grant_token_ttl: hour,
        }
    }

    /// What a caller sees for every refused exchange.
    fn assert_bare_invalid_grant(error: &Error) {
        assert_eq!(error.oauth_error_code(), OAuthErrorCode::InvalidGrant);
        assert_eq!(error.status_code(), axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(error.public_description(), "invalid grant");
        assert_eq!(
            error.to_string(),
            "OAuth error [invalid grant]",
            "the error itself must carry no context or source"
        );
    }

    struct Fixture {
        db: Database,
        manager: TrustedPublisherManager,
        tokens: TokenManager,
        issuer: KeySet,
        publisher: TrustedPublisher,
        audience: String,
    }

    impl Fixture {
        async fn new() -> Self {
            Self::with_database(Database::in_memory().await.unwrap()).await
        }

        async fn with_database(db: Database) -> Self {
            db.migrate().await.unwrap();
            let key =
                rsa::PrivateKey::new(&mut rand::rand_core::UnwrapErr(rand::rngs::SysRng), 2048)
                    .unwrap();
            let pem = rsa::pkcs8::EncodePrivateKey::to_pkcs8_pem(&key, rsa::pkcs8::LineEnding::LF)
                .unwrap();
            db.keys()
                .put_all(&[(crate::db::JWT_PRIVATE_KEY, PEMKey::new(pem))])
                .await
                .unwrap();

            let issuer = KeySet::trusted();
            let mut config = TrustedPublishingConfig::default();
            trust_keys(&mut config, &db, issuer.jwks()).await;
            config
                .issuers
                .get_mut(&TrustedIssuer::GITHUB)
                .unwrap()
                .forward_claims = vec!["repository".into(), "absent".into()];
            let manager = TrustedPublisherManager::new(&config, AUDIENCE, &db)
                .await
                .unwrap();
            let tokens = TokenManager::new(&token_settings(), &db).await.unwrap();
            let publisher = publisher("pkg");
            db.trusted_publishers().store(&publisher).await.unwrap();

            Self {
                db,
                manager,
                tokens,
                issuer: issuer.clone(),
                publisher,
                audience: AUDIENCE.into(),
            }
        }

        async fn mint(&self, token: &str, scope: Option<&ScopeSet>) -> Result<Secret> {
            self.mint_for("pkg", token, scope).await
        }

        async fn mint_for(
            &self,
            client_id: &str,
            token: &str,
            scope: Option<&ScopeSet>,
        ) -> Result<Secret> {
            self.manager
                .mint_publisher_token(
                    &self.db,
                    &self.tokens,
                    client_id,
                    token,
                    None,
                    scope,
                    RequestInfo::default(),
                )
                .await
                .map(|minted| minted.token)
        }

        /// Trust another workload to get tokens for `client_id`.
        async fn also_trust(
            &self,
            client_id: &str,
            repository: &str,
            scopes: ScopeSet,
        ) -> TrustedPublisher {
            let mut other = publisher(client_id);
            other.claims.insert("repository".into(), repository.into());
            other.scopes = scopes;
            self.db.trusted_publishers().store(&other).await.unwrap();
            other
        }

        fn token(&self, jti: &str) -> String {
            self.issuer.token(&self.audience, jti)
        }
    }

    #[tokio::test]
    async fn a_valid_token_is_exchanged() {
        let fx = Fixture::new().await;

        let token = fx.mint(&fx.token("one"), None).await.unwrap();
        assert_eq!(token.revealed().split('.').count(), 3);

        let records = fx.db.trusted_tokens().list(fx.publisher.id).await.unwrap();
        assert_eq!(records.len(), 1);
        assert!(records[0].minted.is_some());
    }

    /// The exchange names a client in `resource`. A client with resources of its own is
    /// still given a token for itself.
    #[tokio::test]
    async fn a_client_with_resources_gets_a_token_for_itself() {
        let fx = Fixture::new().await;
        let mut client =
            crate::models::OAuthClient::new("pkg".into(), "pkg.example.com".into(), "Pkg".into());
        client.resources = vec!["https://api.example.com".into()];
        assert!(fx.db.clients().create(&client).await.unwrap());

        let token = fx.mint(&fx.token("one"), None).await.unwrap();

        assert_eq!(token.revealed().split('.').count(), 3);
    }

    #[tokio::test]
    async fn deleting_a_publisher_revokes_its_tokens() {
        let fx = Fixture::new().await;
        let token = fx.mint(&fx.token("one"), None).await.unwrap();
        let verify = || {
            fx.tokens
                .verify_token::<OAuthClaims>(token.revealed(), &fx.db)
        };
        assert!(verify().await.is_ok());

        fx.db
            .trusted_publishers()
            .delete(fx.publisher.id)
            .await
            .unwrap();

        assert!(verify().await.is_err());
    }

    /// A manager whose stored keys are `stored`'s, and which finds keys at a local
    /// server that publishes the trusted issuer's. Returns it with a count of the
    /// fetches that server has seen.
    async fn manager_with_stored_keys(
        fx: &Fixture,
        stored: &KeySet,
        fetched_at: Timestamp,
    ) -> (TrustedPublisherManager, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let fetches = Arc::new(AtomicUsize::new(0));
        let published = serde_json::to_value(fx.issuer.jwks()).unwrap();
        let counter = fetches.clone();
        let router = axum::Router::new().route(
            "/jwks",
            axum::routing::get(move || async move {
                counter.fetch_add(1, Ordering::SeqCst);
                axum::Json(published)
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

        let mut config = TrustedPublishingConfig::default();
        config.issuers.insert(
            TrustedIssuer::GITHUB,
            TrustedIssuerConfig {
                jwks_uri: Some(format!("http://{addr}/jwks")),
                ..Default::default()
            },
        );
        fx.db
            .web_keys()
            .insert(WebKeySet {
                issuer: GITHUB_ISS.into(),
                uri: format!("http://{addr}/jwks").parse().unwrap(),
                keys: Arc::new(stored.jwks()),
                fetched_at,
            })
            .await
            .unwrap();
        let manager = TrustedPublisherManager::new(&config, AUDIENCE, &fx.db)
            .await
            .unwrap();
        (manager, fetches)
    }

    #[tokio::test]
    async fn a_rotated_key_is_fetched_when_a_token_needs_it() {
        let mut fx = Fixture::new().await;
        let stale = Timestamp::now() - std::time::Duration::from_secs(3600);
        let (manager, fetches) = manager_with_stored_keys(&fx, KeySet::untrusted(), stale).await;
        fx.manager = manager;

        let token = fx.mint(&fx.token("rotated"), None).await.unwrap();
        assert_eq!(token.revealed().split('.').count(), 3);
        assert_eq!(fetches.load(std::sync::atomic::Ordering::SeqCst), 1);

        // The new keys were kept, so the next token needs no fetch.
        fx.mint(&fx.token("after"), None).await.unwrap();
        assert_eq!(fetches.load(std::sync::atomic::Ordering::SeqCst), 1);
        let stored = fx.db.web_keys().get(GITHUB_ISS).await.unwrap();
        assert!(stored.unwrap().fetched_at > stale);
    }

    #[tokio::test]
    async fn forged_tokens_cannot_cause_fetches_in_quick_succession() {
        let mut fx = Fixture::new().await;
        // Keys fetched just now: a token that does not verify is a forgery, not a rotation.
        let (manager, fetches) =
            manager_with_stored_keys(&fx, KeySet::trusted(), Timestamp::now()).await;
        fx.manager = manager;

        let forged = KeySet::untrusted().token(&fx.audience, "forged");
        for _ in 0..3 {
            assert!(fx.mint(&forged, None).await.is_err());
        }
        assert_eq!(fetches.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    const OTHER_ISS: &str = "https://ci.example.com";

    /// A configuration trusting GitHub and a second issuer, `ci`, whose keys are stored.
    async fn config_with_two_issuers(fx: &Fixture) -> (TrustedPublishingConfig, TrustedIssuer) {
        let mut config = TrustedPublishingConfig::default();
        trust_keys(&mut config, &fx.db, fx.issuer.jwks()).await;

        let ci: TrustedIssuer = "ci".parse().unwrap();
        config.issuers.insert(
            ci.clone(),
            TrustedIssuerConfig {
                iss: Some(OTHER_ISS.into()),
                jwks_uri: Some("http://127.0.0.1:1/jwks".into()),
                ..Default::default()
            },
        );
        fx.db
            .web_keys()
            .insert(WebKeySet {
                issuer: OTHER_ISS.into(),
                uri: "http://127.0.0.1:1/jwks".parse().unwrap(),
                keys: Arc::new(KeySet::untrusted().jwks()),
                fetched_at: Timestamp::now(),
            })
            .await
            .unwrap();
        (config, ci)
    }

    #[tokio::test]
    async fn a_configured_issuer_vouches_only_for_its_own_publishers_and_tokens() {
        let mut fx = Fixture::new().await;
        let (config, ci) = config_with_two_issuers(&fx).await;
        fx.manager = TrustedPublisherManager::new(&config, AUDIENCE, &fx.db)
            .await
            .unwrap();

        let mut other = publisher("tool");
        other.issuer = ci;
        fx.db.trusted_publishers().store(&other).await.unwrap();

        let signed = |keys: &KeySet, iss: &str, jti: &str| {
            let mut claims = keys.claims(&fx.audience, jti);
            claims["iss"] = iss.into();
            keys.sign(claims)
        };
        let theirs = KeySet::untrusted();

        let token = signed(theirs, OTHER_ISS, "theirs");
        fx.mint_for("tool", &token, None).await.unwrap();

        for (why, client, token) in [
            (
                "the other issuer's keys under GitHub's name",
                "pkg",
                signed(theirs, GITHUB_ISS, "a"),
            ),
            (
                "GitHub's keys under the other's name",
                "tool",
                signed(&fx.issuer, OTHER_ISS, "b"),
            ),
            (
                "a publisher of the other issuer",
                "pkg",
                signed(theirs, OTHER_ISS, "c"),
            ),
        ] {
            let error = fx.mint_for(client, &token, None).await.expect_err(why);
            assert_bare_invalid_grant(&error);
        }
    }

    #[tokio::test]
    async fn a_token_from_another_issuer_causes_no_key_fetch() {
        let mut fx = Fixture::new().await;
        // Stale enough that a signature that failed would fetch.
        let stale = Timestamp::now() - std::time::Duration::from_secs(3600);
        let (manager, fetches) = manager_with_stored_keys(&fx, KeySet::trusted(), stale).await;
        fx.manager = manager;

        let mut claims = KeySet::untrusted().claims(&fx.audience, "elsewhere");
        claims["iss"] = OTHER_ISS.into();
        let token = KeySet::untrusted().sign(claims);

        assert!(fx.mint(&token, None).await.is_err());
        assert_eq!(fetches.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn an_issuer_given_a_new_url_does_not_keep_the_old_keys() {
        let fx = Fixture::new().await;
        let (mut config, ci) = config_with_two_issuers(&fx).await;
        let manager = TrustedPublisherManager::new(&config, AUDIENCE, &fx.db)
            .await
            .unwrap();
        assert!(manager.validator(&ci).is_some());

        config.issuers.get_mut(&ci).unwrap().iss = Some("https://new.example.com".into());
        let manager = TrustedPublisherManager::new(&config, AUDIENCE, &fx.db)
            .await
            .unwrap();
        assert!(manager.validator(&ci).is_none());
    }

    #[tokio::test]
    async fn a_misconfigured_issuer_stops_startup() {
        let db = Database::in_memory().await.unwrap();
        db.migrate().await.unwrap();
        let ci: TrustedIssuer = "ci".parse().unwrap();

        for (iss, why) in [
            (None, "needs an `iss`"),
            (Some("ci.example.com"), "is not a URL"),
            (Some(GITHUB_ISS), "the same `iss`"),
        ] {
            let mut config = TrustedPublishingConfig::default();
            let nowhere = TrustedIssuerConfig {
                jwks_uri: Some("http://127.0.0.1:1/jwks".into()),
                ..Default::default()
            };
            config
                .issuers
                .insert(TrustedIssuer::GITHUB, nowhere.clone());
            config.issuers.insert(
                ci.clone(),
                TrustedIssuerConfig {
                    iss: iss.map(Into::into),
                    ..nowhere
                },
            );

            let error = TrustedPublisherManager::new(&config, AUDIENCE, &db)
                .await
                .expect_err(why);
            assert!(error.to_string().contains(why), "{error}");
        }
    }

    #[tokio::test]
    async fn an_issuer_with_no_keys_fetches_them_at_startup() {
        let fx = Fixture::new().await;
        let (_, fetches) = manager_with_stored_keys(&fx, KeySet::trusted(), Timestamp::now()).await;
        // Stored keys are used as they are.
        assert_eq!(fetches.load(std::sync::atomic::Ordering::SeqCst), 0);

        let db = Database::in_memory().await.unwrap();
        db.migrate().await.unwrap();
        let published = serde_json::to_value(fx.issuer.jwks()).unwrap();
        let router = axum::Router::new().route(
            "/jwks",
            axum::routing::get(move || async move { axum::Json(published) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let mut config = TrustedPublishingConfig::default();
        config.issuers.insert(
            TrustedIssuer::GITHUB,
            TrustedIssuerConfig {
                jwks_uri: Some(format!("http://{addr}/jwks")),
                ..Default::default()
            },
        );

        let manager = TrustedPublisherManager::new(&config, AUDIENCE, &db)
            .await
            .unwrap();
        assert!(manager.validator(&TrustedIssuer::GITHUB).is_some());
        assert!(db.web_keys().get(GITHUB_ISS).await.unwrap().is_some());

        // An unreachable issuer does not keep Bastion from starting.
        config
            .issuers
            .get_mut(&TrustedIssuer::GITHUB)
            .unwrap()
            .jwks_uri = Some("http://127.0.0.1:1/jwks".into());
        let empty = Database::in_memory().await.unwrap();
        empty.migrate().await.unwrap();
        let manager = TrustedPublisherManager::new(&config, AUDIENCE, &empty)
            .await
            .unwrap();
        assert!(manager.validator(&TrustedIssuer::GITHUB).is_none());
    }

    #[tokio::test]
    async fn every_refusal_is_a_bare_invalid_grant() {
        let fx = Fixture::new().await;
        let now = Timestamp::now().as_second();
        let with = |change: &dyn Fn(&mut serde_json::Value)| {
            let mut claims = fx.issuer.claims(
                &fx.audience,
                &format!("jti-{now}-{}", rand::random::<u32>()),
            );
            change(&mut claims);
            fx.issuer.sign(claims)
        };

        let cases: Vec<(&str, String)> = vec![
            ("garbage", "not-a-jwt".into()),
            (
                "forged signature",
                KeySet::untrusted().token(&fx.audience, "forged"),
            ),
            ("expired", with(&|c| c["exp"] = (now - 3600).into())),
            ("not yet valid", with(&|c| c["nbf"] = (now + 3600).into())),
            (
                "issued in the future",
                with(&|c| c["iat"] = (now + 3600).into()),
            ),
            (
                "wrong audience",
                with(&|c| c["aud"] = "https://someone-else".into()),
            ),
            (
                "wrong issuer",
                with(&|c| c["iss"] = "https://evil.example".into()),
            ),
            (
                "wrong repository",
                with(&|c| c["repository"] = "other/repo".into()),
            ),
            (
                "missing repository",
                with(&|c| {
                    c.as_object_mut().unwrap().remove("repository");
                }),
            ),
            (
                "missing jti",
                with(&|c| {
                    c.as_object_mut().unwrap().remove("jti");
                }),
            ),
        ];

        for (name, token) in cases {
            let error = fx.mint(&token, None).await.expect_err(name);
            assert_bare_invalid_grant(&error);
        }
    }

    #[tokio::test]
    async fn an_audience_list_must_include_bastion() {
        let fx = Fixture::new().await;
        let with_audience = |aud: serde_json::Value, jti: &str| {
            let mut claims = fx.issuer.claims(&fx.audience, jti);
            claims["aud"] = aud;
            fx.issuer.sign(claims)
        };
        let ours = fx.audience.as_str();
        let theirs = "https://someone-else";

        for (jti, aud) in [("only", json!([ours])), ("among", json!([theirs, ours]))] {
            fx.mint(&with_audience(aud, jti), None).await.expect(jti);
        }

        for (why, aud) in [
            ("not among them", json!([theirs, "https://another"])),
            ("empty", json!([])),
            ("not all strings", json!([ours, 1])),
            ("not a string", json!(1)),
        ] {
            let error = fx
                .mint(&with_audience(aud, why), None)
                .await
                .expect_err(why);
            assert_bare_invalid_grant(&error);
        }
    }

    #[tokio::test]
    async fn claims_of_any_shape_are_allowed_but_satisfy_no_rule() {
        let fx = Fixture::new().await;
        let with = |name: &str, value: serde_json::Value, jti: &str| {
            let mut claims = fx.issuer.claims(&fx.audience, jti);
            claims[name] = value;
            fx.issuer.sign(claims)
        };

        // Nothing requires these, so they are no obstacle.
        let extra = json!({ "groups": ["a", "b"], "nested": { "a": [1] } });
        fx.mint(&with("extra", extra, "extra"), None).await.unwrap();

        // The publisher requires `repository`. Holding the value is not being it.
        for (jti, repository) in [
            ("list", json!(["me/repo"])),
            ("object", json!({ "me/repo": "me/repo" })),
        ] {
            let token = with("repository", repository, jti);
            let error = fx.mint(&token, None).await.expect_err(jti);
            assert_bare_invalid_grant(&error);
        }
    }

    /// The issuer's clock may differ slightly from ours, so times are accepted
    /// within [`CLOCK_SKEW_LEEWAY`] and refused beyond it.
    #[tokio::test]
    async fn clock_skew_is_tolerated_only_within_the_leeway() {
        let fx = Fixture::new().await;
        let now = Timestamp::now().as_second();
        let leeway = CLOCK_SKEW_LEEWAY.as_secs() as i64;
        let token = |claim: &str, value: i64, jti: &str| {
            let mut claims = fx.issuer.claims(&fx.audience, jti);
            claims[claim] = value.into();
            fx.issuer.sign(claims)
        };

        // Within the leeway: slightly ahead of us, or only just expired.
        for (claim, value) in [
            ("iat", now + leeway / 2),
            ("nbf", now + leeway / 2),
            ("exp", now - leeway / 2),
        ] {
            let jti = format!("ok-{claim}");
            fx.mint(&token(claim, value, &jti), None)
                .await
                .unwrap_or_else(|_| panic!("{claim} within the leeway should be accepted"));
        }

        // Beyond it.
        for (claim, value) in [
            ("iat", now + leeway * 2),
            ("nbf", now + leeway * 2),
            ("exp", now - leeway * 2),
        ] {
            let jti = format!("bad-{claim}");
            let error = fx.mint(&token(claim, value, &jti), None).await.unwrap_err();
            assert_bare_invalid_grant(&error);
        }
    }

    #[tokio::test]
    async fn a_token_cannot_be_used_twice() {
        let fx = Fixture::new().await;
        let token = fx.token("replayed");

        fx.mint(&token, None).await.unwrap();
        assert_bare_invalid_grant(&fx.mint(&token, None).await.unwrap_err());
    }

    #[tokio::test]
    async fn scopes_beyond_the_publishers_are_invalid_scope() {
        let fx = Fixture::new().await;

        fx.mint(&fx.token("a"), Some("publish".parse().unwrap()).as_ref())
            .await
            .unwrap();
        fx.mint(
            &fx.token("b"),
            Some("publish read".parse().unwrap()).as_ref(),
        )
        .await
        .unwrap();
        fx.mint(&fx.token("c"), None).await.unwrap();

        for requested in ["publish admin", "admin", "publish read admin"] {
            let error = fx
                .mint(
                    &fx.token(&format!("d-{requested}")),
                    Some(requested.parse().unwrap()).as_ref(),
                )
                .await
                .unwrap_err();
            assert_eq!(error.oauth_error_code(), OAuthErrorCode::InvalidScope);
            assert_eq!(error.status_code(), axum::http::StatusCode::BAD_REQUEST);
            assert_eq!(error.public_description(), "invalid scope");
            assert_eq!(error.to_string(), "OAuth error [invalid scope]");
        }
    }

    /// Scope is only judged once the token has passed everything else, so a
    /// caller without a valid token cannot use it to probe what a publisher allows.
    #[tokio::test]
    async fn an_invalid_token_is_invalid_grant_even_when_the_scope_is_excessive() {
        let fx = Fixture::new().await;
        let forged = KeySet::untrusted().token(&fx.audience, "forged-scope");

        let error = fx
            .mint(&forged, Some("admin everything".parse().unwrap()).as_ref())
            .await
            .unwrap_err();
        assert_bare_invalid_grant(&error);
    }

    /// The request's `audience` only asserts what the token is for.
    #[tokio::test]
    async fn the_request_audience_must_name_the_client_if_given() {
        let fx = Fixture::new().await;
        let mint = |token: String, audience: Option<&'static str>| {
            let fx = &fx;
            async move {
                fx.manager
                    .mint_publisher_token(
                        &fx.db,
                        &fx.tokens,
                        "pkg",
                        &token,
                        audience,
                        None,
                        RequestInfo::default(),
                    )
                    .await
            }
        };

        mint(fx.token("none"), None).await.unwrap();
        mint(fx.token("matching"), Some("pkg")).await.unwrap();

        for other in ["other", "pkg2", "", "https://pkg"] {
            let error = mint(fx.token(&format!("aud-{other}")), Some(other))
                .await
                .unwrap_err();
            assert_bare_invalid_grant(&error);
        }
    }

    /// The minted token is for the client, not anything the caller chose, and is
    /// issued by Bastion.
    #[tokio::test]
    async fn the_minted_token_is_for_the_client() {
        use base64::Engine;

        let fx = Fixture::new().await;
        let token = fx.mint(&fx.token("minted"), None).await.unwrap();

        let payload = token.revealed().split('.').nth(1).unwrap();
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap();
        let claims: serde_json::Value = serde_json::from_slice(&payload).unwrap();

        assert_eq!(claims["aud"], "pkg");
        assert_eq!(claims["iss"], fx.audience);
        assert_eq!(
            claims["token_type"],
            "urn:ietf:params:oauth:token-type:access_token"
        );
        assert_eq!(claims["scope"], "publish read");
        assert!(claims.get("email").is_none(), "a workload has no email");
        for claim in ["exp", "iat", "jti"] {
            assert!(claims.get(claim).is_some(), "missing {claim}");
        }
        assert!(claims.get("nbf").is_none(), "it is good from the start");
        assert_eq!(
            claims["sub"],
            format!("workload:github:{}", fx.publisher.id)
        );
    }

    /// The issuer's configuration names the claims that carry over; a claim the
    /// original token lacks is skipped, and nothing else is copied.
    #[tokio::test]
    async fn configured_claims_are_forwarded() {
        let fx = Fixture::new().await;
        let token = fx.mint(&fx.token("fwd"), None).await.unwrap();
        let claims: TokenClaims<PreserveFields<OAuthClaims>> = fx
            .tokens
            .verify_token(token.revealed(), &fx.db)
            .await
            .unwrap();

        assert_eq!(claims.extra.len(), 1, "{:?}", claims.extra);
        assert_eq!(
            claims.extra["fwd:repository"], "me/repo",
            "{:?}",
            claims.extra
        );
    }

    /// A publisher's grants are carried in the token as `authorization_details`, beside the
    /// scopes, and a publisher without grants adds no such claim.
    #[tokio::test]
    async fn grants_are_carried_as_authorization_details() {
        let fx = Fixture::new().await;
        let grants = vec![oath_grants::Detail {
            kind: "repository".into(),
            identifier: "me/*".into(),
            actions: vec!["read".into(), "publish".into()],
        }];
        let mut granted = fx.publisher.clone();
        granted.grants = grants;
        fx.db.trusted_publishers().store(&granted).await.unwrap();

        let token = fx.mint(&fx.token("grants"), None).await.unwrap();
        let claims: TokenClaims<PreserveFields<OAuthClaims>> = fx
            .tokens
            .verify_token(token.revealed(), &fx.db)
            .await
            .unwrap();

        assert_eq!(
            claims.extra["authorization_details"],
            serde_json::json!([
                { "type": "repository", "identifier": "me/*", "actions": ["read", "publish"] },
            ])
        );
        assert_eq!(
            claims
                .inner
                .scope
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
            Some("publish read"),
            "the scopes are still there"
        );
    }

    /// A token obtained for some other service must not be accepted, even if
    /// its audience happens to match what the caller asks for.
    #[tokio::test]
    async fn an_oidc_token_for_another_audience_is_refused() {
        let fx = Fixture::new().await;
        // Requested for the client's own name, but not for Bastion.
        let token = fx.issuer.token("pkg", "other-audience");

        let error = fx
            .manager
            .mint_publisher_token(
                &fx.db,
                &fx.tokens,
                "pkg",
                &token,
                Some("pkg"),
                None,
                RequestInfo::default(),
            )
            .await
            .unwrap_err();
        assert_bare_invalid_grant(&error);
    }

    #[tokio::test]
    async fn a_misconfigured_publisher_is_refused_the_same_way() {
        let mut fx = Fixture::new().await;
        fx.publisher.claims.clear();
        fx.db
            .trusted_publishers()
            .store(&fx.publisher)
            .await
            .unwrap();

        let error = fx.mint(&fx.token("x"), None).await.unwrap_err();
        assert_bare_invalid_grant(&error);
    }

    /// One client, many publishers: the token's claims say which is its own, and
    /// so which scopes it gets.
    #[tokio::test]
    async fn the_publisher_is_the_one_whose_claims_the_token_satisfies() {
        let fx = Fixture::new().await;
        let mut library = publisher("pkg");
        library
            .claims
            .insert("repository".into(), "me/library".into());
        library.scopes = "publish:library".parse().unwrap();
        fx.db.trusted_publishers().store(&library).await.unwrap();

        let from_repo = fx.mint(&fx.token("repo"), None).await.unwrap();
        assert_eq!(scope_of(from_repo.revealed()), "publish read");

        let mut claims = fx.issuer.claims(&fx.audience, "library");
        claims["repository"] = "me/library".into();
        let from_library = fx.mint(&fx.issuer.sign(claims), None).await.unwrap();
        assert_eq!(scope_of(from_library.revealed()), "publish:library");
        assert_eq!(
            fx.db.trusted_tokens().list(library.id).await.unwrap().len(),
            1,
            "the token is recorded against the publisher it matched"
        );

        let mut claims = fx.issuer.claims(&fx.audience, "stranger");
        claims["repository"] = "me/other".into();
        let error = fx.mint(&fx.issuer.sign(claims), None).await.unwrap_err();
        assert_bare_invalid_grant(&error);
    }

    /// SCOPES.md, "What keeps them reserved".
    #[tokio::test]
    async fn a_reserved_scope_is_never_minted() {
        let fx = Fixture::new().await;
        // Stored directly, as nothing that creates a publisher would allow it.
        fx.also_trust(
            "tool",
            "me/repo",
            "publish bastion:admin:clients".parse().unwrap(),
        )
        .await;

        for (jti, requested) in [("all", None), ("asked", Some("bastion:admin:clients"))] {
            let requested: Option<ScopeSet> = requested.map(|s| s.parse().unwrap());
            let error = fx
                .mint_for("tool", &fx.token(jti), requested.as_ref())
                .await
                .unwrap_err();
            assert_eq!(
                error.oauth_error_code(),
                OAuthErrorCode::InvalidScope,
                "{jti}"
            );
        }

        let narrowed = "publish".parse().unwrap();
        fx.mint_for("tool", &fx.token("narrowed"), Some(&narrowed))
            .await
            .unwrap();
    }

    /// A publisher's scopes are a ceiling for its own tokens only.
    #[tokio::test]
    async fn scopes_are_those_of_the_matching_publisher_alone() {
        let fx = Fixture::new().await;
        fx.also_trust("pkg", "me/library", "publish:library".parse().unwrap())
            .await;

        let error = fx
            .mint(
                &fx.token("wrong-ceiling"),
                Some("publish:library".parse().unwrap()).as_ref(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.oauth_error_code(), OAuthErrorCode::InvalidScope);
    }

    /// Which scopes to grant would be a guess, so a token two publishers claim is
    /// refused, and the mistake is logged for the administrator.
    #[tokio::test]
    async fn a_token_that_two_publishers_claim_is_refused() {
        let (logs, _guard) = capture_logs();
        let fx = Fixture::new().await;
        let twin = fx
            .also_trust("pkg", "me/repo", "publish".parse().unwrap())
            .await;

        let error = fx.mint(&fx.token("twice"), None).await.unwrap_err();
        assert_bare_invalid_grant(&error);

        let text = logs.text();
        assert!(text.contains("Several trusted publishers"), "{text}");
        assert!(text.contains(&twin.id.to_string()), "{text}");
        assert!(text.contains(&fx.publisher.id.to_string()), "{text}");
        assert!(
            fx.db
                .trusted_tokens()
                .list(twin.id)
                .await
                .unwrap()
                .is_empty(),
            "nothing is recorded or minted"
        );
    }

    /// One job may both read and publish, with a publisher for each: the scope it asks for says
    /// which it means, and it gets that publisher's grants and no other's.
    #[tokio::test]
    async fn the_requested_scope_chooses_between_publishers() {
        let fx = Fixture::new().await;
        let mut ids = Vec::new();
        for action in ["read", "publish"] {
            let mut publisher = publisher("crates");
            publisher.scopes = format!("crates:{action}").parse().unwrap();
            publisher.grants = serde_json::from_value(json!([
                {"type": "repository", "identifier": "me/repo", "actions": [action]}
            ]))
            .unwrap();
            fx.db.trusted_publishers().store(&publisher).await.unwrap();
            ids.push((action, publisher.id));
        }

        for (action, id) in ids {
            let scope: ScopeSet = format!("crates:{action}").parse().unwrap();
            let minted = fx
                .mint_for("crates", &fx.token(action), Some(&scope))
                .await
                .unwrap();
            assert_eq!(scope_of(minted.revealed()), format!("crates:{action}"));

            let payload = minted.revealed().split('.').nth(1).unwrap();
            let payload = URL_SAFE_NO_PAD.decode(payload).unwrap();
            let claims: serde_json::Value = serde_json::from_slice(&payload).unwrap();
            assert_eq!(
                claims["authorization_details"],
                json!([{"type": "repository", "identifier": "me/repo", "actions": [action]}]),
            );
            assert_eq!(
                fx.db.trusted_tokens().list(id).await.unwrap().len(),
                1,
                "the token is recorded against the publisher it chose: {action}"
            );
        }
    }

    /// Two publishers are never combined, and a scope they share does not tell them apart.
    #[tokio::test]
    async fn a_scope_which_does_not_choose_one_publisher_is_refused() {
        let fx = Fixture::new().await;
        for scopes in ["read shared", "publish shared"] {
            fx.also_trust("crates", "me/repo", scopes.parse().unwrap())
                .await;
        }

        for (requested, code) in [
            (None, OAuthErrorCode::InvalidGrant),
            (Some("shared"), OAuthErrorCode::InvalidGrant),
            (Some("read publish"), OAuthErrorCode::InvalidScope),
            (Some("admin"), OAuthErrorCode::InvalidScope),
        ] {
            let token = fx.token(&format!("asks-{requested:?}"));
            let scope: Option<ScopeSet> = requested.map(|s| s.parse().unwrap());
            let error = fx
                .mint_for("crates", &token, scope.as_ref())
                .await
                .unwrap_err();
            assert_eq!(error.oauth_error_code(), code, "{requested:?}");
        }
    }

    /// The scope chooses among the publishers a token matches, and never adds one.
    #[tokio::test]
    async fn a_scope_does_not_choose_a_publisher_whose_claims_are_not_met() {
        let fx = Fixture::new().await;
        fx.also_trust("crates", "me/repo", "read".parse().unwrap())
            .await;
        let mut release = publisher("crates");
        release
            .claims
            .insert("environment".into(), "release".into());
        release.scopes = "publish".parse().unwrap();
        fx.db.trusted_publishers().store(&release).await.unwrap();
        let publish: ScopeSet = "publish".parse().unwrap();

        let error = fx
            .mint_for("crates", &fx.token("build"), Some(&publish))
            .await
            .unwrap_err();
        assert_eq!(error.oauth_error_code(), OAuthErrorCode::InvalidScope);

        let mut claims = fx.issuer.claims(&fx.audience, "release");
        claims["environment"] = "release".into();
        fx.mint_for("crates", &fx.issuer.sign(claims), Some(&publish))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_token_spent_with_one_publisher_is_spent_with_all() {
        let fx = Fixture::new().await;
        for scopes in ["read", "publish"] {
            fx.also_trust("crates", "me/repo", scopes.parse().unwrap())
                .await;
        }
        let token = fx.token("spent");

        fx.mint_for("crates", &token, Some(&"read".parse().unwrap()))
            .await
            .unwrap();
        for again in ["publish", "read"] {
            let error = fx
                .mint_for("crates", &token, Some(&again.parse().unwrap()))
                .await
                .unwrap_err();
            assert_bare_invalid_grant(&error);
        }
    }

    /// A client's publishers are for it alone.
    #[tokio::test]
    async fn a_publisher_cannot_mint_for_another_client() {
        let fx = Fixture::new().await;
        fx.also_trust("registry", "me/elsewhere", "publish".parse().unwrap())
            .await;

        for client in ["registry", "ghost", ""] {
            let error = fx
                .mint_for(client, &fx.token(&format!("for-{client}")), None)
                .await
                .unwrap_err();
            assert_bare_invalid_grant(&error);
        }
    }

    fn scope_of(token: &str) -> String {
        use base64::Engine;
        let payload = token.split('.').nth(1).unwrap();
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap();
        let claims: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        claims["scope"].as_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn the_reason_is_logged_but_not_the_token() {
        let (logs, _guard) = capture_logs();
        let fx = Fixture::new().await;

        let mut claims = fx.issuer.claims(&fx.audience, "logged");
        claims["aud"] = "https://someone-else".into();
        let token = fx.issuer.sign(claims);
        let error = fx.mint(&token, None).await.unwrap_err();
        assert_bare_invalid_grant(&error);

        let text = logs.text();
        assert!(
            text.contains("Trusted publisher exchange rejected"),
            "{text}"
        );
        assert!(
            text.contains("required claims"),
            "the failing stage: {text}"
        );
        assert!(text.contains("aud"), "which claim: {text}");
        assert!(
            text.contains("https://someone-else"),
            "the offending value: {text}"
        );
        assert!(text.contains("pkg"), "the client: {text}");
        assert!(!text.contains(&token), "the token must never be logged");
        assert!(
            !text.contains(token.split('.').nth(2).unwrap()),
            "nor its signature"
        );
    }

    /// A token no publisher claims is refused, and the log says what each
    /// candidate wanted, since the caller is not told.
    #[tokio::test]
    async fn a_token_no_publisher_claims_is_logged_with_each_candidates_reason() {
        let (logs, _guard) = capture_logs();
        let fx = Fixture::new().await;
        let library = fx
            .also_trust("pkg", "me/library", "publish".parse().unwrap())
            .await;

        let mut claims = fx.issuer.claims(&fx.audience, "unclaimed");
        claims["repository"] = "me/other".into();
        let token = fx.issuer.sign(claims);
        assert_bare_invalid_grant(&fx.mint(&token, None).await.unwrap_err());

        let text = logs.text();
        assert!(text.contains("publisher claims"), "the stage: {text}");
        assert!(text.contains("repository"), "which claim: {text}");
        assert!(text.contains("me/other"), "the offending value: {text}");
        for publisher in [&fx.publisher, &library] {
            assert!(
                text.contains(&publisher.id.to_string()),
                "each candidate: {text}"
            );
        }
    }

    #[tokio::test]
    async fn a_successful_exchange_is_logged() {
        let (logs, _guard) = capture_logs();
        let fx = Fixture::new().await;

        fx.mint(&fx.token("fine"), None).await.unwrap();

        let text = logs.text();
        assert!(text.contains("Trusted publisher token issued"), "{text}");
        assert!(text.contains("fine"), "the jti: {text}");
    }

    fn recorded(fx: &Fixture, jti: &str) -> TrustedToken {
        let oidc = OidcTokenInfo {
            jti: jti.into(),
            subject: "repo:me/repo".into(),
            expires_at: Timestamp::now() + std::time::Duration::from_secs(300),
            token: "sha256".into(),
        };
        TrustedToken::new(
            &fx.publisher,
            oidc,
            RequestInfo::default(),
            Timestamp::now(),
        )
    }

    /// The race itself is too narrow to hit reliably, so plant the record the
    /// losing exchange would find already written.
    #[tokio::test]
    async fn losing_the_race_to_record_a_token_is_a_replay() {
        let fx = Fixture::new().await;
        record_use(&fx.db, &fx.publisher, &recorded(&fx, "contested"))
            .await
            .unwrap();

        // Same publisher and jti, different record id: the unique index refuses it.
        let error = record_use(&fx.db, &fx.publisher, &recorded(&fx, "contested"))
            .await
            .unwrap_err();
        assert_bare_invalid_grant(&error);

        // A different jti is unaffected.
        record_use(&fx.db, &fx.publisher, &recorded(&fx, "other"))
            .await
            .unwrap();
    }

    /// Several simultaneous exchanges of one token: one succeeds and the rest are
    /// ordinary refusals, not server errors.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn racing_replays_are_refused_like_any_other_replay() {
        let directory = tempfile::tempdir().unwrap();
        let db = Database::connect(&crate::db::DatabaseConfig {
            path: directory.path().join("bastion.db"),
            backup: None,
        })
        .await
        .unwrap();
        let fx = Arc::new(Fixture::with_database(db).await);
        let token = fx.token("race");

        let mut tasks = Vec::new();
        for _ in 0..6 {
            let (fx, token) = (fx.clone(), token.clone());
            tasks.push(tokio::spawn(async move { fx.mint(&token, None).await }));
        }

        let mut minted = 0;
        for task in tasks {
            match task.await.unwrap() {
                Ok(_) => minted += 1,
                Err(error) => assert_bare_invalid_grant(&error),
            }
        }
        assert_eq!(minted, 1);
    }

    /// The unique index does not cover this race, as each exchange is with another publisher. Both
    /// may be refused, but never may both succeed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn racing_exchanges_with_different_publishers_do_not_both_succeed() {
        let directory = tempfile::tempdir().unwrap();
        let db = Database::connect(&crate::db::DatabaseConfig {
            path: directory.path().join("bastion.db"),
            backup: None,
        })
        .await
        .unwrap();
        let fx = Arc::new(Fixture::with_database(db).await);
        for scopes in ["read", "publish"] {
            fx.also_trust("crates", "me/repo", scopes.parse().unwrap())
                .await;
        }

        for round in 0..20 {
            let token = fx.token(&format!("race-{round}"));
            let tasks = ["read", "publish"].map(|scope| {
                let (fx, token) = (fx.clone(), token.clone());
                let scope: ScopeSet = scope.parse().unwrap();
                tokio::spawn(async move { fx.mint_for("crates", &token, Some(&scope)).await })
            });

            let mut minted = 0;
            for task in tasks {
                match task.await.unwrap() {
                    Ok(_) => minted += 1,
                    Err(error) => assert_bare_invalid_grant(&error),
                }
            }
            assert!(minted <= 1, "round {round} minted {minted}");
        }
    }
}

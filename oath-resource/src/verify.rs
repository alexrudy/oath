//! Verifying access tokens issued by an identity provider.
//!
//! A token is trusted only if **all** of these hold, in this order:
//!
//! 1. Its `iss` is exactly that of a configured [`Issuer`], and its `aud` includes an audience
//!    that one accepts. (Both are read before the signature is checked, but only to choose
//!    *whose keys to try*: no other issuer's keys are fetched, and nothing is believed yet.)
//! 2. Its algorithm is asymmetric. Without this, a token signed with `HS256` using a public key
//!    as the secret, or with `alg: none`, could be accepted.
//! 3. Its signature verifies against that issuer's published keys.
//! 4. `iss` and `aud` are as above, `exp` has not passed, `nbf` and `iat` are not in the future
//!    (each with a minute's leeway for clock drift), and `sub` is a non-empty string.
//! 5. It does not say it is a refresh or ID token. Bastion signs refresh tokens with the same
//!    key, audience and subject as access tokens, and they live far longer: only its
//!    `token_type` claim tells them apart. If the issuer requires the access token type, its
//!    header must also say `typ` is `at+jwt` (RFC 9068 section 2.1).
//!
//! Keys are fetched when first needed, again when a token is signed by a key which is not known
//! (the issuer has rotated), and again once they are old, so that a withdrawn key does not stay
//! trusted. No issuer is asked more than once per cooldown, so a flood of bad tokens does not
//! become a flood of requests to it. If fetching fails, the keys already held are still used.

use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jaws::{
    Compact, Token,
    key::{JwkSet, PublicWebKey, VerifyJWKSet},
    token::Unverified,
};
use oath_types::{scopes::ScopeSet, token::TokenKind};
use serde_json::{Map, Value};
use tokio::sync::{Mutex, RwLock};

use crate::keys::KeySource;

/// The shortest time between two fetches of one issuer's keys.
const COOLDOWN: Duration = Duration::from_secs(30);

/// How old keys may be before they are fetched again.
const MAX_AGE: Duration = Duration::from_secs(60 * 60);

/// How far a token's times may be from ours, either way, before it is refused.
const LEEWAY: i64 = 60;

type Keys = Arc<JwkSet<PublicWebKey>>;

/// An issuer whose tokens are accepted.
#[derive(Debug, Clone)]
pub struct Issuer {
    id: String,
    issuer: String,
    audiences: Vec<String>,
    refused: Vec<String>,
    requires_access_token_type: bool,
}

impl Issuer {
    /// The issuer whose `iss` is exactly `issuer`, which the service calls `id`. It accepts
    /// nothing until it is given an [`audience`](Self::audience).
    pub fn new(id: impl Into<String>, issuer: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            issuer: issuer.into(),
            audiences: Vec::new(),
            refused: Vec::new(),
            requires_access_token_type: false,
        }
    }

    /// Also accept tokens whose `aud` includes `audience`.
    pub fn audience(mut self, audience: impl Into<String>) -> Self {
        self.audiences.push(audience.into());
        self
    }

    /// Refuse a token which also names `audience`. Such a token is good somewhere else too, so
    /// whoever sees it there could use it here.
    pub fn refusing(mut self, audience: impl Into<String>) -> Self {
        self.refused.push(audience.into());
        self
    }

    /// Refuse a token unless its header's `typ` is `at+jwt` or `application/at+jwt`, in any
    /// case. RFC 9068 section 2.1 asks for that type on access tokens, so this stops an ID
    /// token or another JWT being used as one.
    ///
    /// Bastion signs its access tokens this way. The access tokens it issued before it did so
    /// say `JWT`, and this refuses those too, so turn it on only once they have expired. It is
    /// off by default because not every provider follows RFC 9068.
    pub fn requiring_access_token_type(mut self) -> Self {
        self.requires_access_token_type = true;
        self
    }
}

/// The issuers given to a [`JwtVerifier`] cannot be told apart.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IssuerError {
    /// Two have the same id.
    #[error("two issuers are called {0:?}")]
    DuplicateId(String),
    /// Two accept the same audience of the same issuer.
    #[error(
        "{first:?} and {second:?} have the same issuer and both accept audience {audience:?}, \
         so a token could not be told apart"
    )]
    SharedAudience {
        /// One's id.
        first: String,
        /// The other's id.
        second: String,
        /// What both accept.
        audience: String,
    },
}

/// A token that has passed every check.
#[derive(Debug, Clone)]
pub struct Verified {
    /// The id of the [`Issuer`] whose token it is.
    pub provider: String,
    /// The issuer's subject.
    pub sub: String,
    /// The scopes in the token, or `None` if it has no `scope` claim.
    pub scopes: Option<ScopeSet>,
    /// Every claim in the token. Only trustworthy because the signature verified.
    pub claims: Map<String, Value>,
}

/// A token was not accepted.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    /// The token is not good. Says nothing about why, on purpose.
    #[error("the token is not valid")]
    Invalid,
    /// The issuer's keys could not be fetched, so the token could not be judged.
    #[error("the token could not be checked: {0}")]
    Unavailable(String),
}

#[derive(Default)]
struct KeyState {
    keys: Option<Keys>,
    fetched: Option<Instant>,
    /// Last time a fetch was started, successful or not.
    attempted: Option<Instant>,
}

struct Provider {
    issuer: Issuer,
    state: RwLock<KeyState>,
    /// Held while fetching, so a burst of requests makes one fetch and not many.
    fetching: Mutex<()>,
}

/// Verifies the tokens of a set of [`Issuer`]s.
pub struct JwtVerifier {
    providers: BTreeMap<String, Provider>,
    source: Arc<dyn KeySource>,
    cooldown: Duration,
    max_age: Duration,
}

impl std::fmt::Debug for JwtVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtVerifier")
            .field("issuers", &self.providers.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl JwtVerifier {
    /// A verifier for `issuers`, fetching keys from `source`. An issuer with no audience does
    /// not accept tokens at all, rather than accepting any.
    pub fn new(
        issuers: impl IntoIterator<Item = Issuer>,
        source: Arc<dyn KeySource>,
    ) -> Result<Self, IssuerError> {
        let mut providers: BTreeMap<String, Provider> = BTreeMap::new();
        for issuer in issuers {
            if providers.contains_key(&issuer.id) {
                return Err(IssuerError::DuplicateId(issuer.id));
            }
            for other in providers.values().map(|p| &p.issuer) {
                if other.issuer != issuer.issuer {
                    continue;
                }
                if let Some(audience) = issuer
                    .audiences
                    .iter()
                    .find(|a| other.audiences.contains(a))
                {
                    return Err(IssuerError::SharedAudience {
                        first: other.id.clone(),
                        second: issuer.id.clone(),
                        audience: audience.clone(),
                    });
                }
            }
            providers.insert(
                issuer.id.clone(),
                Provider {
                    issuer,
                    state: RwLock::default(),
                    fetching: Mutex::new(()),
                },
            );
        }
        Ok(Self {
            providers,
            source,
            cooldown: COOLDOWN,
            max_age: MAX_AGE,
        })
    }

    /// Use another shortest time between fetches of one issuer's keys.
    pub fn with_cooldown(mut self, cooldown: Duration) -> Self {
        self.cooldown = cooldown;
        self
    }

    /// Use another age at which keys are fetched again.
    pub fn with_max_age(mut self, max_age: Duration) -> Self {
        self.max_age = max_age;
        self
    }

    /// Whose token this claims to be: the issuer with the claimed `iss` *and* an audience the
    /// token names. One identity provider can serve several [`Issuer`]s here (one for people,
    /// one for CI jobs), and their audiences tell them apart. A token that could belong to
    /// more than one is refused rather than guessed at.
    ///
    /// Both values are read before the signature is checked, so they only *choose* whose keys
    /// and rules to try, which then check them for real.
    fn provider_for(&self, token: &str) -> Option<&Provider> {
        let (iss, audiences) = unverified_routing(token)?;
        let mut candidates = self.providers.values().filter(|p| {
            p.issuer.issuer == iss && p.issuer.audiences.iter().any(|a| audiences.contains(a))
        });
        let found = candidates.next()?;
        candidates.next().is_none().then_some(found)
    }

    fn recently(&self, at: Option<Instant>) -> bool {
        at.is_some_and(|at| at.elapsed() < self.cooldown)
    }

    /// Ask the source, and remember what it says. The caller holds `fetching`.
    async fn fetch(&self, provider: &Provider) -> Result<Keys, VerifyError> {
        provider.state.write().await.attempted = Some(Instant::now());
        match self.source.fetch(&provider.issuer.issuer).await {
            Ok(keys) => {
                let mut state = provider.state.write().await;
                state.keys = Some(keys.clone());
                state.fetched = Some(Instant::now());
                Ok(keys)
            }
            Err(error) => {
                tracing::warn!(
                    provider = %provider.issuer.id, %error,
                    "could not fetch the issuer's keys"
                );
                Err(VerifyError::Unavailable(error.to_string()))
            }
        }
    }

    /// The keys held, and whether they are due to be fetched again.
    async fn held(&self, provider: &Provider) -> (Option<Keys>, bool) {
        let state = provider.state.read().await;
        let old = state.fetched.is_none_or(|at| at.elapsed() >= self.max_age);
        (state.keys.clone(), old)
    }

    /// The keys to try first.
    async fn keys(&self, provider: &Provider) -> Result<Keys, VerifyError> {
        let (held, old) = self.held(provider).await;
        let _fetching = match held {
            Some(keys) if !old => return Ok(keys),
            // Old keys still work, so don't wait for whoever is already fetching.
            Some(keys) => match provider.fetching.try_lock() {
                Ok(guard) => guard,
                Err(_) => return Ok(keys),
            },
            None => provider.fetching.lock().await,
        };

        let (held, old) = self.held(provider).await;
        if let Some(keys) = &held
            && !old
        {
            return Ok(keys.clone());
        }
        if self.recently(provider.state.read().await.attempted) {
            return held.ok_or_else(|| VerifyError::Unavailable("no keys".into()));
        }
        match (self.fetch(provider).await, held) {
            (Ok(keys), _) => Ok(keys),
            (Err(_), Some(held)) => Ok(held),
            (Err(error), None) => Err(error),
        }
    }

    /// Keys other than `tried`, which did not verify a token: the issuer may have rotated.
    async fn newer_keys(&self, provider: &Provider, tried: &Keys) -> Option<Keys> {
        let _fetching = provider.fetching.lock().await;
        let (held, attempted) = {
            let state = provider.state.read().await;
            (state.keys.clone(), state.attempted)
        };
        // Someone else fetched while we were checking: try what they got.
        if let Some(held) = held
            && !Arc::ptr_eq(&held, tried)
        {
            return Some(held);
        }
        if self.recently(attempted) {
            return None;
        }
        self.fetch(provider).await.ok()
    }

    /// Verify `token` as of now.
    pub async fn verify(&self, token: &str) -> Result<Verified, VerifyError> {
        self.verify_at(token, jiff::Timestamp::now().as_second())
            .await
    }

    /// Verify `token` as of `now`, in seconds since the epoch.
    pub async fn verify_at(&self, token: &str, now: i64) -> Result<Verified, VerifyError> {
        let provider = self.provider_for(token).ok_or(VerifyError::Invalid)?;
        self.check(provider, &provider.issuer.audiences, token, now)
            .await
    }

    /// Verify, as of now, a token whose one and only audience is what `audience_of` names for
    /// its issuer, given by id. The issuers' own [audiences](Issuer::audience) play no part.
    ///
    /// This is for a service whose audience depends on the request, such as one speaking for
    /// several hosts, each with its own. A token naming a second audience is refused: it would
    /// be good somewhere else as well.
    pub async fn verify_only_for(
        &self,
        token: &str,
        audience_of: impl Fn(&str) -> Option<String>,
    ) -> Result<Verified, VerifyError> {
        let (provider, audience) = {
            let (iss, claimed) = unverified_routing(token).ok_or(VerifyError::Invalid)?;
            let [audience] = claimed.as_slice() else {
                return Err(VerifyError::Invalid);
            };
            let mut candidates = self.providers.values().filter(|p| {
                p.issuer.issuer == iss && audience_of(&p.issuer.id).as_ref() == Some(audience)
            });
            let provider = candidates.next().ok_or(VerifyError::Invalid)?;
            if candidates.next().is_some() {
                return Err(VerifyError::Invalid);
            }
            (provider, audience.clone())
        };

        let now = jiff::Timestamp::now().as_second();
        let verified = self
            .check(provider, std::slice::from_ref(&audience), token, now)
            .await?;
        if audiences(&verified.claims) != [audience.as_str()] {
            return Err(VerifyError::Invalid);
        }
        Ok(verified)
    }

    /// Check a token against `provider`'s keys, accepting the audiences in `accepted`.
    async fn check(
        &self,
        provider: &Provider,
        accepted: &[String],
        token: &str,
        now: i64,
    ) -> Result<Verified, VerifyError> {
        let parsed: Token<Map<String, Value>, Unverified<()>, Compact> =
            token.parse().map_err(|_| VerifyError::Invalid)?;
        if !parsed.header().algorithm().is_asymmetric() {
            return Err(VerifyError::Invalid);
        }
        if provider.issuer.requires_access_token_type
            && !is_access_token_type(parsed.header().r#type())
        {
            return Err(VerifyError::Invalid);
        }

        let keys = self.keys(provider).await?;
        let verified = match keys.verify_token_any(parsed.clone()) {
            Ok(verified) => verified,
            Err(_) => {
                // Failing to look again is no reason to say anything but "invalid": the
                // token did not verify.
                let newer = self.newer_keys(provider, &keys).await;
                newer
                    .and_then(|keys| keys.verify_token_any(parsed).ok())
                    .ok_or(VerifyError::Invalid)?
            }
        };

        let claims = verified.payload().ok_or(VerifyError::Invalid)?.clone();
        let sub =
            check_claims(&claims, &provider.issuer, accepted, now).ok_or(VerifyError::Invalid)?;
        let scopes = claims.get("scope").and_then(Value::as_str).map(|scope| {
            // A scope claim we cannot read grants nothing.
            scope.parse::<ScopeSet>().unwrap_or_default()
        });

        Ok(Verified {
            provider: provider.issuer.id.clone(),
            sub,
            scopes,
            claims,
        })
    }
}

/// Whether a header's `typ` names an access token (RFC 9068 section 2.1), in any case.
fn is_access_token_type(typ: Option<&str>) -> bool {
    typ.is_some_and(|typ| {
        typ.eq_ignore_ascii_case("at+jwt") || typ.eq_ignore_ascii_case("application/at+jwt")
    })
}

/// The `aud` claim, which is a string or a list of them.
fn audiences(claims: &Map<String, Value>) -> Vec<&str> {
    match claims.get("aud") {
        Some(Value::String(aud)) => vec![aud],
        Some(Value::Array(list)) => list.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

/// Check the claims of a token whose signature is good, returning its `sub`.
fn check_claims(
    claims: &Map<String, Value>,
    issuer: &Issuer,
    accepted: &[String],
    now: i64,
) -> Option<String> {
    let text = |name| claims.get(name).and_then(Value::as_str);
    let time = |name| claims.get(name).and_then(Value::as_f64).map(|n| n as i64);

    let aud = audiences(claims);
    let names = |wanted: &String| aud.contains(&wanted.as_str());

    // Another provider may use the claim for something else, so only a known kind refuses.
    let kind = text("token_type").and_then(|kind| kind.parse::<TokenKind>().ok());
    let for_something_else = matches!(kind, Some(TokenKind::RefreshToken | TokenKind::IdToken));

    let ok = !for_something_else
        && text("iss") == Some(issuer.issuer.as_str())
        && accepted.iter().any(names)
        && !issuer.refused.iter().any(names)
        && time("exp").is_some_and(|exp| exp.saturating_add(LEEWAY) >= now)
        && time("nbf").is_none_or(|nbf| nbf <= now + LEEWAY)
        && time("iat").is_none_or(|iat| iat <= now + LEEWAY);

    text("sub")
        .filter(|sub| ok && !sub.is_empty())
        .map(str::to_owned)
}

/// The `iss` and `aud` a compact JWT claims, read **without verifying anything**. Only good for
/// choosing whose keys and rules to try.
fn unverified_routing(token: &str) -> Option<(String, Vec<String>)> {
    let payload = token.split('.').nth(1)?;
    let payload = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let claims: Map<String, Value> = serde_json::from_slice(&payload).ok()?;
    let issuer = claims.get("iss")?.as_str()?.to_owned();
    let audiences = audiences(&claims).into_iter().map(str::to_owned).collect();
    Some((issuer, audiences))
}

#[cfg(test)]
mod tests;

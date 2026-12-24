use crate::models::{OidcTokenInfo, PublisherId, RequestInfo, TrustedIssuer};
use std::{collections::BTreeMap, time::Duration};

use jaws::{Token, token::Signed};
use jiff::Timestamp;
use oath_grants::Detail;
use oath_types::ScopeSet;
use serde::Serialize;
use sha2::Digest as _;
use uuid::Uuid;

use crate::parameters::Parameters;

use oath_types::token::{OAuthClaims, TokenClaims};

/// A standing agreement that a workload may exchange its identity for a token for
/// a service.
///
/// The service is an OAuth client (a resource server), and a token minted here has
/// the client's id as its audience: that is who consumes the token, and who may
/// introspect it. A client may have many publishers, each trusting a different
/// workload, or the same workload for a different purpose, say one package from one
/// repository. Only an administrator creates them, and they are deleted with their
/// client.
///
/// An exchange names the client, and Bastion finds the publisher whose
/// [`claims`](TrustedPublisher::claims) the presented token satisfies. A token
/// that satisfies none is refused, and one that satisfies several is refused too:
/// which scopes to grant would be a guess.
#[derive(Debug, Clone, Serialize)]
pub struct TrustedPublisher {
    pub id: PublisherId,

    /// The OIDC service whose tokens this publisher trusts.
    pub issuer: TrustedIssuer,

    /// The client the minted tokens are for: their audience.
    pub client_id: String,

    /// The claims that must be found in the OIDC token for it to be this
    /// publisher's.
    pub claims: BTreeMap<String, String>,

    /// The scopes of the trusted token that will be minted. Bastion does not
    /// interpret them: they are the vocabulary of the client that consumes the
    /// token. See [`crate::db::scope`].
    pub scopes: ScopeSet,

    /// The grants of the trusted token that will be minted, in the form they take in it. They
    /// were checked against the client's schema when they were set. Empty if there are none.
    pub grants: Vec<Detail>,

    /// The lifetime of the trusted token
    /// that will be minted.
    pub lifetime: Duration,

    pub created_at: Timestamp,
}

impl TrustedPublisher {
    /// Whether `other` is the same publisher of the same client: it has the same issuer and
    /// claims, and so would match the same tokens. Its id and settings may differ.
    pub fn is_same_publisher(&self, other: &Self) -> bool {
        self.client_id == other.client_id
            && self.issuer == other.issuer
            && self.claims == other.claims
    }

    /// The publisher in `stored` which keeps this one from being stored: another which is
    /// [the same](Self::is_same_publisher). `stored` is what its client has now.
    ///
    /// A change which leaves the issuer and claims as they are is never kept out, so that the
    /// settings of a publisher which already has a double can still be changed.
    pub fn conflict_in(&self, stored: Vec<Self>) -> Option<Self> {
        let identity_unchanged = stored
            .iter()
            .any(|existing| existing.id == self.id && existing.is_same_publisher(self));
        if identity_unchanged {
            return None;
        }
        stored
            .into_iter()
            .find(|existing| existing.id != self.id && existing.is_same_publisher(self))
    }

    /// What puts the publisher over `ceiling`, in words for a person, or `None` if it is within.
    pub fn over_ceiling(&self, ceiling: &bastion_api::PublisherCeiling) -> Option<String> {
        ceiling.violation(
            &self.issuer,
            &self.claims,
            &self.scopes,
            self.lifetime.as_secs(),
        )
    }

    /// The `sub` of the tokens minted for this publisher.
    ///
    /// It names the publisher and no account, so it is never mistaken for a
    /// person's token (whose `sub` is an account id).
    pub fn subject(&self) -> String {
        format!("workload:{}:{}", self.issuer, self.id)
    }

    /// The id of the publisher a minted token's `sub` names, if it names one.
    pub fn id_from_subject(subject: &str) -> Option<PublisherId> {
        let (issuer, id) = subject.strip_prefix("workload:")?.split_once(':')?;
        issuer.parse::<TrustedIssuer>().ok()?;
        id.parse().ok()
    }
}

/// Database record for a trusted token.
#[derive(Debug, Clone)]
pub struct TrustedToken {
    pub id: Uuid,

    /// The publisher that issued the token.
    pub publisher: PublisherId,

    /// The external token identifier presented.
    pub jti: String,

    /// The issued at timestamp of the token.
    pub issued_at: Timestamp,

    /// When this record expires
    pub expires_at: Timestamp,

    /// Info about the contents of the token minted.
    pub minted: Option<TokenClaims<OAuthClaims>>,

    /// Info about the OIDC claims presented.
    pub presented: OidcTokenInfo,

    /// Info about the request that generated this token.
    pub request: RequestInfo,
}

impl TrustedToken {
    pub fn new(
        publisher: &TrustedPublisher,
        oidc: OidcTokenInfo,
        request: RequestInfo,
        now: Timestamp,
    ) -> Self {
        TrustedToken {
            id: Uuid::new_v4(),
            publisher: publisher.id,
            jti: oidc.jti.clone(),
            issued_at: now,
            expires_at: oidc.expires_at.max(now + publisher.lifetime),
            minted: None,
            presented: oidc,
            request,
        }
    }

    pub fn with_mint(self, minted: TokenClaims<OAuthClaims>) -> Self {
        Self {
            minted: Some(minted),
            ..self
        }
    }
}

/// What is kept of a presented OIDC token. `None` if it lacks a usable `jti`, `exp` or `sub`.
pub fn oidc_token_info<A>(token: &Token<Parameters, Signed<(), A>>) -> Option<OidcTokenInfo>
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

/// Test fixtures for trusted publishing.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// A publisher for `client_id` that requires repository `me/repo`.
    pub(crate) fn publisher(client_id: &str) -> TrustedPublisher {
        TrustedPublisher {
            id: PublisherId::generate(),
            issuer: TrustedIssuer::GITHUB,
            client_id: client_id.into(),
            claims: [("repository".to_string(), "me/repo".to_string())].into(),
            scopes: "publish read".parse().unwrap(),
            grants: Vec::new(),
            lifetime: Duration::from_secs(600),
            created_at: Timestamp::now(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::testing::publisher;
    use super::*;
    use crate::lifetime::MAX_TOKEN_LIFETIME;

    use oath_types::token::TokenProperties;

    fn oidc(jti: &str, expires_at: Timestamp) -> OidcTokenInfo {
        OidcTokenInfo {
            jti: jti.into(),
            subject: "repo:me/repo".into(),
            expires_at,
            token: "sha256".into(),
        }
    }

    #[test]
    fn minted_claims_are_timed_and_tagged() {
        let now = Timestamp::now();
        let claims = TokenClaims::new_at(
            now,
            OAuthClaims::access_token(
                "workload:github:1".into(),
                "pkg".into(),
                Some("publish".parse().unwrap()),
            ),
            &TokenProperties::new("https://bastion.example".into(), MAX_TOKEN_LIFETIME)
                .with_ttl(Duration::from_secs(600))
                .with_nbf(Some(Duration::ZERO)),
        );

        assert_eq!(claims.sub, "workload:github:1");
        assert_eq!(claims.aud, "pkg");
        assert_eq!(claims.iss, "https://bastion.example");
        assert_eq!(claims.account_id(), None, "a workload is not an account");
        assert_eq!(claims.scope, Some("publish".parse().unwrap()));
        assert_eq!(claims.iat, now);
        assert_eq!(claims.nbf, Some(now));
        assert_eq!(claims.exp, now + Duration::from_secs(600));
        assert!(claims.is_access_token());
    }

    #[test]
    fn every_minted_token_gets_its_own_id() {
        let new = || OAuthClaims::access_token("s".into(), "i".into(), None);
        assert_ne!(new().jti, new().jti);
    }

    #[test]
    fn minted_claims_serialize_with_numeric_dates() {
        let claims = TokenClaims::new_at(
            Timestamp::from_second(1_700_000_000).unwrap(),
            OAuthClaims::access_token("s".into(), "a".into(), Some("x".parse().unwrap())),
            &TokenProperties::new("i".into(), MAX_TOKEN_LIFETIME)
                .with_ttl(Duration::from_secs(60))
                .with_nbf(Some(Duration::from_secs(30))),
        );
        let json = serde_json::to_value(&claims).unwrap();

        assert_eq!(json["iat"], 1_700_000_000);
        assert_eq!(json["nbf"], 1_700_000_030);
        assert_eq!(json["exp"], 1_700_000_060);
        assert_eq!(json["scope"], "x");
        assert!(json.get("email").is_none(), "no subject email to carry");
        let back: TokenClaims<OAuthClaims> = serde_json::from_value(json).unwrap();
        assert_eq!(back.exp, claims.exp);
        assert_eq!(back.jti, claims.jti);
    }

    #[test]
    fn a_new_record_is_unminted_and_copies_the_presented_jti() {
        let publisher = publisher("pkg");
        let now = Timestamp::now();
        let record = TrustedToken::new(
            &publisher,
            oidc("external-jti", now),
            RequestInfo::default(),
            now,
        );

        assert_eq!(record.publisher, publisher.id);
        assert_eq!(record.jti, "external-jti");
        assert_eq!(record.presented.jti, "external-jti");
        assert_eq!(record.issued_at, now);
        assert!(record.minted.is_none());
    }

    #[test]
    fn a_record_is_kept_until_both_tokens_would_have_expired() {
        let publisher = publisher("pkg");
        let now = Timestamp::now();
        let new = |expires_at| {
            TrustedToken::new(
                &publisher,
                oidc("j", expires_at),
                RequestInfo::default(),
                now,
            )
        };

        // The minted token outlives the presented one: keep to the minted expiry.
        let soon = new(now + Duration::from_secs(60));
        assert_eq!(soon.expires_at, now + publisher.lifetime);

        // The presented token outlives the minted one: it must stay unusable
        // (recorded as used) until it expires, or it could be replayed.
        let later = new(now + publisher.lifetime + Duration::from_secs(3600));
        assert_eq!(
            later.expires_at,
            now + publisher.lifetime + Duration::from_secs(3600)
        );
    }

    #[test]
    fn a_publisher_is_named_by_its_subject() {
        let publisher = publisher("pkg");
        let subject = publisher.subject();

        assert_eq!(subject, format!("workload:github:{}", publisher.id));
        assert_eq!(
            TrustedPublisher::id_from_subject(&subject),
            Some(publisher.id)
        );
    }

    #[test]
    fn only_a_publishers_subject_names_a_publisher() {
        let id = Uuid::now_v7();
        for subject in [
            "".to_string(),
            id.to_string(),
            format!("workload:{id}"),
            format!("workload:Git Hub:{id}"),
            format!("workload::{id}"),
            format!("Workload:github:{id}"),
            "workload:github:not-a-uuid".to_string(),
            "workload:github:1".to_string(),
        ] {
            assert_eq!(
                TrustedPublisher::id_from_subject(&subject),
                None,
                "{subject:?}"
            );
        }
    }

    #[test]
    fn minting_attaches_the_claims() {
        let publisher = publisher("pkg");
        let now = Timestamp::now();
        let record = TrustedToken::new(&publisher, oidc("j", now), RequestInfo::default(), now);
        let claims = TokenClaims::new(
            OAuthClaims::access_token("s".into(), "a".into(), None),
            &TokenProperties::new("i".into(), MAX_TOKEN_LIFETIME).with_ttl(Duration::from_secs(60)),
        );
        let jti = claims.jti;

        let minted = record.clone().with_mint(claims);
        assert_eq!(minted.minted.unwrap().jti, jti);
        assert_eq!(minted.id, record.id, "it is the same record");
        assert_eq!(minted.jti, record.jti);
    }
}

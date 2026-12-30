//! Real signed tokens, against keys the test controls.

use std::sync::{
    LazyLock, Mutex as StdMutex,
    atomic::{AtomicUsize, Ordering},
};

use async_trait::async_trait;
use oath_testing::jwt::KeySet;
use serde_json::json;

use super::*;
use crate::keys::{HttpKeySource, KeySourceError};

const ISS: &str = "https://idp.example.com";
const AUD: &str = "my-service";

/// Generating an RSA key is slow, so the keys are made once and shared.
static KEY: LazyLock<KeySet> = LazyLock::new(KeySet::generate);
static OTHER: LazyLock<KeySet> = LazyLock::new(KeySet::generate);

/// An issuer which counts how often it is asked.
struct Mock {
    keys: StdMutex<Keys>,
    fetches: AtomicUsize,
    down: StdMutex<bool>,
}

impl Mock {
    fn new() -> Arc<Self> {
        Arc::new(Mock {
            keys: StdMutex::new(Arc::new(KEY.jwks())),
            fetches: AtomicUsize::new(0),
            down: StdMutex::new(false),
        })
    }

    fn rotate_to(&self, keys: &KeySet) {
        *self.keys.lock().unwrap() = Arc::new(keys.jwks());
    }

    fn set_down(&self, down: bool) {
        *self.down.lock().unwrap() = down;
    }

    fn fetches(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl KeySource for Mock {
    async fn fetch(&self, issuer: &str) -> Result<Keys, KeySourceError> {
        assert_eq!(issuer, ISS, "only configured issuers' keys are fetched");
        self.fetches.fetch_add(1, Ordering::SeqCst);
        if *self.down.lock().unwrap() {
            return Err(KeySourceError("issuer is down".into()));
        }
        Ok(self.keys.lock().unwrap().clone())
    }
}

fn issuer() -> Issuer {
    Issuer::new("idp", ISS).audience(AUD)
}

fn verifier(source: Arc<Mock>) -> JwtVerifier {
    JwtVerifier::new([issuer()], source).unwrap()
}

fn now() -> i64 {
    jiff::Timestamp::now().as_second()
}

fn claims() -> Value {
    json!({ "iss": ISS, "aud": AUD, "sub": "someone", "iat": now(), "exp": now() + 3600 })
}

fn with(extra: Value) -> Value {
    let mut claims = claims();
    for (name, value) in extra.as_object().unwrap() {
        claims[name] = value.clone();
    }
    claims
}

fn invalid(result: Result<Verified, VerifyError>) -> bool {
    matches!(result, Err(VerifyError::Invalid))
}

#[tokio::test]
async fn a_good_token_is_verified() {
    let verifier = verifier(Mock::new());
    let token = KEY.sign(with(json!({ "scope": "a b", "aud": ["else", AUD] })));

    let verified = verifier.verify(&token).await.unwrap();

    assert_eq!(verified.provider, "idp");
    assert_eq!(verified.sub, "someone");
    assert_eq!(verified.scopes.unwrap().to_string(), "a b");
    assert_eq!(verified.claims["iss"], ISS);
    let token = KEY.sign(claims());
    assert!(verifier.verify(&token).await.unwrap().scopes.is_none());
}

#[tokio::test]
async fn bad_claims_are_refused() {
    let verifier = verifier(Mock::new());

    for bad in [
        json!({ "iss": "https://elsewhere" }),
        json!({ "aud": "another-service" }),
        json!({ "aud": 7 }),
        json!({ "exp": now() - 120 }),
        json!({ "exp": null }),
        json!({ "nbf": now() + 120 }),
        json!({ "iat": now() + 120 }),
        json!({ "sub": "" }),
        json!({ "sub": 7 }),
    ] {
        let token = KEY.sign(with(bad.clone()));
        assert!(invalid(verifier.verify(&token).await), "{bad}");
    }
    assert!(invalid(verifier.verify("not.a.token").await));
    assert!(invalid(verifier.verify("").await));
}

#[tokio::test]
async fn a_refresh_token_is_not_an_access_token() {
    let verifier = verifier(Mock::new());
    let kind = |kind: TokenKind| KEY.sign(with(json!({ "token_type": kind })));

    for bad in [TokenKind::RefreshToken, TokenKind::IdToken] {
        assert!(invalid(verifier.verify(&kind(bad)).await));
    }
    let access = kind(TokenKind::AccessToken);
    assert!(verifier.verify(&access).await.is_ok());
    let unrelated = KEY.sign(with(json!({ "token_type": "Bearer" })));
    assert!(verifier.verify(&unrelated).await.is_ok());
}

#[tokio::test]
async fn an_issuer_can_require_the_access_token_type() {
    let source = Mock::new();
    let default = verifier(source.clone());
    let requiring = JwtVerifier::new([issuer().requiring_access_token_type()], source).unwrap();
    let signed = |typ: Option<&str>| KEY.sign_with_type(claims(), typ);

    // By default, the header's type is not checked.
    for typ in [Some("JWT"), None] {
        assert!(default.verify(&signed(typ)).await.is_ok(), "{typ:?}");
    }
    for typ in [
        "at+jwt",
        "application/at+jwt",
        "AT+JWT",
        "Application/At+JWT",
    ] {
        assert!(default.verify(&signed(Some(typ))).await.is_ok(), "{typ}");
    }

    // Required, only an access token's type will do.
    for typ in [Some("JWT"), None] {
        assert!(invalid(requiring.verify(&signed(typ)).await), "{typ:?}");
    }
    for typ in [
        "at+jwt",
        "application/at+jwt",
        "AT+JWT",
        "Application/At+JWT",
    ] {
        assert!(requiring.verify(&signed(Some(typ))).await.is_ok(), "{typ}");
    }
}

#[tokio::test]
async fn a_token_also_good_elsewhere_can_be_refused() {
    let verifier = JwtVerifier::new([issuer().refusing("other")], Mock::new()).unwrap();

    let token = KEY.sign(with(json!({ "aud": [AUD, "other"] })));

    assert!(invalid(verifier.verify(&token).await));
}

#[tokio::test]
async fn forged_unsigned_and_symmetric_tokens_are_refused() {
    let verifier = verifier(Mock::new());
    let good = KEY.sign(claims());
    let mut parts = good.split('.');
    let (header, _, signature) = (
        parts.next().unwrap(),
        parts.next().unwrap(),
        parts.next().unwrap(),
    );
    let encode = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let payload = encode(with(json!({ "sub": "someone-else" })));

    for bad in [
        format!("{header}.{payload}.{signature}"),
        format!("{}.{payload}.", encode(json!({ "alg": "none" }))),
        format!(
            "{}.{payload}.{signature}",
            encode(json!({ "alg": "HS256" }))
        ),
        OTHER.sign(claims()),
    ] {
        assert!(invalid(verifier.verify(&bad).await), "{bad}");
    }
}

#[tokio::test]
async fn an_unknown_issuer_is_refused_without_fetching() {
    let source = Mock::new();
    let verifier = verifier(source.clone());

    let token = KEY.sign(with(json!({ "iss": "https://elsewhere" })));

    assert!(invalid(verifier.verify(&token).await));
    assert_eq!(source.fetches(), 0);
}

#[tokio::test]
async fn an_issuer_without_an_audience_accepts_nothing() {
    let verifier = JwtVerifier::new([Issuer::new("idp", ISS)], Mock::new()).unwrap();

    assert!(invalid(verifier.verify(&KEY.sign(claims())).await));
}

#[tokio::test]
async fn audiences_tell_one_identity_providers_issuers_apart() {
    let issuers = [issuer(), Issuer::new("ci", ISS).audience("my-ci")];
    let verifier = JwtVerifier::new(issuers, Mock::new()).unwrap();
    let who = async |aud: Value| {
        let token = KEY.sign(with(json!({ "aud": aud })));
        verifier.verify(&token).await.map(|v| v.provider)
    };

    assert_eq!(who(json!(AUD)).await.unwrap(), "idp");
    assert_eq!(who(json!("my-ci")).await.unwrap(), "ci");
    assert!(who(json!([AUD, "my-ci"])).await.is_err(), "not guessed at");

    let shared = [issuer(), Issuer::new("ci", ISS).audience(AUD)];
    assert!(matches!(
        JwtVerifier::new(shared, Mock::new()),
        Err(IssuerError::SharedAudience { .. })
    ));
    assert_eq!(
        JwtVerifier::new([issuer(), issuer()], Mock::new()).err(),
        Some(IssuerError::DuplicateId("idp".into()))
    );
}

#[tokio::test]
async fn an_audience_can_be_chosen_for_each_request() {
    let verifier = JwtVerifier::new([Issuer::new("idp", ISS)], Mock::new()).unwrap();
    let wanted = |id: &str| (id == "idp").then(|| "host-1".to_owned());
    let check = async |aud: Value| {
        let token = KEY.sign(with(json!({ "aud": aud })));
        verifier.verify_only_for(&token, wanted).await
    };

    assert_eq!(check(json!("host-1")).await.unwrap().sub, "someone");
    assert_eq!(check(json!(["host-1"])).await.unwrap().provider, "idp");
    assert!(invalid(check(json!("host-2")).await));
    assert!(invalid(check(json!(["host-1", "host-2"])).await));
    // The issuer accepts nothing otherwise.
    let token = KEY.sign(with(json!({ "aud": "host-1" })));
    assert!(invalid(verifier.verify(&token).await));
}

#[tokio::test]
async fn a_rotated_key_is_picked_up() {
    let source = Mock::new();
    let verifier = verifier(source.clone()).with_cooldown(Duration::ZERO);
    verifier.verify(&KEY.sign(claims())).await.unwrap();

    source.rotate_to(&OTHER);

    verifier.verify(&OTHER.sign(claims())).await.unwrap();
    assert_eq!(source.fetches(), 2);
}

#[tokio::test]
async fn unknown_keys_cannot_make_us_hammer_the_issuer() {
    let source = Mock::new();
    let verifier = verifier(source.clone());

    for _ in 0..5 {
        assert!(invalid(verifier.verify(&OTHER.sign(claims())).await));
    }

    assert_eq!(source.fetches(), 1);
}

#[tokio::test]
async fn an_unreachable_issuer_is_unavailable_and_not_asked_again_at_once() {
    let source = Mock::new();
    source.set_down(true);
    let verifier = verifier(source.clone());

    for _ in 0..3 {
        let result = verifier.verify(&KEY.sign(claims())).await;
        assert!(matches!(result, Err(VerifyError::Unavailable(_))));
    }

    assert_eq!(source.fetches(), 1);
}

#[tokio::test]
async fn old_keys_are_fetched_again_so_withdrawn_ones_stop_working() {
    let source = Mock::new();
    let verifier = verifier(source.clone())
        .with_cooldown(Duration::ZERO)
        .with_max_age(Duration::ZERO);
    verifier.verify(&KEY.sign(claims())).await.unwrap();

    // While the issuer can't be reached, what is held still works.
    source.set_down(true);
    verifier.verify(&KEY.sign(claims())).await.unwrap();

    source.set_down(false);
    source.rotate_to(&OTHER);
    assert!(invalid(verifier.verify(&KEY.sign(claims())).await));
}

#[tokio::test]
async fn keys_are_found_over_http_by_discovery() {
    use axum::{Json, Router, routing::get};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let iss = format!("http://{}", listener.local_addr().unwrap());
    let discovery = json!({ "issuer": iss, "jwks_uri": format!("{iss}/jwks") });
    let jwks = serde_json::to_value(KEY.jwks()).unwrap();
    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(async move || Json(discovery)),
        )
        .route("/jwks", get(async move || Json(jwks)));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let issuers = [Issuer::new("idp", &iss).audience(AUD)];
    let verifier = JwtVerifier::new(issuers, Arc::new(HttpKeySource::new())).unwrap();

    let token = KEY.sign(with(json!({ "iss": iss })));
    assert_eq!(verifier.verify(&token).await.unwrap().sub, "someone");
}

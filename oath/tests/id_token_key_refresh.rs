//! A provider rotates its signing keys while a service is running.
//!
//! The provider's key set is fetched when the endpoint is built. A later ID token signed with a
//! key that set does not hold must make the service fetch the set again, once, and then check
//! the token from the start.

#![cfg(feature = "server")]

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::extract::State;
use axum::routing::get;
use http::{StatusCode, header};
use jaws::key::JWKSetVerifyErrorKind;
use oath::identity::OIDCTokenError;
use oath::provider::OAuthProviderConfig;
use oath::server::{Provider, ProviderId};
use oath_testing::jwt::KeySet;
use serde_json::json;
use tokio::net::TcpListener;
use uuid::Uuid;

const CLIENT: &str = "the-client";

/// A provider's `jwks_uri`. Its response can be changed while a test runs, and it counts the
/// requests it gets.
#[derive(Debug)]
struct Jwks {
    hits: AtomicUsize,
    response: Mutex<(StatusCode, String)>,
}

type JwksResponse = (StatusCode, [(header::HeaderName, &'static str); 1], String);

async fn jwks_handler(State(jwks): State<std::sync::Arc<Jwks>>) -> JwksResponse {
    jwks.hits.fetch_add(1, Ordering::SeqCst);
    let (status, body) = jwks.response.lock().unwrap().clone();
    (status, [(header::CONTENT_TYPE, "application/json")], body)
}

impl Jwks {
    /// Serve `keys` at a new local URL, and return the URL with a handle for the test.
    async fn serve(keys: &KeySet) -> (std::sync::Arc<Self>, String) {
        let jwks = std::sync::Arc::new(Self {
            hits: AtomicUsize::new(0),
            response: Mutex::new((StatusCode::OK, body_of(keys))),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/jwks.json", listener.local_addr().unwrap());
        let router = Router::new()
            .route("/jwks.json", get(jwks_handler))
            .with_state(jwks.clone());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (jwks, url)
    }

    fn publish(&self, keys: &KeySet) {
        *self.response.lock().unwrap() = (StatusCode::OK, body_of(keys));
    }

    fn respond(&self, status: StatusCode, body: &str) {
        *self.response.lock().unwrap() = (status, body.to_owned());
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

fn body_of(keys: &KeySet) -> String {
    serde_json::to_string(&keys.jwks()).unwrap()
}

/// A provider with explicit endpoints, whose keys come from `jwks_uri`, as in an operator's
/// configuration.
async fn provider_with_keys_from(jwks_uri: &str) -> Provider {
    let config: OAuthProviderConfig = serde_json::from_value(json!({
        "provider_name": "test",
        "client_id": CLIENT,
        "endpoints": {
            "auth_uri": "https://provider.example.com/authorize",
            "token_uri": "https://provider.example.com/token",
            "jwks_uri": jwks_uri,
        },
    }))
    .unwrap();
    let endpoint = config.provider("/auth/callback").await.unwrap();
    Provider::new(ProviderId::default(), endpoint)
}

fn id_token(keys: &KeySet) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    keys.sign(json!({
        "iss": "https://provider.example.com",
        "sub": "user-1",
        "aud": CLIENT,
        "iat": now,
        "exp": now + 3600,
    }))
}

/// Check an ID token the way the sign-in path does.
async fn check(
    provider: &Provider,
    token: &str,
) -> Result<oath_types::token::TokenClaims<oath_types::token::IdentityClaims>, OIDCTokenError> {
    provider
        .validate_id_token(token, None, Duration::from_mins(1))
        .await
}

fn is_unknown_key(error: &OIDCTokenError) -> bool {
    matches!(
        error,
        OIDCTokenError::VerificationError {
            source: JWKSetVerifyErrorKind::MissingKey(_) | JWKSetVerifyErrorKind::NoKeyIdentified,
        }
    )
}

#[tokio::test]
async fn token_signed_with_a_rotated_key_validates_after_one_refetch() {
    let startup = KeySet::keys();
    let rotated = KeySet::generate();
    let (jwks, url) = Jwks::serve(startup).await;
    let provider = provider_with_keys_from(&url).await;
    let fetched_at_startup = jwks.hits();

    jwks.publish(&rotated);

    let token = id_token(&rotated);
    check(&provider, &token)
        .await
        .expect("a token signed with the rotated key should validate");
    assert_eq!(jwks.hits() - fetched_at_startup, 1, "one refetch");

    // The rotated key is held now, so a second token needs no fetch.
    check(&provider, &id_token(&rotated))
        .await
        .expect("the rotated key is now held");
    assert_eq!(jwks.hits() - fetched_at_startup, 1, "no further fetch");
}

#[tokio::test]
async fn made_up_key_ids_make_one_fetch_within_the_cooldown() {
    let (jwks, url) = Jwks::serve(KeySet::keys()).await;
    let provider = provider_with_keys_from(&url).await;
    let fetched_at_startup = jwks.hits();

    // Each token names a key ID that does not exist in the provider's set.
    let forger = KeySet::generate().to_pem();
    for _ in 0..20 {
        let forged = KeySet::from_pem(&forger, Uuid::now_v7());
        let error = check(&provider, &id_token(&forged))
            .await
            .expect_err("an unknown key must not validate");
        assert!(is_unknown_key(&error), "unexpected error: {error:?}");
    }

    assert_eq!(
        jwks.hits() - fetched_at_startup,
        1,
        "twenty tokens with made-up key IDs should cause one refetch"
    );
}

#[tokio::test]
async fn failed_refetch_keeps_the_keys_it_had() {
    let startup = KeySet::keys();
    let rotated = KeySet::generate();

    // A refetch that fails, returns nothing usable, or returns an empty set.
    let bad_responses = [
        (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        (StatusCode::OK, "{not json"),
        (StatusCode::OK, r#"{"keys":[]}"#),
    ];

    for (status, body) in bad_responses {
        let (jwks, url) = Jwks::serve(startup).await;
        let provider = provider_with_keys_from(&url).await;
        let fetched_at_startup = jwks.hits();

        jwks.respond(status, body);

        let error = check(&provider, &id_token(&rotated))
            .await
            .expect_err("the rotated key is not known");
        assert!(is_unknown_key(&error), "unexpected error: {error:?}");
        assert_eq!(jwks.hits() - fetched_at_startup, 1, "one attempt");

        check(&provider, &id_token(startup))
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "after a {status} refetch ({body}), the old key must still validate: {error:?}"
                )
            });
    }
}

#[tokio::test]
async fn bad_signature_under_a_known_key_id_is_not_refetched() {
    let startup = KeySet::keys();
    let (jwks, url) = Jwks::serve(startup).await;
    let provider = provider_with_keys_from(&url).await;
    let fetched_at_startup = jwks.hits();

    // Signed by a different key, but claiming the startup key's ID.
    let other = KeySet::generate();
    let forged = KeySet::from_pem(&other.to_pem(), startup.kid());
    let error = check(&provider, &id_token(&forged))
        .await
        .expect_err("a bad signature must not validate");
    assert!(
        matches!(
            error,
            OIDCTokenError::VerificationError {
                source: JWKSetVerifyErrorKind::Verify(_),
            }
        ),
        "unexpected error: {error:?}"
    );
    assert_eq!(jwks.hits() - fetched_at_startup, 0, "no refetch");
}

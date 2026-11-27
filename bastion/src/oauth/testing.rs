//! Test fixtures for trusted publishing: a stand-in for the external OIDC
//! issuer (GitHub), and a way to read what the server logs.

use std::cell::RefCell;
use std::io;
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use jaws::key::{JwkSet, PublicWebKey};
use jiff::Timestamp;
use tracing_subscriber::fmt::MakeWriter;
use uuid::Uuid;

use crate::config::{Config, TrustedIssuerConfig};
use crate::db::Database;
use crate::models::{TrustedIssuer, TrustedPublisher, WebKeySet};

/// Trust this issuer: add it to the configuration, and store its keys.
pub async fn trust_keys(config: &mut Config, db: &Database, keys: JwkSet<PublicWebKey>) {
    let claims = serde_json::from_value(serde_json::json!({})).expect("no expected claims");
    config.trusted.issuers.insert(
        TrustedIssuer::GitHub,
        TrustedIssuerConfig {
            claims,
            jwks_uri: Some("https://issuer.example/jwks".into()),
            ..Default::default()
        },
    );
    db.web_keys()
        .insert(WebKeySet {
            issuer: TrustedIssuer::GitHub.to_string(),
            uri: "https://issuer.example/jwks".parse().unwrap(),
            keys: Arc::new(keys),
            fetched_at: Timestamp::now(),
        })
        .await
        .expect("store issuer keys");
}

/// A publisher for `client_id` that requires repository `me/repo`.
pub fn publisher(client_id: &str) -> TrustedPublisher {
    TrustedPublisher {
        id: Uuid::now_v7(),
        issuer: TrustedIssuer::GitHub,
        client_id: client_id.into(),
        claims: [("repository".to_string(), "me/repo".to_string())].into(),
        scopes: "publish read".parse().unwrap(),
        lifetime: Duration::from_secs(600),
        created_at: Timestamp::now(),
    }
}

/// What was logged on this thread while the guard from [`capture_logs`] is alive.
#[derive(Clone, Default)]
pub struct Logs(Arc<Mutex<Vec<u8>>>);

impl Logs {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

thread_local! {
    /// Where this thread's log output goes, while a test is capturing it.
    static CAPTURE: RefCell<Option<Logs>> = const { RefCell::new(None) };
}

/// Writes each event to the capturing test on the current thread, if there is
/// one, and discards it otherwise.
#[derive(Clone, Copy)]
struct Router;

impl io::Write for Router {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        CAPTURE.with(|capture| {
            if let Some(logs) = &*capture.borrow() {
                logs.0.lock().unwrap().extend_from_slice(buf);
            }
        });
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl MakeWriter<'_> for Router {
    type Writer = Router;

    fn make_writer(&self) -> Self::Writer {
        *self
    }
}

/// Ends the capture when dropped.
pub struct CaptureGuard;

impl Drop for CaptureGuard {
    fn drop(&mut self) {
        CAPTURE.with(|capture| *capture.borrow_mut() = None);
    }
}

/// Record what is logged on this thread until the guard is dropped. Only
/// meaningful in a single-threaded `#[tokio::test]`, where the code under test
/// runs on the test's own thread.
///
/// One global subscriber serves every test, and output is routed to the test
/// capturing on the thread that logged it. Per-test subscribers do not work
/// here: `tracing` caches whether each log call site is enabled, and tests
/// running in parallel race over that cache, so some capture nothing.
pub fn capture_logs() -> (Logs, CaptureGuard) {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_writer(Router)
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        // Fails only if something else already installed one; capture then
        // simply sees nothing and the tests that depend on it will say so.
        let _ = tracing::subscriber::set_global_default(subscriber);
    });

    let logs = Logs::default();
    CAPTURE.with(|capture| *capture.borrow_mut() = Some(logs.clone()));
    (logs, CaptureGuard)
}

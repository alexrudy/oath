//! Audit entries from other services, sent with `bastion_api`'s client to the server's own
//! router: see `reference/AUDIT.md`.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::FromRef as _;
use bastion_api::client::audit::{Outbox, deliver};
use bastion_api::client::{Error, PeopleClient};
use bastion_api::{AuditActor, AuditEntry, AuditResult, AuditVia, MAX_AUDIT_ENTRIES};
use http::{StatusCode, header};
use oath_types::grant::ClientCredentials;
use serde_json::{Value, json};
use tokio::sync::Notify;
use tower::ServiceExt as _;
use uuid::Uuid;

use crate::clients::ClientRegistry;
use crate::models::AuditEvent;
use crate::oauth::api::audit::ENTRIES_PER_WINDOW;

use super::support::TestApp;

const PASSWORD: &str = "pw-12345678";
const APPEND: &str = "bastion:admin:audit:append";

/// Register the confidential client `id`, with these capabilities.
async fn register(app: &TestApp, id: &str, capabilities: &str) -> PeopleClient<Router> {
    let registry = ClientRegistry::from_ref(&app.state);
    let secret = registry
        .register_client(id, &format!("{id}.example.com"), id, true)
        .await
        .unwrap()
        .expect("a secret");
    registry
        .set_capabilities(id, &capabilities.parse().unwrap())
        .await
        .unwrap();
    PeopleClient::new(
        app.router.clone(),
        "http://localhost".parse().unwrap(),
        id,
        secret.as_ref().to_owned().into(),
    )
}

fn entry(actor: AuditActor, target: &str) -> AuditEntry {
    AuditEntry::new(actor, AuditVia::Session, "host.edit", target)
}

fn someone() -> AuditActor {
    AuditActor::Name("someone".into())
}

async fn log(app: &TestApp) -> Vec<AuditEvent> {
    app.state.db.audit().recent(5000).await.unwrap()
}

fn status(error: Error) -> StatusCode {
    error.status().expect("an answer")
}

#[tokio::test]
async fn an_entry_says_who_acted_and_which_service_said_so() {
    let app = TestApp::spawn().await;
    app.seed_account("admin@example.com", PASSWORD, true).await;
    let user = app.seed_account("user@example.com", PASSWORD, false).await;
    let service = register(&app, "hosts", APPEND).await;
    let gone = Uuid::now_v7().to_string();

    let sent = [
        entry(AuditActor::Subject(user.id.to_string()), "web-1")
            .with_detail("moved")
            .with_change(Some(json!({"port": 1})), Some(json!({"port": 2}))),
        entry(AuditActor::Subject(gone.clone()), "web-2"),
        entry(AuditActor::Name("admin@example.com".into()), "web-3"),
    ];
    let results = service.record_audit(&sent).await.unwrap();
    assert_eq!(results, [const { AuditResult::Recorded }; 3]);

    let log = log(&app).await;
    let by = |target: &str| log.iter().find(|event| event.target == target).unwrap();
    let event = by("web-1");
    assert_eq!(event.actor, "user@example.com");
    assert_eq!(event.actor_account, Some(user.id.uuid()));
    assert!(!event.actor_claimed);
    assert_eq!(event.client_id.as_deref(), Some("hosts"));
    assert_eq!(event.at.as_millisecond(), sent[0].at.as_millisecond());
    assert!(event.received_at.is_some());
    assert_eq!(event.via.as_deref(), Some("session"));
    assert_eq!(event.before.as_deref(), Some(r#"{"port":1}"#));
    assert_eq!(event.after.as_deref(), Some(r#"{"port":2}"#));
    assert_eq!(by("web-2").actor, gone, "an account which is gone");

    // Words are never taken for someone Bastion identified.
    let claimed = by("web-3");
    assert_eq!(claimed.actor_account, None);
    assert!(claimed.actor_claimed);

    app.login("admin@example.com", PASSWORD).await;
    let page = app.server.get("/audit").await.text();
    assert!(page.contains("user@example.com"), "{page}");
    assert!(page.contains("<code>hosts</code>"), "{page}");
    assert_eq!(page.matches("as the service put it").count(), 1, "{page}");
}

#[tokio::test]
async fn sending_again_records_once() {
    let app = TestApp::spawn().await;
    let service = register(&app, "hosts", APPEND).await;
    let other = register(&app, "other", APPEND).await;
    let first = entry(someone(), "web-1");

    // Twice in one request, and then again with another.
    let twice = [first.clone(), first.clone()];
    service.record_audit(&twice).await.unwrap();
    let again = [first.clone(), entry(someone(), "web-2")];
    let results = service.record_audit(&again).await.unwrap();
    assert_eq!(results, [const { AuditResult::Recorded }; 2]);
    assert_eq!(log(&app).await.len(), 2);

    other.record_audit(&[first]).await.unwrap();
    assert_eq!(log(&app).await.len(), 3, "ids are each client's own");
}

#[tokio::test]
async fn only_a_client_with_the_capability_writes_and_only_as_itself() {
    let app = TestApp::spawn().await;
    let plain = register(&app, "plain", "").await;
    let device = register(&app, "device", "bastion:admin:device").await;
    let service = register(&app, "hosts", APPEND).await;
    let entries = [entry(someone(), "web-1")];

    for client in [&plain, &device] {
        let error = client.record_audit(&entries).await.unwrap_err();
        assert_eq!(status(error), StatusCode::FORBIDDEN);
    }
    let wrong = PeopleClient::new(
        app.router.clone(),
        "http://localhost".parse().unwrap(),
        "hosts",
        "not-the-secret".to_owned().into(),
    );
    let error = wrong.record_audit(&entries).await.unwrap_err();
    assert_eq!(status(error), StatusCode::UNAUTHORIZED);

    // With its own credentials, to another's path.
    let router = app.router.clone();
    let redirected = tower::service_fn(move |mut request: http::Request<_>| {
        *request.uri_mut() = "http://localhost/api/clients/plain/audit".parse().unwrap();
        router.clone().oneshot(request)
    });
    let registry = ClientRegistry::from_ref(&app.state);
    let secret = registry.rotate_secret("hosts").await.unwrap().unwrap();
    let hosts = PeopleClient::new(
        redirected,
        "http://localhost".parse().unwrap(),
        "hosts",
        secret.as_ref().to_owned().into(),
    );
    let error = hosts.record_audit(&entries).await.unwrap_err();
    assert_eq!(status(error), StatusCode::FORBIDDEN);

    drop(service);
    assert!(log(&app).await.is_empty());
}

#[tokio::test]
async fn a_bad_entry_does_not_keep_out_the_others() {
    let app = TestApp::spawn().await;
    register(&app, "hosts", APPEND).await;
    let registry = ClientRegistry::from_ref(&app.state);
    let secret = registry.rotate_secret("hosts").await.unwrap().unwrap();

    let good = serde_json::to_value(entry(someone(), "web-1")).unwrap();
    let with = |field: &str, value: Value| {
        let mut entry = good.clone();
        entry[field] = value;
        entry["id"] = json!(Uuid::now_v7());
        entry
    };
    let authorization = ClientCredentials {
        client_id: "hosts".into(),
        client_secret: Some(secret.as_ref().to_owned().into()),
    }
    .encode();
    let response = app
        .server
        .post("/api/clients/hosts/audit")
        .add_header(header::AUTHORIZATION, authorization)
        .json(&json!({ "entries": [
            with("action", json!("Not an action")),
            with("via", json!("telepathy")),
            with("surprise", json!(1)),
            with("detail", json!("x".repeat(9000))),
            good,
        ]}))
        .await;

    assert_eq!(response.status_code(), StatusCode::OK);
    let body: Value = response.json();
    let statuses: Vec<_> = body["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|result| result["status"].as_str().unwrap())
        .collect();
    assert_eq!(
        statuses,
        ["refused", "refused", "refused", "refused", "recorded"]
    );
    assert_eq!(log(&app).await.len(), 1);
}

#[tokio::test]
async fn a_client_which_sends_too_many_has_to_wait() {
    let app = TestApp::spawn().await;
    let service = register(&app, "hosts", APPEND).await;
    let other = register(&app, "other", APPEND).await;
    let batch = |size: usize| -> Vec<_> { (0..size).map(|_| entry(someone(), "web-1")).collect() };

    let error = service
        .record_audit(&batch(MAX_AUDIT_ENTRIES + 1))
        .await
        .unwrap_err();
    assert_eq!(status(error), StatusCode::BAD_REQUEST);

    for _ in 0..ENTRIES_PER_WINDOW / MAX_AUDIT_ENTRIES as u64 {
        service
            .record_audit(&batch(MAX_AUDIT_ENTRIES))
            .await
            .unwrap();
    }
    let error = service.record_audit(&batch(1)).await.unwrap_err();
    assert_eq!(status(error), StatusCode::TOO_MANY_REQUESTS);
    other.record_audit(&batch(1)).await.expect("its own limit");

    app.state.db.clock().advance(Duration::from_hours(25));
    service.record_audit(&batch(1)).await.expect("the next day");
}

/// An outbox in memory.
#[derive(Debug, Clone, Default)]
struct Memory(Arc<Mutex<Entries>>);

#[derive(Debug, Default)]
struct Entries {
    kept: Vec<AuditEntry>,
    /// Why those which were refused were.
    refused: HashMap<Uuid, String>,
}

impl Memory {
    fn add(&self, entry: AuditEntry) {
        self.0.lock().unwrap().kept.push(entry);
    }

    fn left(&self) -> usize {
        self.0.lock().unwrap().kept.len()
    }
}

impl Outbox for Memory {
    type Error = Infallible;

    async fn waiting(&self, limit: usize) -> Result<Vec<AuditEntry>, Infallible> {
        let Entries { kept, refused } = &*self.0.lock().unwrap();
        let waiting = kept.iter().filter(|e| !refused.contains_key(&e.id));
        Ok(waiting.take(limit).cloned().collect())
    }

    async fn recorded(&self, sent: &[Uuid]) -> Result<(), Infallible> {
        let mut entries = self.0.lock().unwrap();
        entries.kept.retain(|entry| !sent.contains(&entry.id));
        Ok(())
    }

    async fn refused(&self, entry: Uuid, reason: &str) -> Result<(), Infallible> {
        let mut entries = self.0.lock().unwrap();
        entries.refused.insert(entry, reason.to_owned());
        Ok(())
    }
}

#[tokio::test]
async fn an_outbox_is_delivered_once_bastion_is_back() {
    let app = TestApp::spawn().await;
    register(&app, "hosts", APPEND).await;
    let registry = ClientRegistry::from_ref(&app.state);
    let secret = registry.rotate_secret("hosts").await.unwrap().unwrap();

    let up = Arc::new(AtomicBool::new(false));
    let (router, reachable) = (app.router.clone(), up.clone());
    let service = tower::service_fn(move |request| {
        let (router, up) = (router.clone(), reachable.load(Ordering::SeqCst));
        async move {
            if !up {
                return Err(std::io::Error::other("connection refused"));
            }
            Ok(router.oneshot(request).await.unwrap())
        }
    });
    let client = PeopleClient::new(
        service,
        "http://localhost".parse().unwrap(),
        "hosts",
        secret.as_ref().to_owned().into(),
    );

    let outbox = Memory::default();
    // More than one request's worth, with one in the middle which Bastion would refuse.
    for number in 0..150 {
        outbox.add(entry(someone(), &format!("web-{number}")));
        if number == 75 {
            outbox.add(entry(someone(), " "));
        }
    }

    let added = Notify::new();
    let delivery = deliver(client, outbox.clone(), &added);
    let check = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(outbox.left(), 151, "nothing is lost while it is down");
        up.store(true, Ordering::SeqCst);
        while outbox.left() > 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // A signal is enough to send the next, without waiting to look again.
        outbox.add(entry(someone(), "signalled"));
        added.notify_one();
        while outbox.left() > 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        () = delivery => unreachable!("it never returns"),
        result = tokio::time::timeout(Duration::from_secs(20), check) => result.unwrap(),
    }

    assert_eq!(log(&app).await.len(), 151);
    let Entries { kept, refused } = &*outbox.0.lock().unwrap();
    assert_eq!(refused[&kept[0].id], "the target is empty");
}

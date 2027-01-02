//! End-to-end tests for the audit log.

use axum::http::StatusCode;
use serde_json::json;

use super::support::TestApp;
use crate::models::{AuditAction, NewAuditEvent};

const PASSWORD: &str = "pw-12345678";

/// What the log holds, oldest first, as (actor, action, target).
async fn actions(app: &TestApp) -> Vec<(String, String, String)> {
    let events = app.state.db.audit().recent(100).await.unwrap();
    events
        .into_iter()
        .rev()
        .map(|event| (event.actor, event.action, event.target))
        .collect()
}

#[tokio::test]
async fn administrative_actions_are_logged_and_shown() {
    let app = TestApp::spawn().await;
    app.seed_account("admin@example.com", PASSWORD, true).await;
    let user = app.seed_account("user@example.com", PASSWORD, false).await;
    app.login("admin@example.com", PASSWORD).await;

    let registered = app
        .server
        .post("/clients/register")
        .form(&[
            ("client_id", "app"),
            ("name", "An app"),
            ("domain", "app.example.com"),
            ("confidential", "true"),
            ("service_scope", "read"),
            ("csrf", &app.csrf()),
        ])
        .await;
    assert_eq!(registered.status_code(), StatusCode::OK);

    let deleted = app
        .server
        .post(&format!("/account/{}/delete", user.id))
        .form(&json!({"csrf": app.csrf()}))
        .await;
    assert_eq!(deleted.status_code(), StatusCode::SEE_OTHER);

    assert_eq!(
        actions(&app).await,
        [
            (
                "admin@example.com".to_string(),
                "client.register".to_string(),
                "client app".to_string()
            ),
            (
                "admin@example.com".to_string(),
                "account.delete".to_string(),
                "user@example.com".to_string()
            ),
        ]
    );

    let page = app.server.get("/audit").await;
    assert_eq!(page.status_code(), StatusCode::OK);
    let page = page.text();
    assert!(page.contains("account.delete"), "{page}");
    assert!(page.contains("user@example.com"), "{page}");
}

#[tokio::test]
async fn a_change_which_did_not_happen_is_not_logged() {
    let app = TestApp::spawn().await;
    let admin = app.seed_account("admin@example.com", PASSWORD, true).await;
    app.login("admin@example.com", PASSWORD).await;

    let own = app
        .server
        .post(&format!("/account/{}/delete", admin.id))
        .form(&json!({"csrf": app.csrf()}))
        .await;
    assert_eq!(own.status_code(), StatusCode::BAD_REQUEST);

    assert!(actions(&app).await.is_empty());
}

#[tokio::test]
async fn the_audit_log_is_for_administrators() {
    let app = TestApp::spawn().await;
    app.seed_account("user@example.com", PASSWORD, false).await;
    app.login("user@example.com", PASSWORD).await;

    let page = app.server.get("/audit").await;
    assert_eq!(page.status_code(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_page_links_back_through_older_entries() {
    let app = TestApp::spawn().await;
    app.seed_account("admin@example.com", PASSWORD, true).await;
    app.login("admin@example.com", PASSWORD).await;
    for number in 0..201 {
        app.state
            .db
            .audit()
            .record(&NewAuditEvent {
                actor_account: None,
                actor: "someone".into(),
                action: AuditAction::ClientUpdate,
                target: format!("client number-{number}."),
                detail: None,
            })
            .await
            .unwrap();
    }

    let newest = app.server.get("/audit").await.text();
    assert!(newest.contains("number-200."), "{newest}");
    assert!(!newest.contains("number-0."), "{newest}");
    let (_, rest) = newest.split_once("/audit?before=").expect("a link");
    let (before, _) = rest.split_once('"').unwrap();

    let older = app
        .server
        .get("/audit")
        .add_query_param("before", before)
        .await
        .text();
    assert!(older.contains("number-0."), "{older}");
    assert!(!older.contains("number-1."), "{older}");
    assert!(!older.contains("/audit?before="), "{older}");

    let wrong = app.server.get("/audit?before=yesterday").await;
    assert_eq!(wrong.status_code(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_page_can_be_filtered() {
    let app = TestApp::spawn().await;
    app.seed_account("admin@example.com", PASSWORD, true).await;
    app.login("admin@example.com", PASSWORD).await;
    for (actor, target) in [
        ("alice@example.com", "client one."),
        ("bob@example.com", "client two."),
    ] {
        app.state
            .db
            .audit()
            .record(&NewAuditEvent {
                actor_account: None,
                actor: actor.into(),
                action: AuditAction::ClientUpdate,
                target: target.into(),
                detail: None,
            })
            .await
            .unwrap();
    }

    // As the form sends it, with the fields which were left alone.
    let page = app
        .server
        .get("/audit?service=-&actor=alice&action=&target=&from=&to=&tz=")
        .await
        .text();
    assert!(page.contains("client one."), "{page}");
    assert!(!page.contains("client two."), "{page}");

    let later = app
        .server
        .get("/audit?from=2999-01-01&tz=Pacific%2FAuckland")
        .await
        .text();
    assert!(later.contains("Nothing matches."), "{later}");

    let wrong = app.server.get("/audit?from=yesterday").await;
    assert_eq!(wrong.status_code(), StatusCode::BAD_REQUEST);
}

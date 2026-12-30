//! Signing in with Tailscale, and linking identities, through the router: see
//! `reference/TAILSCALE.md`.
//!
//! The local Tailscale is a fake `tailscaled` on a unix socket that knows a few addresses.

use std::path::Path;

use axum::body::Body;
use axum::extract::{ConnectInfo, Query};
use axum::response::IntoResponse as _;
use axum::routing::get;
use axum_extra::extract::PrivateCookieJar;
use axum_extra::extract::cookie::Cookie;
use http::{HeaderMap, Method, StatusCode, header};
use serde_json::{Value, json};
use tokio::net::UnixListener;
use tower::ServiceExt as _;

use crate::auth::middleware::{COOKIE_NAME, cookie};
use crate::listen::Peer;
use crate::models::{Account, AccountStatus};
use crate::testing::TestApp;

/// A device of Alice, in the tailnet `example.ts.net`.
const ALICE: &str = "100.64.0.1:5000";
/// A device of Bob, in the same tailnet.
const BOB: &str = "100.64.0.2:5000";
/// A server, which no person owns.
const SERVER: &str = "100.64.0.3:5000";
/// A device of someone else's tailnet, whose user has Alice's id there.
const STRANGER: &str = "100.64.0.4:5000";
/// Not on a tailnet at all.
const INTERNET: &str = "203.0.113.5:5000";

const ALICE_ID: i64 = 42;

/// What `tailscaled` answers for each of the addresses above.
fn whois(ip: &str) -> Option<Value> {
    let (name, tailnet, user, login, tags) = match ip {
        "100.64.0.1" => (
            "alice-laptop",
            "example.ts.net",
            ALICE_ID,
            "alice@example.com",
            json!([]),
        ),
        "100.64.0.2" => (
            "bob-laptop",
            "example.ts.net",
            43,
            "bob@example.com",
            json!([]),
        ),
        "100.64.0.3" => (
            "server",
            "example.ts.net",
            ALICE_ID,
            "alice@example.com",
            json!(["tag:server"]),
        ),
        "100.64.0.4" => (
            "stranger",
            "evil.ts.net",
            ALICE_ID,
            "alice@evil.example",
            json!([]),
        ),
        _ => return None,
    };
    Some(json!({
        "Node": {
            "Name": format!("{name}.{tailnet}."),
            "ComputedName": name,
            "Tags": tags,
        },
        "UserProfile": { "ID": user, "LoginName": login, "DisplayName": login },
    }))
}

pub(super) async fn serve_tailscaled(socket: &Path) {
    let listener = UnixListener::bind(socket).unwrap();
    let app = axum::Router::new()
        // This machine is Alice's laptop.
        .route(
            "/localapi/v0/status",
            get(|| async {
                axum::Json(json!({ "TailscaleIPs": ["100.64.0.1", "fd7a:115c:a1e0::1"] }))
            }),
        )
        .route(
            "/localapi/v0/whois",
            get(
                |Query(query): Query<std::collections::HashMap<String, String>>| async move {
                    match query.get("addr").and_then(|addr| whois(addr)) {
                        Some(body) => axum::Json(body).into_response(),
                        None => (StatusCode::NOT_FOUND, "no match for IP:port").into_response(),
                    }
                },
            ),
        );
    tokio::spawn(async move { axum::serve(listener, app).await });
}

struct Fixture {
    app: TestApp,
    alice: Account,
    bob: Account,
    _dir: tempfile::TempDir,
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }

    /// The session cookie this reply set, as a `Cookie` header would send it back.
    fn session(&self) -> Option<String> {
        let set = self.headers.get(header::SET_COOKIE)?.to_str().ok()?;
        Some(set.split(';').next()?.to_owned())
    }
}

#[track_caller]
fn assert_status(reply: &Reply, status: StatusCode) {
    assert_eq!(reply.status, status, "{}", reply.body);
}

impl Fixture {
    async fn new() -> Self {
        Self::with(true).await
    }

    async fn with(enabled: bool) -> Self {
        Self::configured(enabled, false).await
    }

    async fn configured(enabled: bool, loopback_is_this_node: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("tailscaled.sock");
        serve_tailscaled(&socket).await;

        let app = TestApp::builder()
            .configure(|config| {
                config.tailscale.enabled = enabled;
                config.tailscale.socket = socket.clone();
                config.tailscale.allowed_tailnets = vec!["example.ts.net".into()];
                config.tailscale.loopback_is_this_node = loopback_is_this_node;
            })
            .build()
            .await;
        let alice = app
            .seed_account("alice@example.com", "pw-12345678", true)
            .await;
        let bob = app
            .seed_account("bob@example.com", "pw-12345678", false)
            .await;
        Self {
            app,
            alice,
            bob,
            _dir: dir,
        }
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        peer: Option<&str>,
        session: Option<&str>,
        body: Option<Value>,
    ) -> Reply {
        let mut request = http::Request::builder().method(method).uri(path);
        if let Some(session) = session {
            request = request.header(header::COOKIE, session);
        }
        // A session request that changes state must say it is JSON, with or without a body.
        request = request.header(header::CONTENT_TYPE, "application/json");
        let body = body.map_or_else(Body::empty, |body| Body::from(body.to_string()));
        let mut request = request.body(body).unwrap();
        if let Some(peer) = peer {
            request
                .extensions_mut()
                .insert(ConnectInfo(Peer::Tcp(peer.parse().unwrap())));
        }
        let response = self.app.router.clone().oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: String::from_utf8_lossy(&body).into_owned(),
        }
    }

    /// A session of `account` with the account's own credential, as the server would set it.
    fn standard(&self, account: &Account) -> String {
        let jar = PrivateCookieJar::new(self.app.state.cookie_key.clone()).add(cookie(
            account.id,
            jiff::Timestamp::now(),
            false,
        ));
        let response = jar.into_response();
        let set = response.headers()[header::SET_COOKIE].to_str().unwrap();
        let cookie = Cookie::parse(set.to_owned()).unwrap();
        assert_eq!(cookie.name(), COOKIE_NAME);
        format!("{}={}", cookie.name(), cookie.value())
    }

    async fn sign_in(&self, peer: Option<&str>) -> Reply {
        self.call(
            Method::POST,
            "/api/auth/tailscale",
            peer,
            None,
            Some(json!({})),
        )
        .await
    }

    /// Link the identity at `peer` to `account` with the account's own session.
    async fn link(&self, account: &Account, peer: &str) -> Reply {
        let session = self.standard(account);
        self.call(
            Method::POST,
            "/api/account/@me/tailscale",
            Some(peer),
            Some(&session),
            Some(json!({})),
        )
        .await
    }

    async fn linked() -> Fixture {
        let fixture = Self::new().await;
        assert_status(
            &fixture.link(&fixture.alice, ALICE).await,
            StatusCode::CREATED,
        );
        fixture
    }
}

#[tokio::test]
async fn a_linked_person_signs_in_with_a_session_limited_to_their_account() {
    let fx = Fixture::linked().await;

    let reply = fx.sign_in(Some(ALICE)).await;

    assert_status(&reply, StatusCode::OK);
    assert_eq!(reply.json()["accountId"], fx.alice.id.to_string());
    assert_eq!(reply.json()["returnTo"], "/account/@me");
    let session = reply.session().expect("a session cookie");

    // Alice is an administrator, but this session is not.
    let get = |path: &'static str| fx.call(Method::GET, path, Some(ALICE), Some(&session), None);
    assert_status(&get("/api/account/@me/info").await, StatusCode::OK);
    assert_status(&get("/api/accounts").await, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn only_a_linked_person_on_an_allowed_tailnet_signs_in() {
    let fx = Fixture::linked().await;

    for (what, peer) in [
        ("Bob, who is not linked", Some(BOB)),
        ("a tagged server of Alice's tailnet", Some(SERVER)),
        ("someone with Alice's id in another tailnet", Some(STRANGER)),
        ("a device that is not on a tailnet", Some(INTERNET)),
        ("a request with no known peer", None),
    ] {
        let reply = fx.sign_in(peer).await;
        assert_status(&reply, StatusCode::UNAUTHORIZED);
        assert!(reply.session().is_none(), "{what}");
    }
}

#[tokio::test]
async fn a_header_does_not_stand_in_for_the_address() {
    let fx = Fixture::linked().await;

    // Alice's address, claimed by something that is not her device.
    let mut request = http::Request::post("/api/auth/tailscale")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-forwarded-for", "100.64.0.1")
        .header("x-real-ip", "100.64.0.1")
        .header("forwarded", "for=100.64.0.1")
        .body(Body::from("{}"))
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(Peer::Tcp(INTERNET.parse().unwrap())));

    let response = fx.app.router.clone().oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_account_which_is_disabled_does_not_sign_in() {
    let fx = Fixture::linked().await;
    fx.app
        .state
        .db
        .accounts()
        .update(fx.alice.id, |account| {
            account.status = AccountStatus::Disabled;
            Ok::<_, crate::error::Error>(())
        })
        .await
        .unwrap();

    assert_status(&fx.sign_in(Some(ALICE)).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn it_is_off_unless_enabled() {
    let fx = Fixture::with(false).await;

    assert_status(&fx.sign_in(Some(ALICE)).await, StatusCode::BAD_REQUEST);
    assert_status(&fx.link(&fx.alice, ALICE).await, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_return_to_is_a_path_on_this_site() {
    let fx = Fixture::linked().await;

    let token = |path: &str| oath_redirect::encode_return_to_str(path).expect("a path");
    // A token the site would never have made, as an attacker would write one.
    let forged = |target: &str| data_encoding::BASE64URL_NOPAD.encode(target.as_bytes());
    for (asked, goes_to) in [
        (token("/oauth/authorize?x=1"), "/oauth/authorize?x=1"),
        // Not a token, or a token for another site: back to the account page.
        ("/oauth/authorize?x=1".to_owned(), "/account/@me"),
        ("https://evil.example/".to_owned(), "/account/@me"),
        (forged("//evil.example/"), "/account/@me"),
        (forged("https://evil.example/"), "/account/@me"),
    ] {
        let reply = fx
            .call(
                Method::POST,
                "/api/auth/tailscale",
                Some(ALICE),
                None,
                Some(json!({ "returnTo": asked })),
            )
            .await;
        assert_status(&reply, StatusCode::OK);
        assert_eq!(reply.json()["returnTo"], goes_to, "{asked}");
    }
}

#[tokio::test]
async fn linking_takes_the_identity_of_the_device_and_is_idempotent() {
    let fx = Fixture::new().await;

    let first = fx.link(&fx.alice, ALICE).await;
    assert_status(&first, StatusCode::CREATED);
    assert_eq!(first.json()["tailnet"], "example.ts.net");
    assert_eq!(first.json()["loginName"], "alice@example.com");

    let again = fx.link(&fx.alice, ALICE).await;
    assert_status(&again, StatusCode::CREATED);
    assert_eq!(again.json()["id"], first.json()["id"]);

    let session = fx.standard(&fx.alice);
    let listed = fx
        .call(
            Method::GET,
            "/api/account/@me/tailscale",
            None,
            Some(&session),
            None,
        )
        .await;
    assert_status(&listed, StatusCode::OK);
    assert_eq!(listed.json().as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn an_identity_signs_in_to_one_account() {
    let fx = Fixture::linked().await;

    // Bob, on Alice's device, cannot take her identity.
    let taken = fx.link(&fx.bob, ALICE).await;

    assert_status(&taken, StatusCode::BAD_REQUEST);
    assert!(taken.body.contains("another account"), "{}", taken.body);
}

#[tokio::test]
async fn only_a_device_on_an_allowed_tailnet_links() {
    let fx = Fixture::new().await;

    for peer in [INTERNET, SERVER, STRANGER] {
        assert_status(&fx.link(&fx.alice, peer).await, StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn a_tailscale_session_does_not_change_how_the_account_signs_in() {
    let fx = Fixture::linked().await;
    let session = fx.sign_in(Some(ALICE)).await.session().unwrap();

    let link = fx
        .call(
            Method::POST,
            "/api/account/@me/tailscale",
            Some(ALICE),
            Some(&session),
            Some(json!({})),
        )
        .await;
    assert_status(&link, StatusCode::FORBIDDEN);

    let linked = fx
        .app
        .state
        .db
        .tailscale()
        .list_for(fx.alice.id)
        .await
        .unwrap();
    let unlink = fx
        .call(
            Method::DELETE,
            &format!("/api/account/@me/tailscale/{}", linked[0].id),
            Some(ALICE),
            Some(&session),
            None,
        )
        .await;
    assert_status(&unlink, StatusCode::FORBIDDEN);
    assert_eq!(
        fx.app
            .state
            .db
            .tailscale()
            .list_for(fx.alice.id)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn nobody_links_their_device_to_another_account() {
    let fx = Fixture::new().await;
    let session = fx.standard(&fx.alice);

    // Not even an administrator, naming another account.
    let reply = fx
        .call(
            Method::POST,
            &format!("/api/account/{}/tailscale", fx.bob.id),
            Some(ALICE),
            Some(&session),
            Some(json!({})),
        )
        .await;

    assert_status(&reply, StatusCode::FORBIDDEN);
    assert!(
        fx.app
            .state
            .db
            .tailscale()
            .list_for(fx.bob.id)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn unlinking_ends_signing_in_and_is_the_accounts_or_an_administrators() {
    let fx = Fixture::linked().await;
    let link = fx
        .app
        .state
        .db
        .tailscale()
        .list_for(fx.alice.id)
        .await
        .unwrap()[0]
        .id;
    let path = format!("/api/account/{}/tailscale/{link}", fx.alice.id);

    // Another person who is not an administrator is not allowed to.
    let bobs = fx.standard(&fx.bob);
    let refused = fx
        .call(Method::DELETE, &path, None, Some(&bobs), None)
        .await;
    assert_status(&refused, StatusCode::FORBIDDEN);
    assert_status(&fx.sign_in(Some(ALICE)).await, StatusCode::OK);

    // An administrator, who is not the person, is.
    let admin = fx
        .app
        .seed_account("root@example.com", "pw-12345678", true)
        .await;
    let adminscookie = fx.standard(&admin);
    let unlinked = fx
        .call(Method::DELETE, &path, None, Some(&adminscookie), None)
        .await;
    assert_status(&unlinked, StatusCode::NO_CONTENT);

    assert_status(&fx.sign_in(Some(ALICE)).await, StatusCode::UNAUTHORIZED);
    let again = fx
        .call(Method::DELETE, &path, None, Some(&adminscookie), None)
        .await;
    assert_status(&again, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_login_page_offers_tailscale_only_when_it_is_on() {
    for (enabled, offered) in [(true, true), (false, false)] {
        let fx = Fixture::with(enabled).await;

        let page = fx
            .call(Method::GET, "/login", Some(ALICE), None, None)
            .await;

        assert_status(&page, StatusCode::OK);
        assert_eq!(page.body.contains("data-tailscale-sign-in"), offered);
        assert_eq!(page.body.contains("/static/tailscale.js"), offered);
    }
}

#[tokio::test]
async fn the_account_page_shows_the_links_and_who_may_change_them() {
    let fx = Fixture::linked().await;

    // The person, signed in with their own credential, links and unlinks.
    let own = fx.standard(&fx.alice);
    let page = fx
        .call(Method::GET, "/account/@me", Some(ALICE), Some(&own), None)
        .await;
    assert_status(&page, StatusCode::OK);
    assert!(page.body.contains("alice@example.com"), "{}", page.body);
    assert!(page.body.contains("data-tailscale-unlink"));
    assert!(page.body.contains("data-tailscale-link="));

    // The same person, signed in with Tailscale, sees them but changes nothing.
    let session = fx.sign_in(Some(ALICE)).await.session().unwrap();
    let page = fx
        .call(
            Method::GET,
            "/account/@me",
            Some(ALICE),
            Some(&session),
            None,
        )
        .await;
    assert_status(&page, StatusCode::OK);
    assert!(page.body.contains("example.ts.net"));
    assert!(!page.body.contains("data-tailscale-unlink"));
    assert!(!page.body.contains("data-tailscale-link="));
    assert!(page.body.contains("sign in another way"));
}

#[tokio::test]
async fn the_account_page_says_nothing_of_tailscale_while_it_is_off_and_unused() {
    let fx = Fixture::with(false).await;
    let own = fx.standard(&fx.alice);

    let page = fx
        .call(Method::GET, "/account/@me", None, Some(&own), None)
        .await;

    assert_status(&page, StatusCode::OK);
    assert!(!page.body.contains("Tailscale"));
}

const LOOPBACK: &str = "127.0.0.1:5000";

#[tokio::test]
async fn a_request_from_this_machine_is_this_node_only_when_asked() {
    for (asked, signs_in) in [(true, StatusCode::OK), (false, StatusCode::UNAUTHORIZED)] {
        let fx = Fixture::configured(true, asked).await;
        // Linking from a device on the tailnet: the laptop is Alice's.
        assert_status(&fx.link(&fx.alice, ALICE).await, StatusCode::CREATED);

        let reply = fx.sign_in(Some(LOOPBACK)).await;

        assert_status(&reply, signs_in);
        if asked {
            assert_eq!(reply.json()["accountId"], fx.alice.id.to_string());
        }
    }
}

#[tokio::test]
async fn this_node_can_link_from_this_machine_too() {
    let fx = Fixture::configured(true, true).await;

    let linked = fx.link(&fx.alice, LOOPBACK).await;

    assert_status(&linked, StatusCode::CREATED);
    assert_eq!(linked.json()["loginName"], "alice@example.com");
    assert_status(&fx.sign_in(Some(ALICE)).await, StatusCode::OK);
}

#[tokio::test]
async fn a_proxied_request_is_not_this_node_even_from_loopback() {
    let fx = Fixture::configured(true, true).await;
    assert_status(&fx.link(&fx.alice, ALICE).await, StatusCode::CREATED);

    // A proxy on this machine, passing on a client that is not on the tailnet.
    for (header, value) in [
        ("x-forwarded-for", "203.0.113.5"),
        ("x-real-ip", "203.0.113.5"),
        ("forwarded", "for=203.0.113.5"),
    ] {
        let mut request = http::Request::post("/api/auth/tailscale")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header, value)
            .body(Body::from("{}"))
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(Peer::Tcp(LOOPBACK.parse().unwrap())));

        let response = fx.app.router.clone().oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{header}");
    }
}

#[tokio::test]
async fn other_devices_are_unaffected_by_it() {
    let fx = Fixture::configured(true, true).await;
    assert_status(&fx.link(&fx.alice, ALICE).await, StatusCode::CREATED);

    for peer in [BOB, SERVER, STRANGER, INTERNET] {
        assert_status(&fx.sign_in(Some(peer)).await, StatusCode::UNAUTHORIZED);
    }
}

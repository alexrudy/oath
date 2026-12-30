//! Signing in with Tailscale, and approving machines, through the router: see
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

/// Alice's laptop, in the tailnet `example.ts.net`.
const ALICE: &str = "100.64.0.1:5000";
/// A device of Bob, in the same tailnet.
const BOB: &str = "100.64.0.2:5000";
/// A server, which no person owns.
const SERVER: &str = "100.64.0.3:5000";
/// A device of someone else's tailnet, whose user has Alice's id there.
const STRANGER: &str = "100.64.0.4:5000";
/// Not on a tailnet at all.
const INTERNET: &str = "203.0.113.5:5000";
/// Another machine of Alice's, which nobody tagged.
const ALICE_NAS: &str = "100.64.0.5:5000";
/// Alice's laptop again, after its key expired.
const EXPIRED: &str = "100.64.0.6:5000";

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
        "100.64.0.5" => (
            "alice-nas",
            "example.ts.net",
            ALICE_ID,
            "alice@example.com",
            json!([]),
        ),
        "100.64.0.6" => (
            "alice-laptop",
            "example.ts.net",
            ALICE_ID,
            "alice@example.com",
            json!([]),
        ),
        _ => return None,
    };
    Some(json!({
        "Node": {
            "StableID": format!("n-{name}"),
            "Expired": ip == "100.64.0.6",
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
                config.api_tokens.enabled = true;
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

    /// A passkey or password session of `account`, as the server would set it.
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

    /// Approve the machine at `peer` to sign in to `account`, from a passkey or password
    /// session.
    async fn approve(&self, account: &Account, peer: &str) -> Reply {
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

    async fn approved() -> Fixture {
        let fixture = Self::new().await;
        assert_status(
            &fixture.approve(&fixture.alice, ALICE).await,
            StatusCode::CREATED,
        );
        fixture
    }
}

#[tokio::test]
async fn an_approved_machine_signs_in_with_a_session_like_any_other() {
    let fx = Fixture::approved().await;

    let reply = fx.sign_in(Some(ALICE)).await;

    assert_status(&reply, StatusCode::OK);
    assert_eq!(reply.json()["accountId"], fx.alice.id.to_string());
    assert_eq!(reply.json()["returnTo"], "/account/@me");
    let session = reply.session().expect("a session cookie");

    // Alice is an administrator, and has just signed in.
    let get = |path: &'static str| fx.call(Method::GET, path, Some(ALICE), Some(&session), None);
    for path in [
        "/api/account/@me/info",
        "/api/accounts",
        "/set-password",
        "/new-passkey",
    ] {
        assert_status(&get(path).await, StatusCode::OK);
    }
    let token = json!({ "name": "deploy", "scope": "bastion:admin:clients" });
    let created = fx
        .call(
            Method::POST,
            "/api/api-tokens",
            Some(ALICE),
            Some(&session),
            Some(token),
        )
        .await;
    assert_status(&created, StatusCode::CREATED);
}

#[tokio::test]
async fn only_an_approved_machine_on_an_allowed_tailnet_signs_in() {
    let fx = Fixture::approved().await;

    for (what, peer) in [
        ("Bob, who is not linked", Some(BOB)),
        ("Alice's machine, which is not approved", Some(ALICE_NAS)),
        ("Alice's laptop, with an expired key", Some(EXPIRED)),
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
    let fx = Fixture::approved().await;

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
    let fx = Fixture::approved().await;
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
    assert_status(&fx.approve(&fx.alice, ALICE).await, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_return_to_is_a_path_on_this_site() {
    let fx = Fixture::approved().await;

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
async fn approving_takes_the_machine_of_the_request_and_is_idempotent() {
    let fx = Fixture::new().await;

    let first = fx.approve(&fx.alice, ALICE).await;
    assert_status(&first, StatusCode::CREATED);
    assert_eq!(first.json()["tailnet"], "example.ts.net");
    assert_eq!(first.json()["loginName"], "alice@example.com");
    assert_eq!(first.json()["machines"][0]["name"], "alice-laptop");

    let again = fx.approve(&fx.alice, ALICE).await;
    assert_status(&again, StatusCode::CREATED);
    assert_eq!(again.json(), first.json());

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
    let fx = Fixture::approved().await;

    // Bob, on Alice's device, cannot take her identity.
    let taken = fx.approve(&fx.bob, ALICE).await;

    assert_status(&taken, StatusCode::BAD_REQUEST);
    assert!(taken.body.contains("another account"), "{}", taken.body);
}

#[tokio::test]
async fn only_a_machine_on_an_allowed_tailnet_is_approved() {
    let fx = Fixture::new().await;

    for peer in [INTERNET, SERVER, STRANGER, EXPIRED] {
        assert_status(&fx.approve(&fx.alice, peer).await, StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn an_identity_linked_before_machines_were_approved_does_not_sign_in() {
    let fx = Fixture::approved().await;
    let links = fx.app.state.db.tailscale().list_for(fx.alice.id).await;
    let link = &links.unwrap()[0];
    fx.app
        .state
        .db
        .tailscale()
        .remove_machine(fx.alice.id, link.id, link.machines[0].id)
        .await
        .unwrap();

    // The state a link from before this was is left in: an identity with no machines.
    assert_status(&fx.sign_in(Some(ALICE)).await, StatusCode::UNAUTHORIZED);
    let page = fx
        .call(
            Method::GET,
            "/account/@me",
            None,
            Some(&fx.standard(&fx.alice)),
            None,
        )
        .await;
    assert!(
        page.body.contains("No machine is approved"),
        "{}",
        page.body
    );

    assert_status(&fx.approve(&fx.alice, ALICE).await, StatusCode::CREATED);
    assert_status(&fx.sign_in(Some(ALICE)).await, StatusCode::OK);
}

#[tokio::test]
async fn removing_a_machine_ends_its_sessions_and_no_others() {
    let fx = Fixture::approved().await;
    let link = fx.approve(&fx.alice, ALICE_NAS).await.json();
    let laptop = fx.sign_in(Some(ALICE)).await.session().unwrap();
    let nas = fx.sign_in(Some(ALICE_NAS)).await.session().unwrap();
    let standard = fx.standard(&fx.alice);
    let info = |session: String| {
        let fx = &fx;
        async move {
            let path = "/api/account/@me/info";
            fx.call(Method::GET, path, None, Some(&session), None).await
        }
    };
    let path = format!(
        "/api/account/{}/tailscale/{}/machines/{}",
        fx.alice.id,
        link["id"].as_str().unwrap(),
        link["machines"][0]["id"].as_str().unwrap(),
    );

    // Not by somebody else.
    let bobs = fx.standard(&fx.bob);
    let refused = fx
        .call(Method::DELETE, &path, None, Some(&bobs), None)
        .await;
    assert_status(&refused, StatusCode::FORBIDDEN);
    assert_status(&info(laptop.clone()).await, StatusCode::OK);

    let removed = fx.call(Method::DELETE, &path, None, Some(&nas), None).await;
    assert_status(&removed, StatusCode::NO_CONTENT);

    assert_status(&info(laptop.clone()).await, StatusCode::UNAUTHORIZED);
    assert_status(&fx.sign_in(Some(ALICE)).await, StatusCode::UNAUTHORIZED);
    assert_status(&info(nas).await, StatusCode::OK);
    assert_status(&info(standard).await, StatusCode::OK);
    let again = fx
        .call(
            Method::DELETE,
            &path,
            None,
            Some(&fx.standard(&fx.alice)),
            None,
        )
        .await;
    assert_status(&again, StatusCode::NOT_FOUND);

    // Approving it again does not bring the old session back.
    assert_status(&fx.approve(&fx.alice, ALICE).await, StatusCode::CREATED);
    assert_status(&info(laptop).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn nobody_approves_their_machine_for_another_account() {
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
async fn unlinking_ends_sessions_and_is_the_accounts_or_an_administrators() {
    let fx = Fixture::approved().await;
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
    let signed_in = fx.sign_in(Some(ALICE)).await;
    assert_status(&signed_in, StatusCode::OK);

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

    let ended = fx
        .call(
            Method::GET,
            "/api/account/@me/info",
            None,
            signed_in.session().as_deref(),
            None,
        )
        .await;
    assert_status(&ended, StatusCode::UNAUTHORIZED);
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
async fn the_account_page_shows_the_machines_and_only_its_owner_approves_one() {
    let fx = Fixture::approved().await;

    // However the person signed in.
    let tailscale = fx.sign_in(Some(ALICE)).await.session().unwrap();
    for own in [fx.standard(&fx.alice), tailscale] {
        let page = fx
            .call(Method::GET, "/account/@me", Some(ALICE), Some(&own), None)
            .await;
        assert_status(&page, StatusCode::OK);
        assert!(page.body.contains("alice-laptop"), "{}", page.body);
        assert!(page.body.contains("data-tailscale-remove"));
        assert!(page.body.contains("data-tailscale-approve="));
        assert!(
            page.body
                .contains("Anything running on it can sign in as you")
        );
    }

    // Another administrator removes, and does not approve.
    let admin = fx
        .app
        .seed_account("root@example.com", "pw-12345678", true)
        .await;
    let page = fx
        .call(
            Method::GET,
            &format!("/account/{}", fx.alice.id),
            Some(ALICE),
            Some(&fx.standard(&admin)),
            None,
        )
        .await;
    assert_status(&page, StatusCode::OK);
    assert!(page.body.contains("data-tailscale-remove"));
    assert!(!page.body.contains("data-tailscale-approve="));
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
        // Approved over the tailnet: this machine is Alice's laptop.
        assert_status(&fx.approve(&fx.alice, ALICE).await, StatusCode::CREATED);

        let reply = fx.sign_in(Some(LOOPBACK)).await;

        assert_status(&reply, signs_in);
        if asked {
            assert_eq!(reply.json()["accountId"], fx.alice.id.to_string());
        }
    }
}

#[tokio::test]
async fn this_node_can_be_approved_from_this_machine_too() {
    let fx = Fixture::configured(true, true).await;

    let linked = fx.approve(&fx.alice, LOOPBACK).await;

    assert_status(&linked, StatusCode::CREATED);
    assert_eq!(linked.json()["loginName"], "alice@example.com");
    assert_status(&fx.sign_in(Some(ALICE)).await, StatusCode::OK);
}

#[tokio::test]
async fn a_proxied_request_is_not_this_node_even_from_loopback() {
    let fx = Fixture::configured(true, true).await;
    assert_status(&fx.approve(&fx.alice, ALICE).await, StatusCode::CREATED);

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
    assert_status(&fx.approve(&fx.alice, ALICE).await, StatusCode::CREATED);

    for peer in [BOB, SERVER, STRANGER, INTERNET] {
        assert_status(&fx.sign_in(Some(peer)).await, StatusCode::UNAUTHORIZED);
    }
}

//! Signing in with Tailscale, against the real Bastion and a stand-in for `tailscaled`.
//!
//! There is no tailnet here. A small server on a unix socket plays `tailscaled` on Alice's
//! laptop: it says the machine is `100.64.0.1`, and answers `whois` for that. This tool connects
//! from `127.0.0.1`, which Bastion is told to take for this machine's node
//! (`loopback_is_this_node`), as it is when trying Tailscale on one machine. What
//! this covers that the in-process tests do not is Bastion as a real process: its configuration
//! file and environment, the socket, and the address of a real TCP connection.

use std::collections::HashMap;
use std::path::Path;

use axum::extract::Query;
use axum::response::IntoResponse as _;
use axum::routing::get;
use eyre::{Context as _, Result, ensure, eyre};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use oath_testing::browser::TestBrowser;
use serde_json::{Value, json};
use tokio::net::UnixListener;

use crate::stack::{EMAIL, Stack, sign_in, step};

/// The tailnet the stand-in puts Alice's laptop in. `config/bastion.toml` allows it.
pub(crate) const TAILNET: &str = "example.ts.net";

/// This machine, as the stand-in says it is on the tailnet.
const THIS_NODE: &str = "100.64.0.1";

/// Answer `status` with this machine's address, and `whois` for it with Alice's laptop.
pub(crate) fn serve(socket: &Path) -> Result<()> {
    let listener = UnixListener::bind(socket)
        .wrap_err_with(|| format!("listening on {}", socket.display()))?;
    let app = axum::Router::new()
        .route(
            "/localapi/v0/status",
            get(|| async { axum::Json(json!({ "TailscaleIPs": [THIS_NODE] })) }),
        )
        .route(
            "/localapi/v0/whois",
            get(|Query(query): Query<HashMap<String, String>>| async move {
                if query.get("addr").map(String::as_str) != Some(THIS_NODE) {
                    return (StatusCode::NOT_FOUND, "no match for IP:port").into_response();
                }
                axum::Json(json!({
                    "Node": {
                        "StableID": "nLaptop1CNTRL",
                        "Name": format!("laptop.{TAILNET}."),
                        "ComputedName": "laptop",
                    },
                    "UserProfile": {
                        "ID": 42,
                        "LoginName": EMAIL,
                        "DisplayName": "Alice",
                    },
                }))
                .into_response()
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await });
    Ok(())
}

/// A request with a JSON body, as a session request which changes state must be.
async fn json(
    browser: &mut TestBrowser,
    method: Method,
    url: String,
    body: Value,
) -> Result<(StatusCode, Value)> {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let visit = browser
        .navigate(method, url, headers, body.to_string().into(), |_| false)
        .await?;
    let status = visit.response.status;
    let body = serde_json::from_str(visit.response.body_as_str()).unwrap_or(Value::Null);
    Ok((status, body))
}

pub(crate) async fn run(stack: &Stack) -> Result<()> {
    step("Smoke test: signing in with Tailscale");
    let idp = &stack.idp;

    // Nothing is approved yet, so this machine is nobody's.
    let (status, _) = json(
        &mut stack.browser(),
        Method::POST,
        idp.url("/api/auth/tailscale"),
        json!({}),
    )
    .await?;
    ensure!(
        status == StatusCode::UNAUTHORIZED,
        "an unapproved machine signed in: {status}"
    );

    // Alice signs in with her password and approves the machine she is on.
    let mut alice = stack.browser();
    sign_in(&mut alice, idp).await?;
    let (status, link) = json(
        &mut alice,
        Method::POST,
        idp.url("/api/account/@me/tailscale"),
        json!({}),
    )
    .await?;
    ensure!(
        status == StatusCode::CREATED && link["tailnet"] == TAILNET,
        "approving the machine: {status} {link}"
    );
    let link_id = link["id"]
        .as_str()
        .ok_or_else(|| eyre!("no link id in {link}"))?
        .to_owned();

    // Now the machine signs in, with no password, and the session is hers.
    let mut device = stack.browser();
    let (status, signed_in) = json(
        &mut device,
        Method::POST,
        idp.url("/api/auth/tailscale"),
        json!({}),
    )
    .await?;
    ensure!(
        status == StatusCode::OK && signed_in["email"] == EMAIL,
        "signing in from the approved machine: {status} {signed_in}"
    );
    let account = device.get(idp.url("/api/account/@me/info")).await?;
    ensure!(
        account.response.status.is_success() && account.response.body_as_str().contains(EMAIL),
        "the Tailscale session cannot read its own account ({})",
        account.response.status
    );

    // Unlinking ends that session, and signing in.
    let (status, _) = json(
        &mut alice,
        Method::DELETE,
        idp.url(&format!("/api/account/@me/tailscale/{link_id}")),
        json!({}),
    )
    .await?;
    ensure!(
        status == StatusCode::NO_CONTENT,
        "unlinking the identity: {status}"
    );
    let account = device.get(idp.url("/api/account/@me/info")).await?;
    ensure!(
        account.response.status == StatusCode::UNAUTHORIZED,
        "the session of an unlinked machine still works ({})",
        account.response.status
    );
    let (status, _) = json(
        &mut stack.browser(),
        Method::POST,
        idp.url("/api/auth/tailscale"),
        json!({}),
    )
    .await?;
    ensure!(
        status == StatusCode::UNAUTHORIZED,
        "an unlinked machine signed in again: {status}"
    );
    Ok(())
}

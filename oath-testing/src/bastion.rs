//! A stand-in for Bastion which knows one account's roles.

use std::sync::{Arc, Mutex};

use axum::extract::Path;
use axum::response::IntoResponse as _;
use axum::routing::get;
use axum::{Json, Router};
use http::{HeaderMap, StatusCode, header};
use tokio::net::TcpListener;

use crate::jwt::KeySet;

/// The client which may ask about accounts.
pub const CLIENT_ID: &str = "gateway";

/// The secret of [`CLIENT_ID`].
pub const CLIENT_SECRET: &str = "hunter2";

/// A Bastion where `account` has `role` in the client [`CLIENT_ID`], and everyone else is
/// inactive. Returns its issuer.
///
/// It has a discovery document and a JWKS, so that apps can start, but nobody can sign in with it.
pub async fn bastion(account: impl ToString, role: &str) -> String {
    bastion_with_role(account, Arc::new(Mutex::new(role.to_owned()))).await
}

/// As [`bastion`], but `account` has whichever role is in `role` when Bastion is asked.
pub async fn bastion_with_role(account: impl ToString, role: Arc<Mutex<String>>) -> String {
    let account = account.to_string();
    let answer = async move |headers: HeaderMap, Path((client, asked)): Path<(String, String)>| {
        // `gateway:hunter2`
        let expected = "Basic Z2F0ZXdheTpodW50ZXIy";
        if client != CLIENT_ID
            || headers
                .get(header::AUTHORIZATION)
                .is_none_or(|sent| sent != expected)
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let active = asked == account;
        let roles = if active {
            vec![role.lock().unwrap().clone()]
        } else {
            Vec::new()
        };
        Json(serde_json::json!({ "active": active, "grants": [], "roles": roles })).into_response()
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let metadata = Json(serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/api/oauth/token"),
        "jwks_uri": format!("{issuer}/.well-known/jwks.json"),
    }));
    let jwks = Json(KeySet::keys().jwks());
    let router = Router::new()
        .route(
            "/api/clients/{client}/accounts/{account}/grants",
            get(answer),
        )
        .route(
            "/.well-known/openid-configuration",
            get(async move || metadata),
        )
        .route("/.well-known/jwks.json", get(async move || jwks));
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    issuer
}

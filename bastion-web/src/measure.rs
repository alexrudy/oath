//! What Bastion measures, for Prometheus to scrape. `reference/METRICS.md` lists it.
//!
//! Everything goes through the [`metrics`] facade, which does nothing until the server
//! installs an exporter.
//!
//! Labels come from small, fixed sets, or from what an administrator named. Nothing a caller
//! sends becomes a label, because every value is kept in memory until Bastion restarts. Nobody
//! signs in to read the metrics, so no label says who someone is.

use std::time::{Duration, Instant};

use axum::extract::{MatchedPath, Request};
use axum::middleware::Next;
use axum::response::Response;
use http::Method;
use metrics::{
    Unit, counter, describe_counter, describe_gauge, describe_histogram, gauge, histogram,
};
use oath_types::token::OAuthErrorCode;

use crate::error::Error;

const BUILD_INFO: &str = "bastion_build_info";
const HTTP_REQUESTS: &str = "bastion_http_requests_total";
const HTTP_REQUEST_SECONDS: &str = "bastion_http_request_seconds";
const SIGN_INS: &str = "bastion_sign_ins_total";
const TOKEN_REQUESTS: &str = "bastion_token_requests_total";
const EXCHANGE_REFUSALS: &str = "bastion_exchange_refusals_total";
const ISSUER_KEY_FETCHES: &str = "bastion_issuer_key_fetches_total";
const EXPIRATION: &str = "bastion_expiration_timestamp_seconds";
const KEY_ROTATION: &str = "bastion_signing_key_rotation_timestamp_seconds";
const CEILING_FILE_ERRORS: &str = "bastion_ceiling_file_errors";
const AUDIT_ENTRIES: &str = "bastion_audit_entries_total";

/// Say what each metric means, to whatever exporter is installed.
pub fn describe() {
    describe_gauge!(BUILD_INFO, "Always 1: the labels say which build runs");
    describe_counter!(HTTP_REQUESTS, "Requests answered");
    describe_histogram!(
        HTTP_REQUEST_SECONDS,
        Unit::Seconds,
        "Time until a response began"
    );
    describe_counter!(SIGN_INS, "Attempts by people to sign in");
    describe_counter!(TOKEN_REQUESTS, "Requests to the token endpoint");
    describe_counter!(
        EXCHANGE_REFUSALS,
        "Trusted publishers' token exchanges refused, by the check which failed"
    );
    describe_counter!(
        ISSUER_KEY_FETCHES,
        "Times the keys of a trusted issuer were fetched"
    );
    describe_counter!(AUDIT_ENTRIES, "Audit entries which services sent");
    describe_gauge!(
        EXPIRATION,
        Unit::Seconds,
        "When an API token, a client token, a registrar or its credential stops working"
    );
    describe_gauge!(
        KEY_ROTATION,
        Unit::Seconds,
        "When the signing keys are next due to rotate"
    );
    describe_gauge!(
        CEILING_FILE_ERRORS,
        "Ceiling files and keys which are left out because of a mistake"
    );
}

/// Which build runs.
pub fn build_info(version: &'static str, revision: &'static str) {
    gauge!(BUILD_INFO, "version" => version, "revision" => revision).set(1.0);
}

/// The method, unless it is one which only a caller made up.
fn method(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::HEAD => "HEAD",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::PATCH => "PATCH",
        Method::DELETE => "DELETE",
        Method::OPTIONS => "OPTIONS",
        _ => "other",
    }
}

/// Middleware which measures requests, until the response begins.
pub async fn requests(request: Request, next: Next) -> Response {
    let began = Instant::now();
    let method = method(request.method());
    // The template, as paths are for a caller to choose, and some hold a secret.
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("<unmatched>", MatchedPath::as_str)
        .to_owned();
    let response = next.run(request).await;
    histogram!(HTTP_REQUEST_SECONDS, "method" => method, "route" => route.clone())
        .record(began.elapsed());
    let status = response.status().as_u16().to_string();
    counter!(HTTP_REQUESTS, "method" => method, "route" => route, "status" => status).increment(1);
    response
}

/// What became of audit entries which a service sent.
#[derive(Debug, Clone, Copy)]
pub enum AuditEntries {
    /// They are new in the log.
    Recorded,
    /// They were in the log already.
    Repeated,
    /// They can't be recorded.
    Refused,
    /// The client has sent too many, and is to send them later.
    Limited,
}

/// The service of `client`, which an administrator lets add to the log, sent entries.
pub fn audit_entries(client: &str, result: AuditEntries, count: usize) {
    if count == 0 {
        return;
    }
    let result = match result {
        AuditEntries::Recorded => "recorded",
        AuditEntries::Repeated => "repeated",
        AuditEntries::Refused => "refused",
        AuditEntries::Limited => "limited",
    };
    counter!(AUDIT_ENTRIES, "client" => client.to_owned(), "result" => result)
        .increment(count as u64);
}

/// How a person signs in.
#[derive(Debug, Clone, Copy)]
pub enum SignIn {
    /// With a password.
    Password,
    /// With a passkey.
    Passkey,
    /// From an approved machine on the tailnet.
    Tailscale,
}

/// What came of an attempt to sign in.
#[derive(Debug, Clone, Copy)]
pub enum SignInResult {
    /// Signed in.
    Ok,
    /// The credential was not accepted, or the account may not sign in.
    Refused,
    /// Too many wrong passwords came before it, so it was not checked.
    Limited,
    /// Bastion could not check it.
    Error,
}

impl From<&Error> for SignInResult {
    fn from(error: &Error) -> Self {
        if error.status_code().is_server_error() {
            Self::Error
        } else {
            Self::Refused
        }
    }
}

/// Somebody tried to sign in.
pub fn sign_in(how: SignIn, result: impl Into<SignInResult>) {
    let method = match how {
        SignIn::Password => "password",
        SignIn::Passkey => "passkey",
        SignIn::Tailscale => "tailscale",
    };
    let result = match result.into() {
        SignInResult::Ok => "ok",
        SignInResult::Refused => "refused",
        SignInResult::Limited => "limited",
        SignInResult::Error => "error",
    };
    counter!(SIGN_INS, "method" => method, "result" => result).increment(1);
}

/// The token endpoint answered a request for `grant`, with an error if there was one.
pub fn token_request(grant: &'static str, error: Option<&Error>) {
    let result = match error.map(Error::oauth_error_code) {
        None => "ok".to_owned(),
        Some(OAuthErrorCode::Other(_)) => "other".to_owned(),
        Some(code) => code.as_str().to_owned(),
    };
    counter!(TOKEN_REQUESTS, "grant" => grant, "result" => result).increment(1);
}

/// A trusted publisher's exchange failed the check named `stage`.
pub fn exchange_refused(stage: &'static str) {
    counter!(EXCHANGE_REFUSALS, "stage" => stage).increment(1);
}

/// The keys of the configured `issuer` were asked for.
pub fn issuer_key_fetch(issuer: impl ToString, ok: bool) {
    let outcome = if ok { "ok" } else { "failed" };
    counter!(ISSUER_KEY_FETCHES, "issuer" => issuer.to_string(), "outcome" => outcome).increment(1);
}

/// Something stops working at `at`, in seconds since the epoch. `client` is the id of
/// the one a client token is for, and `registrar` the one a credential belongs to. Each is
/// empty for anything else.
pub fn expiration(
    kind: &'static str,
    id: String,
    name: String,
    client: String,
    registrar: String,
    at: i64,
) {
    gauge!(
        EXPIRATION,
        "kind" => kind,
        "id" => id,
        "name" => name,
        "client" => client,
        "registrar" => registrar,
    )
    .set(at as f64);
}

/// The signing keys are due to rotate `interval` after the newest was made, at `created_at`
/// in milliseconds since the epoch.
pub fn key_rotation(created_at: i64, interval: Duration) {
    gauge!(KEY_ROTATION).set(created_at as f64 / 1000.0 + interval.as_secs_f64());
}

/// How many ceiling files and keys are left out because of a mistake.
pub fn ceiling_file_errors(count: usize) {
    gauge!(CEILING_FILE_ERRORS).set(count as f64);
}

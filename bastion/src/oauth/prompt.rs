//! What an app asks of the sign-in behind an authorization request: `prompt` and `max_age`
//! (OpenID Connect Core section 3.1.2.1).
//!
//! When a request needs a newer sign-in than the person has, they are sent to the login page,
//! and come back to the same request. A cookie remembers when the request was made, so that
//! coming back is enough only after signing in, and so that nobody is asked twice.
//!
//! Bastion's own pages which need a recent sign-in use the same cookie (see
//! `crate::server::render_errors`).
//!
//! Any way of signing in counts. One with Tailscale takes a click on the login page, but any
//! process on the approved machine could do the same (see `reference/TAILSCALE.md`).
//!
//! The parameters are in a URL which the person's browser holds, so whoever has the browser
//! can remove them. An app which relies on them must check the ID token's `auth_time`, which
//! says when the person signed in whatever became of the request.

use axum_extra::extract::PrivateCookieJar;
use axum_extra::extract::cookie::{Cookie, Key, SameSite};
use data_encoding::BASE64URL_NOPAD;
use jiff::Timestamp;
use sha2::{Digest as _, Sha256};
use time::Duration;

use crate::auth::middleware::AuthenticatedUser;

/// The pages a request asks for, or asks not to be shown.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Prompt {
    /// Show nothing: answer the app with an error instead.
    pub none: bool,
    /// Sign in again. `select_account` is the same, since signing in is how Bastion lets a
    /// person choose an account.
    pub login: bool,
    /// Ask for consent, even if the app is approved already.
    pub consent: bool,
}

impl Prompt {
    /// Read the space-separated `prompt` parameter. The error says what is wrong with it.
    pub fn parse(prompt: Option<&str>) -> Result<Self, &'static str> {
        let mut asked = Self::default();
        for value in prompt.unwrap_or_default().split_ascii_whitespace() {
            match value {
                "none" => asked.none = true,
                "login" | "select_account" => asked.login = true,
                "consent" => asked.consent = true,
                _ => return Err("prompt has a value which is not supported"),
            }
        }
        if asked.none && (asked.login || asked.consent) {
            return Err("prompt=none cannot be combined with another value");
        }
        Ok(asked)
    }
}

/// How new a sign-in a request needs.
#[derive(Debug, Clone, Copy)]
pub struct Freshness {
    /// Newer than the request itself.
    pub login: bool,
    /// At most this many seconds old.
    pub max_age: Option<u64>,
}

impl Freshness {
    /// Whether the request says anything about the sign-in.
    pub fn is_required(self) -> bool {
        self.login || self.max_age.is_some()
    }

    /// Whether the person's sign-in will do. `asked_at` is when they were sent to sign in for
    /// this request, if they were: a sign-in since then always will. Both are whole seconds, so
    /// one made in the same second, just before, counts too.
    pub fn is_met(
        self,
        user: &AuthenticatedUser,
        asked_at: Option<Timestamp>,
        now: Timestamp,
    ) -> bool {
        if !self.is_required() {
            return true;
        }
        let signed_in_at = user.authenticated_at();
        if asked_at.is_some_and(|asked_at| signed_in_at >= asked_at) {
            return true;
        }
        let age = u64::try_from(now.duration_since(signed_in_at).as_secs()).unwrap_or(0);
        !self.login && self.max_age.is_none_or(|max_age| age <= max_age)
    }
}

/// The cookie which remembers the request a person was sent to sign in for.
const SIGN_IN_REQUEST_COOKIE: &str = "bastion-sign-in-request";

/// How long a person has to sign in and answer the request, before they are asked again.
const SIGN_IN_REQUEST_LIFETIME: Duration = Duration::minutes(15);

/// Remember that the request for `target` (a path and query) needs a sign-in newer than `now`.
pub fn request_sign_in(
    jar: PrivateCookieJar<Key>,
    target: &str,
    now: Timestamp,
    secure: bool,
) -> PrivateCookieJar<Key> {
    // Whole seconds, as the session cookie records the sign-in.
    let value = format!("{}.{}", digest(target), now.as_second());
    jar.add(
        Cookie::build((SIGN_IN_REQUEST_COOKIE, value))
            .path("/")
            .http_only(true)
            .secure(secure)
            .same_site(SameSite::Lax)
            .max_age(SIGN_IN_REQUEST_LIFETIME)
            .build(),
    )
}

/// When the request for `target` sent this browser to sign in, if it did so lately.
pub fn sign_in_requested(
    jar: &PrivateCookieJar<Key>,
    target: &str,
    now: Timestamp,
) -> Option<Timestamp> {
    let cookie = jar.get(SIGN_IN_REQUEST_COOKIE)?;
    let (request, asked_at) = cookie.value().split_once('.')?;
    let asked_at = Timestamp::from_second(asked_at.parse().ok()?).ok()?;
    let age = now.duration_since(asked_at).as_secs();
    (request == digest(target) && age < SIGN_IN_REQUEST_LIFETIME.whole_seconds())
        .then_some(asked_at)
}

/// Forget the request, which has been answered. The same one made again needs a new sign-in.
pub fn sign_in_answered(jar: PrivateCookieJar<Key>) -> PrivateCookieJar<Key> {
    if jar.get(SIGN_IN_REQUEST_COOKIE).is_none() {
        return jar;
    }
    jar.remove(Cookie::build(SIGN_IN_REQUEST_COOKIE).path("/"))
}

/// Stands for a request in the cookie, which has no room for a long one.
fn digest(target: &str) -> String {
    BASE64URL_NOPAD.encode(&Sha256::digest(target))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_is_a_list() {
        assert_eq!(Prompt::parse(None), Ok(Prompt::default()));
        assert_eq!(Prompt::parse(Some("")), Ok(Prompt::default()));
        assert_eq!(
            Prompt::parse(Some("consent login")),
            Ok(Prompt {
                none: false,
                login: true,
                consent: true
            })
        );
        assert!(Prompt::parse(Some("none consent")).is_err());
        assert!(Prompt::parse(Some("LOGIN")).is_err());
    }

    #[test]
    fn a_sign_in_request_is_for_one_target_and_runs_out() {
        let now = Timestamp::from_second(1_000_000).unwrap();
        let jar = PrivateCookieJar::new(Key::generate());
        let jar = request_sign_in(jar, "/authorize?a", now, false);

        assert_eq!(sign_in_requested(&jar, "/authorize?a", now), Some(now));
        assert_eq!(sign_in_requested(&jar, "/authorize?b", now), None);
        let later = now + jiff::SignedDuration::from_mins(15);
        assert_eq!(sign_in_requested(&jar, "/authorize?a", later), None);
        assert_eq!(
            sign_in_requested(&sign_in_answered(jar), "/authorize?a", now),
            None
        );
    }
}

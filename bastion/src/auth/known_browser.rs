//! Browsers which have signed in to an account with its password before.
//!
//! Wrong passwords are counted per account, so anyone who knows an address can use up the
//! guesses. A browser which has signed in before gets a count of its own, so a stranger
//! cannot lock it out. It proves nothing else: the person still needs their password.
//!
//! A browser remembers one account, the last which signed in with a password.

use axum_extra::extract::PrivateCookieJar;
use axum_extra::extract::cookie::{Cookie, Key, SameSite};
use data_encoding::BASE64URL_NOPAD;
use jiff::Timestamp;
use sha2::{Digest as _, Sha256};
use time::Duration;
use uuid::Uuid;

use crate::models::account::normalize_email;
use crate::models::{Account, AccountId};
use crate::passwords::PasswordHash;

/// The name of the cookie. It is not the session's, and signing out leaves it.
const COOKIE_NAME: &str = "bastion-known-browser";

/// How long a browser is known after it signs in. The server refuses an older cookie,
/// whatever the browser did with it.
const LIFETIME: Duration = Duration::days(90);

/// Whose wrong passwords are counted together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Guesser {
    /// Every browser which has not signed in before to the account with this email. By the email
    /// and not the account, because one without an account must be locked in the same way, or
    /// the lock would say which emails have one.
    Stranger(EmailDigest),
    /// One browser which has.
    Known(Uuid),
    /// Whoever holds a session of the account, and is asked for its password again. The
    /// session tells them from a stranger, so guesses on the login page cannot stop the
    /// owner changing their password.
    SignedIn(AccountId),
}

/// A digest of an email, in the form accounts are looked up by. It takes the same space however
/// long the typed address is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EmailDigest([u8; 32]);

impl EmailDigest {
    fn new(email: &str) -> Self {
        Self(Sha256::digest(normalize_email(email)).into())
    }
}

impl Guesser {
    /// Who is guessing the password for `email`, by the cookie of the request. `account` is the
    /// one with that email, if there is one.
    pub fn identify(
        jar: &PrivateCookieJar<Key>,
        email: &str,
        account: Option<&Account>,
        now: Timestamp,
    ) -> Self {
        match account.and_then(|account| read(jar, account, now)) {
            Some(browser) => Self::Known(browser),
            None => Self::Stranger(EmailDigest::new(email)),
        }
    }
}

/// The cookie which makes a browser known to an account with this password.
///
/// The value is `browser.account.time.password`. The last is a digest of the password's
/// hash, so that a changed password makes every browser a stranger again.
pub fn cookie(
    account: AccountId,
    password: &PasswordHash,
    now: Timestamp,
    secure: bool,
) -> Cookie<'static> {
    let value = format!(
        "{}.{account}.{}.{}",
        Uuid::now_v7(),
        now.as_second(),
        digest(password)
    );
    Cookie::build((COOKIE_NAME, value))
        // Only signing in reads it.
        .path("/login")
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Lax)
        .max_age(LIFETIME)
        .build()
}

fn read(jar: &PrivateCookieJar<Key>, account: &Account, now: Timestamp) -> Option<Uuid> {
    let cookie = jar.get(COOKIE_NAME)?;
    let mut parts = cookie.value().split('.');
    let browser = parts.next()?.parse().ok()?;
    let known_to: AccountId = parts.next()?.parse().ok()?;
    let since = Timestamp::from_second(parts.next()?.parse().ok()?).ok()?;
    let password = parts.next()?;

    let good = known_to == account.id
        && now.duration_since(since).as_secs() < LIFETIME.whole_seconds()
        && account
            .password
            .as_ref()
            .is_some_and(|hash| digest(hash) == password);
    good.then_some(browser)
}

fn digest(password: &PasswordHash) -> String {
    BASE64URL_NOPAD.encode(&Sha256::digest(password.as_phc()))
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;

    use super::*;

    const OLD: &str = "$argon2id$v=19$m=16,t=2,p=1$b2xkc2FsdDE$AAAAAAAAAAAAAAAAAAAAAA";
    const NEW: &str = "$argon2id$v=19$m=16,t=2,p=1$bmV3c2FsdDE$AAAAAAAAAAAAAAAAAAAAAA";

    fn hash(phc: &str) -> PasswordHash {
        PasswordHash::from_phc(phc.to_owned()).unwrap()
    }

    fn account() -> Account {
        let mut account = Account::new("alice@example.com".into());
        account.password = Some(hash(OLD));
        account
    }

    fn jar(account: &Account, now: Timestamp) -> PrivateCookieJar<Key> {
        let password = account.password.as_ref().unwrap();
        PrivateCookieJar::new(Key::generate()).add(cookie(account.id, password, now, true))
    }

    #[test]
    fn a_browser_is_known_only_to_the_account_it_signed_in_to() {
        let now = Timestamp::now();
        let (alice, bob) = (account(), account());
        let jar = jar(&alice, now);

        assert!(matches!(
            Guesser::identify(&jar, &alice.email, Some(&alice), now),
            Guesser::Known(_)
        ));
        assert_eq!(
            Guesser::identify(&jar, "bob@example.com", Some(&bob), now),
            Guesser::identify(&jar, " Bob@Example.com", None, now)
        );
    }

    #[test]
    fn a_new_password_makes_the_browser_a_stranger() {
        let now = Timestamp::now();
        let mut alice = account();
        let jar = jar(&alice, now);
        alice.password = Some(hash(NEW));

        assert_eq!(read(&jar, &alice, now), None);
    }

    #[test]
    fn a_browser_is_known_for_90_days() {
        let now = Timestamp::now();
        let alice = account();
        let jar = jar(&alice, now);
        let after = |seconds: i64| now + SignedDuration::from_secs(90 * 24 * 3600 + seconds);

        assert!(read(&jar, &alice, after(-1)).is_some());
        assert!(read(&jar, &alice, after(1)).is_none());
    }

    #[test]
    fn a_malformed_cookie_is_a_stranger() {
        let alice = account();
        for value in ["", "x", "a.b.c.d", &alice.id.to_string()] {
            let jar = PrivateCookieJar::new(Key::generate())
                .add(Cookie::new(COOKIE_NAME, value.to_owned()));
            assert_eq!(read(&jar, &alice, Timestamp::now()), None, "{value}");
        }
    }
}

//! Device authorization grants (RFC 8628)

use std::time::Duration;

use data_encoding::HEXLOWER;
use jiff::Timestamp;
use oath_types::ScopeSet;
use rand::RngExt as _;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use sha2::{Digest as _, Sha256};

use crate::models::{AccountId, DeviceCode, UserCode};

/// The letters of a user code: no vowels, so a code spells no word, and nothing a person
/// confuses with a digit. A person types it from one screen into another.
const USER_CODE_ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";

/// Letters in a user code. With [`USER_CODE_ALPHABET`] that is about 2.6e10 codes.
const USER_CODE_LEN: usize = 8;

/// Characters in a device code, which only the device ever sees.
const DEVICE_CODE_LEN: usize = 40;

/// How much longer a device waits between polls each time it is told to slow down
/// (RFC 8628 section 3.5).
pub const SLOW_DOWN_STEP: Duration = Duration::from_secs(5);

/// A new device code: a bearer secret which the device polls with.
pub fn generate_device_code() -> DeviceCode {
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = UnwrapErr(SysRng);
    (0..DEVICE_CODE_LEN)
        .map(|_| CHARSET[rng.random_range(0..CHARSET.len())] as char)
        .collect::<String>()
        .into()
}

/// A new user code, in the form it is stored: letters only, no separator. Show it with
/// [`display_user_code`].
pub fn generate_user_code() -> UserCode {
    let mut rng = UnwrapErr(SysRng);
    (0..USER_CODE_LEN)
        .map(|_| USER_CODE_ALPHABET[rng.random_range(0..USER_CODE_ALPHABET.len())] as char)
        .collect::<String>()
        .into()
}

/// A user code as a person reads it: `BCDF-GHJK`.
pub fn display_user_code(user_code: &UserCode) -> String {
    let user_code = user_code.reveal();
    let (head, tail) = user_code.split_at(user_code.len() / 2);
    format!("{head}-{tail}")
}

/// What a person typed, as a stored user code. Case, spaces and hyphens do not matter.
/// Returns `None` if what is left cannot be a user code.
pub fn normalize_user_code(typed: &str) -> Option<UserCode> {
    let code: String = typed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (code.len() == USER_CODE_LEN && code.bytes().all(|b| USER_CODE_ALPHABET.contains(&b)))
        .then(|| code.into())
}

/// What is stored in place of a device code. The code is a bearer secret, so a copy of
/// the database does not hold a code which can be used.
pub fn hash_device_code(device_code: &DeviceCode) -> String {
    HEXLOWER.encode(&Sha256::digest(device_code.reveal().as_bytes()))
}

/// What the person has decided about a device's request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceStatus {
    /// Nobody has answered yet.
    Pending,

    /// The account allowed the device.
    Approved(AccountId),

    /// The person refused.
    Denied,
}

/// A device's request for access, waiting for a person to answer it on another screen.
#[derive(Debug, Clone)]
pub struct DeviceGrant {
    /// [`hash_device_code`] of the device code
    pub device_code_hash: String,

    /// The code the person types, as stored (see [`normalize_user_code`])
    pub user_code: UserCode,

    /// The client the device is running
    pub client_id: String,

    /// What the device asked for
    pub scope: Option<ScopeSet>,

    /// The resources (RFC 8707) the device asked for tokens for
    pub resources: Vec<String>,

    /// Whether anyone has answered
    pub status: DeviceStatus,

    /// When the device asked
    pub created_at: Timestamp,

    /// When neither code works any more
    pub expires_at: Timestamp,

    /// The least time the device may wait between polls. It grows when the device polls
    /// too fast.
    pub interval: Duration,

    /// When the device last polled
    pub last_polled: Option<Timestamp>,
}

impl DeviceGrant {
    /// A request which nobody has answered.
    pub fn new(
        device_code: &DeviceCode,
        user_code: UserCode,
        client_id: String,
        scope: Option<ScopeSet>,
        ttl: Duration,
        interval: Duration,
        now: Timestamp,
    ) -> Self {
        Self {
            device_code_hash: hash_device_code(device_code),
            user_code,
            client_id,
            scope,
            resources: Vec::new(),
            status: DeviceStatus::Pending,
            created_at: now,
            expires_at: now + ttl,
            interval,
            last_polled: None,
        }
    }

    /// Whether the codes have run out.
    pub fn is_expired(&self, now: Timestamp) -> bool {
        now > self.expires_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_codes_use_only_the_alphabet() {
        for _ in 0..200 {
            let code = generate_user_code();
            let shown = display_user_code(&code);
            let code = code.reveal();
            assert_eq!(code.len(), USER_CODE_LEN);
            assert!(code.bytes().all(|b| USER_CODE_ALPHABET.contains(&b)));
            assert_eq!(
                normalize_user_code(&shown).as_ref().map(UserCode::reveal),
                Some(code)
            );
        }
    }

    #[test]
    fn user_codes_differ() {
        let codes: std::collections::HashSet<_> = (0..100)
            .map(|_| generate_user_code().reveal().to_owned())
            .collect();
        assert!(codes.len() > 95, "{} distinct codes of 100", codes.len());
    }

    #[test]
    fn a_user_code_is_shown_in_two_halves() {
        assert_eq!(
            display_user_code(&UserCode::from("BCDFGHJK".to_owned())),
            "BCDF-GHJK"
        );
    }

    #[test]
    fn typing_a_user_code_forgives_case_spaces_and_hyphens() {
        for typed in [
            "BCDF-GHJK",
            "bcdf-ghjk",
            " bcdf ghjk ",
            "BCDFGHJK",
            "bc-df-gh-jk",
        ] {
            assert_eq!(
                normalize_user_code(typed).as_ref().map(UserCode::reveal),
                Some("BCDFGHJK"),
                "{typed:?}"
            );
        }
    }

    #[test]
    fn what_cannot_be_a_user_code_is_not_one() {
        for typed in [
            "",
            "BCDF",
            "BCDF-GHJ",
            "BCDF-GHJKL",
            "BCDF-GHJA",
            "BCDF-GHJ1",
            "BCDF_GHJK",
            "BCDF-GHJ\u{4b}\u{4b}",
        ] {
            assert!(normalize_user_code(typed).is_none(), "{typed:?}");
        }
    }

    #[test]
    fn device_codes_are_long_and_differ() {
        let a = generate_device_code();
        let b = generate_device_code();
        let (a, b) = (a.reveal(), b.reveal());
        assert_eq!(a.len(), DEVICE_CODE_LEN);
        assert_ne!(a, b);
        assert!(a.bytes().all(|b| b.is_ascii_alphanumeric()));
    }

    #[test]
    fn a_device_code_is_stored_as_its_hash() {
        let hash = hash_device_code(&DeviceCode::from("secret".to_owned()));
        assert_eq!(hash.len(), 64);
        assert!(!hash.contains("secret"));
        assert_eq!(
            hash,
            hash_device_code(&DeviceCode::from("secret".to_owned()))
        );
        assert_ne!(
            hash,
            hash_device_code(&DeviceCode::from("Secret".to_owned()))
        );

        let grant = DeviceGrant::new(
            &DeviceCode::from("secret".to_owned()),
            UserCode::from("BCDFGHJK".to_owned()),
            "cli".into(),
            None,
            Duration::from_secs(60),
            Duration::from_secs(5),
            Timestamp::now(),
        );
        assert_eq!(grant.device_code_hash, hash);
        assert_eq!(grant.status, DeviceStatus::Pending);
        assert!(!grant.is_expired(grant.created_at));
    }

    #[test]
    fn a_grant_expires() {
        let mut grant = DeviceGrant::new(
            &DeviceCode::from("secret".to_owned()),
            UserCode::from("BCDFGHJK".to_owned()),
            "cli".into(),
            None,
            Duration::from_secs(60),
            Duration::from_secs(5),
            Timestamp::now(),
        );
        grant.expires_at = grant.created_at - Duration::from_secs(1);
        assert!(grant.is_expired(grant.created_at));
    }
}

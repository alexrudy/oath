//! Opaque bearer credentials: a prefix which says what kind each is, and 32 random bytes.
//!
//! The database keeps only the SHA-256 of one, which is enough for 256 random bits and cheap to
//! compute on every request. API tokens, registrars' credentials and client tokens are made
//! this way.

use std::time::Duration;

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use rand::TryRng as _;
use rand::rngs::SysRng;
use secret::Secret;
use sha2::{Digest as _, Sha256};

use crate::error::{Error, Result};

/// The shortest life a token may be given.
const MIN_TTL: Duration = Duration::from_secs(60);

/// The longest name a token may have, in characters.
const MAX_NAME: usize = 100;

/// A new credential: the prefix, then 32 random bytes as base64url.
pub fn generate(prefix: &str) -> Result<Secret> {
    let mut bytes = [0_u8; 32];
    SysRng
        .try_fill_bytes(&mut bytes)
        .map_err(|error| Error::internal(format!("No randomness: {error}")))?;
    Ok(Secret::from(format!(
        "{prefix}{}",
        BASE64URL_NOPAD.encode(&bytes)
    )))
}

/// What is stored of a credential: the SHA-256 of the whole string, in hex.
pub fn hash(token: &str) -> String {
    HEXLOWER.encode(&Sha256::digest(token.as_bytes()))
}

/// The label a person gave a token, trimmed, if it is one which can be shown in a list.
pub fn check_name(name: &str) -> Result<&str> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(Error::invalid_request(format!(
            "a name of 1 to {MAX_NAME} characters is needed"
        )));
    }
    Ok(name)
}

/// How long a token is to last: what was asked for, if it is from a minute to `max`, or
/// `default` if nothing was. A server which allows less than the default gives what it allows.
pub fn check_ttl(
    requested: Option<Duration>,
    default: Duration,
    max: Duration,
) -> Result<Duration> {
    let ttl = requested.unwrap_or_else(|| default.min(max));
    if ttl < MIN_TTL || ttl > max {
        return Err(Error::invalid_request(format!(
            "ttl must be from {} to {}",
            humantime::format_duration(MIN_TTL),
            humantime::format_duration(max),
        )));
    }
    Ok(ttl)
}

/// A lifetime as a person writes it, such as `30d`. Blank is none.
pub fn parse_ttl(ttl: Option<&str>) -> Result<Option<Duration>> {
    ttl.map(str::trim)
        .filter(|ttl| !ttl.is_empty())
        .map(|ttl| {
            humantime::parse_duration(ttl)
                .map_err(|_| Error::invalid_request("ttl is a duration, such as 30d"))
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_credential_is_the_prefix_and_43_characters_of_base64url() {
        let token = generate("test_").unwrap();
        let random = token.revealed().strip_prefix("test_").expect("the prefix");

        assert_eq!(random.len(), 43);
        assert_eq!(BASE64URL_NOPAD.decode(random.as_bytes()).unwrap().len(), 32);
        assert_ne!(token.revealed(), generate("test_").unwrap().revealed());
    }

    #[test]
    fn the_hash_is_of_the_whole_credential() {
        // SHA-256 of "abc", from FIPS 180-2.
        assert_eq!(
            hash("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}

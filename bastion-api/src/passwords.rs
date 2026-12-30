//! The secrets a person types: passwords and registration codes.
//!
//! Hashing and generating them is the server's business, and is not here.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::ZeroizeOnDrop;

/// A plain-text password. It is redacted from `Debug` and zeroed when dropped.
#[derive(Serialize, Deserialize, ZeroizeOnDrop, Clone)]
pub struct Password(String);

impl AsRef<str> for Password {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Password(****)")
    }
}

impl From<String> for Password {
    fn from(value: String) -> Self {
        Password(value)
    }
}

impl Password {
    /// The fewest characters a new password may have. A password from before this rule still
    /// signs in.
    pub const MIN_LENGTH: usize = 12;

    /// Whether this is too short for a new password. Characters are counted, not bytes.
    pub fn is_too_short(&self) -> bool {
        self.0.chars().count() < Self::MIN_LENGTH
    }

    /// Whether two passwords are the same.
    pub fn matches(&self, other: &Password) -> bool {
        self.0 == other.0
    }
}

/// The short code which goes with a registration link.
///
/// It is written as two groups of four, `ABCD-EFGH`. When read, case and anything
/// outside [`Passcode::CHARSET`] are ignored.
#[derive(Serialize, Deserialize, ZeroizeOnDrop, Clone)]
#[serde(into = "String", from = "Password")]
pub struct Passcode([u8; 8]);

impl Passcode {
    /// The characters a code is made of: none which are easily mistaken for another.
    pub const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    /// How many characters a code has.
    pub const LEN: usize = 8;

    /// The characters of the code, without the separator.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Passcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Passcode(****)")
    }
}

impl fmt::Display for Passcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let start = String::from_utf8_lossy(&self.0[..4]);
        let end = String::from_utf8_lossy(&self.0[4..]);
        write!(f, "{}-{}", start, end)
    }
}

impl From<Passcode> for String {
    fn from(value: Passcode) -> Self {
        value.to_string()
    }
}

impl From<Password> for Passcode {
    fn from(value: Password) -> Self {
        let mut bytes = [0u8; Self::LEN];
        for (i, c) in value
            .0
            .bytes()
            .map(|b| b.to_ascii_uppercase())
            .filter(|b| Self::CHARSET.contains(b))
            .enumerate()
            .take(Self::LEN)
        {
            bytes[i] = c;
        }
        Passcode(bytes)
    }
}

impl From<Passcode> for Password {
    fn from(value: Passcode) -> Self {
        Password(String::from_utf8_lossy(&value.0).to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_survives_being_written_and_read() {
        let code: Passcode = serde_json::from_str(r#""abcd efgh""#).unwrap();
        let written = serde_json::to_string(&code).unwrap();

        assert_eq!(written, r#""ABCD-EFGH""#);
        let read: Passcode = serde_json::from_str(&written).unwrap();
        assert_eq!(read.as_bytes(), code.as_bytes());
    }

    #[test]
    fn secrets_are_not_shown() {
        let password = Password::from("ABCDEFGH".to_string());
        assert_eq!(format!("{password:?}"), "Password(****)");
        assert_eq!(format!("{:?}", Passcode::from(password)), "Passcode(****)");
    }
}

use std::{fmt, sync::LazyLock};

use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version};
use der::zeroize::ZeroizeOnDrop;
use rand::RngExt as _;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use serde::{Deserialize, Serialize};

#[derive(Debug)]
pub enum PasswordError {
    Invalid,
    Internal(String),
}

#[derive(Clone, Deserialize, Serialize)]
pub struct PasswordHash(String);

impl fmt::Debug for PasswordHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PasswordHash(****)")
    }
}

static ARGON2: LazyLock<Argon2<'static>> = LazyLock::new(|| {
    if cfg!(any(test, feature = "testing")) {
        let params = Params::new(
            8, // memory cost in KiB
            1, // iterations
            1, // parallelism
            None,
        )
        .unwrap();

        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
    } else {
        Argon2::default()
    }
});

impl PasswordHash {
    fn new(password: &[u8]) -> Result<Self, crate::error::Error> {
        let password_hash = ARGON2
            .hash_password(password)
            .map_err(|e| crate::error::Error::internal(e.to_string()))?
            .to_string();
        Ok(PasswordHash(password_hash))
    }

    /// Rebuild a hash from its stored PHC string (e.g. `$argon2id$v=19$...`).
    ///
    /// The string is parsed, so a corrupt stored value is rejected when it is
    /// loaded rather than later, when someone tries to verify against it.
    pub fn from_phc(phc: String) -> Result<Self, PasswordError> {
        argon2::PasswordHash::new(&phc)
            .map_err(|e| PasswordError::Internal(format!("Invalid password hash: {}", e)))?;
        Ok(PasswordHash(phc))
    }

    /// The PHC string form of this hash, for storage.
    ///
    /// This is not the password, but it is what an attacker would need to
    /// brute-force it: do not log it.
    pub fn as_phc(&self) -> &str {
        &self.0
    }

    pub fn verify_code(&self, code: &Passcode) -> Result<(), PasswordError> {
        let parsed_hash = argon2::PasswordHash::new(&self.0)
            .map_err(|e| PasswordError::Internal(format!("Invalid password hash: {}", e)))?;

        ARGON2
            .verify_password(code.as_bytes(), &parsed_hash)
            .map_err(|_| PasswordError::Invalid)?;
        Ok(())
    }

    pub fn verify(&self, password: &Password) -> Result<(), PasswordError> {
        self.verify_str(password.as_ref())
    }

    /// Verify a plaintext secret against this hash.
    pub fn verify_str(&self, password: &str) -> Result<(), PasswordError> {
        let parsed_hash = argon2::PasswordHash::new(&self.0)
            .map_err(|e| PasswordError::Internal(format!("Invalid password hash: {}", e)))?;

        ARGON2
            .verify_password(password.as_bytes(), &parsed_hash)
            .map_err(|_| PasswordError::Invalid)?;
        Ok(())
    }
}

#[cfg(test)]
impl From<String> for PasswordHash {
    fn from(value: String) -> Self {
        PasswordHash(value)
    }
}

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

impl Password {
    /// Generate a high-entropy random secret, suitable for an OAuth client secret.
    pub fn generate() -> Self {
        const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        const LEN: usize = 48;
        let mut rng = UnwrapErr(SysRng);
        let secret: String = (0..LEN)
            .map(|_| CHARSET[rng.random_range(0..CHARSET.len())] as char)
            .collect();
        Password(secret)
    }

    pub fn hash(&self) -> Result<PasswordHash, crate::error::Error> {
        PasswordHash::new(self.as_bytes())
    }

    fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub fn matches(&self, other: &Password) -> bool {
        self.0 == other.0
    }
}

#[derive(Serialize, Deserialize, ZeroizeOnDrop, Clone)]
#[serde(into = "String", from = "Password")]
pub struct Passcode([u8; 8]);

impl Passcode {
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const PASSWORD_LEN: usize = 8;

    /// Generate a random password
    pub fn generate() -> Self {
        let mut rng = UnwrapErr(SysRng);
        Passcode(
            (0..Self::PASSWORD_LEN)
                .map(|_| {
                    let idx = rng.random_range(0..Self::CHARSET.len());
                    Self::CHARSET[idx]
                })
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
        )
    }

    pub fn hash(&self) -> Result<PasswordHash, crate::error::Error> {
        PasswordHash::new(self.as_bytes())
    }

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
        let mut bytes = [0u8; 8];
        let value = value.as_bytes();
        for (i, c) in value
            .iter()
            .map(|b| b.to_ascii_uppercase())
            .filter(|b| Self::CHARSET.contains(b))
            .enumerate()
            .take(8)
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

#[cfg(any(test, feature = "testing"))]
impl From<String> for Password {
    fn from(value: String) -> Self {
        Password(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phc_string_round_trips() {
        let hash = Password::from("correct horse".to_string()).hash().unwrap();

        assert!(hash.as_phc().starts_with("$argon2"));

        let restored = PasswordHash::from_phc(hash.as_phc().to_string()).unwrap();
        assert!(restored.verify_str("correct horse").is_ok());
        assert!(matches!(
            restored.verify_str("wrong"),
            Err(PasswordError::Invalid)
        ));
    }

    #[test]
    fn corrupt_phc_string_is_rejected_on_load() {
        for corrupt in [
            "",
            "hunter2",
            "\"$argon2id$quoted\"",
            "$argon2id$v=19$truncated",
        ] {
            assert!(
                matches!(
                    PasswordHash::from_phc(corrupt.to_string()),
                    Err(PasswordError::Internal(_))
                ),
                "{corrupt:?} should not parse"
            );
        }
    }
}

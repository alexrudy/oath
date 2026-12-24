use std::{fmt, sync::LazyLock};

use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version};
pub use bastion_api::{Passcode, Password};
use rand::RngExt as _;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use serde::{Deserialize, Serialize};

/// Why a password or code was not accepted.
#[derive(Debug)]
pub enum PasswordError {
    /// It does not match.
    Invalid,
    /// It could not be checked, for example because the stored hash is malformed.
    Internal(String),
}

/// An Argon2 hash in PHC string form. Its `Debug` output hides the hash.
#[derive(Clone, Deserialize, Serialize)]
pub struct PasswordHash(String);

impl fmt::Debug for PasswordHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PasswordHash(****)")
    }
}

/// Set up password hashing now, rather than when a password is first hashed or
/// verified, so that a warning about weak parameters is logged at startup.
/// Build the password hasher now, so that the first sign-in does not wait for it.
pub fn init() {
    LazyLock::force(&ARGON2);
}

static ARGON2: LazyLock<Argon2<'static>> = LazyLock::new(|| {
    if cfg!(any(test, feature = "testing")) {
        tracing::warn!(
            "Using weak Argon2 parameters for password hashing, because this is a testing \
             build. Never use it with real passwords."
        );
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

    /// Check a one-time code against this hash.
    pub fn verify_code(&self, code: &Passcode) -> Result<(), PasswordError> {
        let parsed_hash = argon2::PasswordHash::new(&self.0)
            .map_err(|e| PasswordError::Internal(format!("Invalid password hash: {}", e)))?;

        ARGON2
            .verify_password(code.as_bytes(), &parsed_hash)
            .map_err(|_| PasswordError::Invalid)?;
        Ok(())
    }

    /// Check a password against this hash.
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

/// What the server does with a secret which a person types.
pub trait HashSecret {
    /// Hash it, for storage.
    fn hash(&self) -> Result<PasswordHash, crate::error::Error>;
}

impl HashSecret for Password {
    fn hash(&self) -> Result<PasswordHash, crate::error::Error> {
        PasswordHash::new(self.as_ref().as_bytes())
    }
}

impl HashSecret for Passcode {
    fn hash(&self) -> Result<PasswordHash, crate::error::Error> {
        PasswordHash::new(self.as_bytes())
    }
}

/// Making a new secret.
pub trait GenerateSecret {
    /// A new random secret.
    fn generate() -> Self;
}

/// `len` characters, each chosen uniformly from `charset`.
fn random_string(charset: &[u8], len: usize) -> String {
    let mut rng = UnwrapErr(SysRng);
    (0..len)
        .map(|_| charset[rng.random_range(0..charset.len())] as char)
        .collect()
}

impl GenerateSecret for Password {
    /// A high-entropy secret, suitable for an OAuth client secret.
    fn generate() -> Self {
        const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        const LEN: usize = 48;
        Password::from(random_string(CHARSET, LEN))
    }
}

impl GenerateSecret for Passcode {
    fn generate() -> Self {
        Password::from(random_string(Passcode::CHARSET, Passcode::LEN)).into()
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

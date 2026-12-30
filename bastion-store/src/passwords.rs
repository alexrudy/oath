use std::{
    fmt,
    future::Future,
    num::NonZeroUsize,
    sync::{Arc, LazyLock, Mutex, TryLockError},
};

use argon2::password_hash::phc::{Output, ParamsString, PasswordHash as Phc, Salt};
use argon2::password_hash::{self, CustomizedPasswordHasher, generate_salt};
use argon2::{Algorithm, Argon2, Block, Params, PasswordVerifier, Version};
pub use bastion_api::{Passcode, Password};
use rand::RngExt as _;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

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

/// How many hashes and verifications may run at once, one per core.
static HASH_PERMITS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| {
    let cores = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    Arc::new(Semaphore::new(cores))
});

/// The working memory for a hash which starts while no other is running. It is
/// zero-initialized, so it takes no space in the binary, and no memory until the first hash.
static MEMORY: Mutex<[Block; Params::DEFAULT_M_COST as usize]> =
    Mutex::new([const { Block::new() }; Params::DEFAULT_M_COST as usize]);

/// The capacity, in blocks, of a buffer allocated because [`MEMORY`] is in use: just over 32 MiB.
///
/// glibc serves an allocation above its `mmap` threshold with its own mapping, and unmaps it
/// when it is freed. The threshold rises as such buffers are freed, but never past 32 MiB.
/// Smaller buffers end up on the heap, where glibc may neither reuse them nor give them back.
/// Only the blocks a hash uses are ever touched, so the spare capacity is address space and not
/// memory.
const OVERFLOW_CAPACITY: usize = 33 * 1024;

/// Run `work` with `len` blocks: [`MEMORY`] if it is free and big enough, and otherwise a buffer
/// which is freed when `work` returns.
fn with_memory<T>(len: usize, work: impl FnOnce(&mut [Block]) -> T) -> T {
    let shared = match MEMORY.try_lock() {
        Ok(memory) => Some(memory),
        // Whatever a panic left behind is overwritten by the next hash.
        Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    };
    if let Some(mut memory) = shared
        && let Some(blocks) = memory.get_mut(..len)
    {
        return work(blocks);
    }
    let mut blocks = Vec::with_capacity(len.max(OVERFLOW_CAPACITY));
    blocks.resize(len, Block::new());
    work(&mut blocks)
}

/// Argon2 working in memory from [`with_memory`].
struct Hasher;

impl CustomizedPasswordHasher<Phc> for Hasher {
    type Params = Params;

    fn hash_password_customized(
        &self,
        password: &[u8],
        salt: &[u8],
        algorithm: Option<&str>,
        version: Option<u32>,
        params: Params,
    ) -> password_hash::Result<Phc> {
        let algorithm = algorithm
            .map(Algorithm::try_from)
            .transpose()?
            .unwrap_or_default();
        let version = version
            .map(Version::try_from)
            .transpose()?
            .unwrap_or_default();
        let salt = Salt::new(salt)?;
        let mut out = [0u8; Output::MAX_LENGTH];
        let out = out
            .get_mut(..params.output_len().unwrap_or(Params::DEFAULT_OUTPUT_LEN))
            .ok_or(password_hash::Error::OutputSize)?;

        let argon2 = Argon2::new(algorithm, version, params);
        with_memory(argon2.params().block_count(), |memory| {
            argon2.hash_password_into_with_memory(password, &salt, out, memory)
        })?;

        Ok(Phc {
            algorithm: algorithm.ident(),
            version: Some(version.into()),
            params: ParamsString::try_from(argon2.params())?,
            salt: Some(salt),
            hash: Some(Output::new(out)?),
        })
    }
}

/// Run `work` on the blocking pool, once a permit from `permits` is free.
///
/// The permit moves into the closure, so it is held until the work finishes even
/// if the caller stops waiting. A panic is returned as an error.
async fn run_limited<T, F>(permits: &Arc<Semaphore>, work: F) -> Result<T, String>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let permit = permits
        .clone()
        .acquire_owned()
        .await
        .map_err(|e| e.to_string())?;
    tokio::task::spawn_blocking(move || {
        // Held until `work` returns, not until the caller stops waiting.
        let _permit = permit;
        work()
    })
    .await
    .map_err(|e| e.to_string())
}

/// Run `work` on the blocking pool, limited by [`HASH_PERMITS`].
async fn run_blocking<T, F>(work: F) -> Result<T, String>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    run_limited(&HASH_PERMITS, work).await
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
    /// Hash `password`. Runs on the blocking pool: call it only through [`HashSecret`].
    fn new(password: &[u8]) -> Result<Self, crate::error::Error> {
        let password_hash = Hasher
            .hash_password_customized(
                password,
                &generate_salt(),
                None,
                None,
                ARGON2.params().clone(),
            )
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

    /// Check `secret` against this hash. Runs on the blocking pool: call it only
    /// through the async methods.
    fn check(&self, secret: &[u8]) -> Result<(), PasswordError> {
        let parsed_hash = argon2::PasswordHash::new(&self.0)
            .map_err(|e| PasswordError::Internal(format!("Invalid password hash: {}", e)))?;

        Hasher
            .verify_password(secret, &parsed_hash)
            .map_err(|_| PasswordError::Invalid)?;
        Ok(())
    }

    /// Check a one-time code against this hash.
    pub async fn verify_code(&self, code: &Passcode) -> Result<(), PasswordError> {
        let hash = self.clone();
        let code = code.clone();
        run_blocking(move || hash.check(code.as_bytes()))
            .await
            .unwrap_or_else(|e| Err(PasswordError::Internal(e)))
    }

    /// Check a password against this hash.
    pub async fn verify(&self, password: &Password) -> Result<(), PasswordError> {
        self.verify_owned(password.clone()).await
    }

    /// Verify a plaintext secret against this hash.
    pub async fn verify_str(&self, password: &str) -> Result<(), PasswordError> {
        self.verify_owned(Password::from(password.to_owned())).await
    }

    async fn verify_owned(&self, password: Password) -> Result<(), PasswordError> {
        let hash = self.clone();
        run_blocking(move || hash.check(password.as_ref().as_bytes()))
            .await
            .unwrap_or_else(|e| Err(PasswordError::Internal(e)))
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
    /// Hash it, for storage. The hashing runs on the blocking pool.
    fn hash(&self) -> impl Future<Output = Result<PasswordHash, crate::error::Error>> + Send;
}

impl HashSecret for Password {
    async fn hash(&self) -> Result<PasswordHash, crate::error::Error> {
        let password = self.clone();
        run_blocking(move || PasswordHash::new(password.as_ref().as_bytes()))
            .await
            .map_err(crate::error::Error::internal)?
    }
}

impl HashSecret for Passcode {
    async fn hash(&self) -> Result<PasswordHash, crate::error::Error> {
        let code = self.clone();
        run_blocking(move || PasswordHash::new(code.as_bytes()))
            .await
            .map_err(crate::error::Error::internal)?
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
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[tokio::test(flavor = "current_thread")]
    async fn hashing_lets_the_runtime_run_other_tasks() {
        let (ticked, waiting) = std::sync::mpsc::channel::<()>();
        // The work finishes only after another task on this runtime has run.
        let work = tokio::spawn(run_blocking(move || {
            waiting.recv_timeout(Duration::from_secs(5)).is_ok()
        }));
        tokio::spawn(async move {
            tokio::task::yield_now().await;
            let _ = ticked.send(());
        });

        assert!(
            work.await.unwrap().unwrap(),
            "the other task never ran while the work was waiting"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_more_work_runs_than_permits() {
        const PERMITS: usize = 2;
        let permits = Arc::new(Semaphore::new(PERMITS));
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let (permits, running, peak) = (permits.clone(), running.clone(), peak.clone());
                tokio::spawn(async move {
                    run_limited(&permits, move || {
                        let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(20));
                        running.fetch_sub(1, Ordering::SeqCst);
                    })
                    .await
                })
            })
            .collect();

        for task in tasks {
            task.await.unwrap().unwrap();
        }
        let peak = peak.load(Ordering::SeqCst);
        assert!(
            peak <= PERMITS,
            "{peak} ran at once, with {PERMITS} permits"
        );
    }

    #[tokio::test]
    async fn a_panicking_hash_is_an_error() {
        let permits = Arc::new(Semaphore::new(1));
        let result = run_limited(&permits, || -> bool { panic!("boom") }).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn phc_string_round_trips() {
        let hash = Password::from("correct horse".to_string())
            .hash()
            .await
            .unwrap();

        assert!(hash.as_phc().starts_with("$argon2"));

        let restored = PasswordHash::from_phc(hash.as_phc().to_string()).unwrap();
        assert!(restored.verify_str("correct horse").await.is_ok());
        assert!(matches!(
            restored.verify_str("wrong").await,
            Err(PasswordError::Invalid)
        ));
    }

    #[test]
    fn a_reused_buffer_agrees_with_the_library() {
        use argon2::PasswordHasher as _;
        // The parameters used in production, two small ones, and one too big for the buffer.
        for m_cost in [19 * 1024, 8, 1000, 20 * 1024] {
            let params = Params::new(m_cost, 2, 1, None).unwrap();
            let library = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone());
            for password in ["one", "two"] {
                let theirs = library.hash_password(password.as_bytes()).unwrap();
                assert!(Hasher.verify_password(password.as_bytes(), &theirs).is_ok());
                assert!(Hasher.verify_password(b"wrong", &theirs).is_err());
                let ours = Hasher
                    .hash_password_customized(
                        password.as_bytes(),
                        &generate_salt(),
                        None,
                        None,
                        params.clone(),
                    )
                    .unwrap();
                assert!(library.verify_password(password.as_bytes(), &ours).is_ok());
            }
        }
    }

    #[test]
    fn hashes_agree_with_the_library_while_the_shared_buffer_is_in_use() {
        let params = Params::new(64, 2, 1, None).unwrap();
        let len = params.block_count();
        with_memory(len, |_held| {
            let library = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone());
            let ours = Hasher
                .hash_password_customized(b"one", &generate_salt(), None, None, params.clone())
                .unwrap();
            assert!(library.verify_password(b"one", &ours).is_ok());
            assert!(library.verify_password(b"two", &ours).is_err());
        });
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

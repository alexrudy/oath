//! The local access token: a short-lived bearer token with administrative scopes,
//! kept in a file so that scripts on the same machine can drive the API.
//!
//! Filesystem permissions are the trust boundary. Anyone who can read the file can
//! administer this Bastion until the token expires or is revoked, which is why the
//! token is short-lived and the feature is off unless `[bootstrap] enabled = true`.
//!
//! The [`BootstrapManager`] writes a token when the server starts and replaces it at
//! half its life. The replaced token stays valid for the rest of its life, so that a
//! script which has just read it can still use it, and is revoked when that ends.
//! On shutdown every outstanding token is revoked and the file removed. A file left
//! by a crash is overwritten by the next start.

use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use jiff::Timestamp;
use oath_types::ScopeSet;
use oath_types::token::OAuthClaims;
use secret::Secret;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use uuid::Uuid;

use crate::auth::middleware::{LOCAL_AUDIENCE, LOCAL_SUBJECT};
use crate::config::Config;
use crate::db::Database;
use crate::error::{Error, Result};
use crate::models::TokenId;
use crate::oauth::TokenManager;
use crate::scope::BastionScope as _;
use crate::server::AppState;

/// The shortest lifetime a local access token may be configured with.
const MIN_TTL: Duration = Duration::from_secs(60);

/// The longest lifetime of the token the server keeps in its file, which stands
/// there for as long as the server runs.
const MAX_FILE_TTL: Duration = Duration::from_hours(1);

/// The longest the background task sleeps before looking at the clock again.
const CHECK_EVERY: Duration = Duration::from_secs(30);

/// Check that a local access token may have these scopes and this lifetime.
pub(crate) fn validate(scopes: &ScopeSet, ttl: Duration) -> Result<()> {
    if scopes.is_empty() {
        return Err(Error::config("a local access token needs a scope"));
    }
    // A local token is for administration, which is what the reserved scopes are.
    if let Some(scope) = scopes.iter().find(|scope| !scope.is_reserved()) {
        return Err(Error::config(format!(
            "a local access token may only have administrative scopes, not {scope}"
        )));
    }
    if ttl < MIN_TTL || ttl > MAX_FILE_TTL {
        return Err(Error::config(format!(
            "a local access token must last between {} and {}",
            humantime::format_duration(MIN_TTL),
            humantime::format_duration(MAX_FILE_TTL),
        )));
    }
    Ok(())
}

/// Issue a local access token. The caller [validates](validate) what it asks for.
pub(crate) async fn mint(
    tokens: &TokenManager,
    db: &Database,
    scopes: &ScopeSet,
    ttl: Duration,
) -> Result<(Secret, TokenId)> {
    let claims = OAuthClaims::access_token(
        LOCAL_SUBJECT.into(),
        LOCAL_AUDIENCE.into(),
        Some(scopes.clone()),
    );
    let jti = TokenId::new(claims.jti);
    let claims = tokens.prepare_claims_with_ttl(claims, ttl);
    Ok((Secret::from(tokens.issue(db, claims).await?), jti))
}

/// Atomically replace `path` with the token, readable only by its owner.
pub(crate) async fn write_token(path: PathBuf, token: &Secret) -> Result<()> {
    let contents = Secret::from(file_contents(token));
    blocking(move || write_private(&path, contents.revealed())).await
}

/// A token which has been written to the file.
#[derive(Debug)]
struct Issued {
    token: Secret,
    jti: TokenId,
    /// When it was made, by both clocks: the monotonic one does not advance while
    /// the machine is suspended.
    at: (Instant, Timestamp),
}

impl Issued {
    fn is_older_than(&self, age: Duration, now: Timestamp) -> bool {
        let (instant, wall) = self.at;
        instant.elapsed() >= age || now >= wall + age
    }
}

/// Issues the local access token, and keeps the file holding it up to date.
#[derive(Debug)]
pub struct BootstrapManager {
    path: PathBuf,
    scopes: ScopeSet,
    ttl: Duration,
    /// The token which is in the file now.
    current: Option<Issued>,
    /// Tokens no longer in the file, which have not yet been revoked.
    replaced: Vec<Issued>,
}

impl BootstrapManager {
    /// The manager the configuration asks for, or `None` if local access is off.
    pub fn new(config: &Config) -> Result<Option<Self>> {
        let bootstrap = &config.bootstrap;
        if !bootstrap.enabled {
            return Ok(None);
        }

        validate(&bootstrap.scopes, bootstrap.ttl)?;
        if bootstrap.ttl > MAX_FILE_TTL {
            return Err(Error::config(format!(
                "bootstrap.ttl must be at most {}",
                humantime::format_duration(MAX_FILE_TTL),
            )));
        }
        if bootstrap.token_file.file_name().is_none() {
            return Err(Error::config("bootstrap.token_file must name a file"));
        }

        // A relative path is beside the database. An absolute one replaces this.
        let beside = config.database.path.parent();
        let directory = beside
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        Ok(Some(Self {
            path: directory.join(&bootstrap.token_file),
            scopes: bootstrap.scopes.clone(),
            ttl: bootstrap.ttl,
            current: None,
            replaced: Vec::new(),
        }))
    }

    /// Write the first token, then keep replacing it in the background until the
    /// returned task is shut down. `None` if local access is off.
    pub async fn start(state: &AppState) -> Result<Option<BootstrapTask>> {
        let Some(mut manager) = Self::new(&state.config)? else {
            return Ok(None);
        };

        manager.rotate(state).await?;
        tracing::warn!(
            path = %manager.path.display(),
            scopes = %manager.scopes,
            "Local access is ON: anyone who can read this file can administer this server"
        );

        let (stop, stopped) = oneshot::channel();
        let handle = tokio::spawn(manager.run(state.clone(), stopped));
        Ok(Some(BootstrapTask { stop, handle }))
    }

    /// Put a new token in the file. The one it replaces stays valid until
    /// [`revoke_ended`](Self::revoke_ended) finds its life is over.
    pub async fn rotate(&mut self, state: &AppState) -> Result<()> {
        let at = (Instant::now(), state.db.clock().now());
        let (token, jti) = mint(&state.token_manager, &state.db, &self.scopes, self.ttl).await?;

        write_token(self.path.clone(), &token).await?;

        let previous = self.current.replace(Issued { token, jti, at });
        self.replaced.extend(previous);
        tracing::info!(%jti, path = %self.path.display(), "Wrote a local access token");
        Ok(())
    }

    /// Revoke the replaced tokens whose lifetime is over.
    pub async fn revoke_ended(&mut self, state: &AppState) -> Result<()> {
        let now = state.db.clock().now();
        let ended: Vec<TokenId> = self
            .replaced
            .iter()
            .filter(|token| token.is_older_than(self.ttl, now))
            .map(|token| token.jti)
            .collect();
        if ended.is_empty() {
            return Ok(());
        }

        // Kept until revoked, so that a failure is tried again.
        state.token_manager.revoke_tokens(&state.db, &ended).await?;
        self.replaced.retain(|token| !ended.contains(&token.jti));
        Ok(())
    }

    /// Revoke every outstanding token, and remove the file if it still holds ours.
    pub async fn retire(&mut self, state: &AppState) -> Result<()> {
        let Some(current) = self.current.take() else {
            return Ok(());
        };

        let path = self.path.clone();
        let contents = Secret::from(file_contents(&current.token));
        let removed = blocking(move || remove_if_holds(&path, contents.revealed())).await;

        // Revoke even if the file could not be removed.
        let outstanding: Vec<TokenId> = self
            .replaced
            .drain(..)
            .chain([current])
            .map(|token| token.jti)
            .collect();
        state
            .token_manager
            .revoke_tokens(&state.db, &outstanding)
            .await?;
        removed
    }

    /// Whether the current token has lived half its life.
    fn is_due(&self, now: Timestamp) -> bool {
        self.current
            .as_ref()
            .is_none_or(|current| current.is_older_than(self.ttl / 2, now))
    }

    /// Rotate when due until told to stop (or the sender is dropped), then retire.
    async fn run(mut self, state: AppState, mut stopped: oneshot::Receiver<()>) {
        let tick = (self.ttl / 2).min(CHECK_EVERY);
        loop {
            tokio::select! {
                _ = &mut stopped => break,
                _ = tokio::time::sleep(tick) => {}
            }
            // A failure leaves the token due, so it is tried again next time.
            if self.is_due(state.db.clock().now())
                && let Err(error) = self.rotate(&state).await
            {
                tracing::error!(%error, "Failed to rotate the local access token");
            }
            if let Err(error) = self.revoke_ended(&state).await {
                tracing::error!(%error, "Failed to revoke an old local access token");
            }
        }

        if let Err(error) = self.retire(&state).await {
            tracing::error!(%error, "Failed to retire the local access token");
        }
    }
}

/// The background task which keeps the token file current.
///
/// Call [`BootstrapTask::shutdown`] to be sure the token is retired before the
/// process exits. Dropping the task also asks it to retire, but does not wait.
#[derive(Debug)]
pub struct BootstrapTask {
    stop: oneshot::Sender<()>,
    handle: JoinHandle<()>,
}

impl BootstrapTask {
    /// Revoke the outstanding tokens, remove the file, and stop rotating.
    pub async fn shutdown(self) {
        // The task only ends once told to, so there is someone to hear this.
        let _ = self.stop.send(());
        if let Err(error) = self.handle.await {
            tracing::error!(%error, "The local access task failed");
        }
    }
}

/// The bare token and a newline, so that `$(cat file)` is the token.
fn file_contents(token: &Secret) -> String {
    format!("{}\n", token.revealed())
}

/// Run filesystem work off the async threads.
async fn blocking(work: impl FnOnce() -> io::Result<()> + Send + 'static) -> Result<()> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| Error::internal(format!("token file task failed: {error}")))?
        .map_err(|error| Error::internal(format!("token file: {error}")))
}

/// Atomically replace `path` with a file only its owner can read.
///
/// The contents are written to a new file beside it, which is then renamed into
/// place, so a reader sees the old token or the new one and never part of either.
fn write_private(path: &Path, contents: &str) -> io::Result<()> {
    let directory = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    private_directory(directory)?;

    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let temporary = directory.join(format!(".{name}.{}.tmp", Uuid::new_v4()));

    let written = write_new(&temporary, contents).and_then(|()| fs::rename(&temporary, path));
    if written.is_err() {
        // Best effort: the error which matters is the one being returned.
        let _ = fs::remove_file(&temporary);
    }
    written
}

/// Create `path`, which must not exist, readable only by its owner from the start.
fn write_new(path: &Path, contents: &str) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }

    let mut file = options.open(path)?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()
}

/// Make the directory (`0700`) if it is missing, or check that others can't write to
/// one which exists, since they could swap the token file for their own.
#[cfg(unix)]
fn private_directory(directory: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

    match fs::metadata(directory) {
        Ok(metadata) if metadata.permissions().mode() & 0o022 != 0 => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is writable by other users", directory.display()),
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory),
        Err(error) => Err(error),
    }
}

/// Without mode bits, the file is protected only by what it inherits from the
/// directory's access control list.
#[cfg(not(unix))]
fn private_directory(directory: &Path) -> io::Result<()> {
    tracing::warn!(
        directory = %directory.display(),
        "Permissions of the token file are not set on this platform; check the directory's"
    );
    fs::create_dir_all(directory)
}

/// Remove the file, unless something else has since written it.
fn remove_if_holds(path: &Path, contents: &str) -> io::Result<()> {
    match fs::read_to_string(path) {
        Ok(found) if found == contents => fs::remove_file(path),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use axum_test::TestServer;
    use http::{Method, StatusCode};
    use oath_types::PreserveFields;
    use tempfile::TempDir;

    use super::*;
    use crate::testing::TestApp;

    struct Fixture {
        app: TestApp,
        server: TestServer,
        directory: TempDir,
    }

    impl Fixture {
        async fn new() -> Self {
            Self::with(|_| {}).await
        }

        async fn with(configure: impl FnOnce(&mut Config)) -> Self {
            let directory = tempfile::tempdir().expect("temporary directory");
            let path = directory.path().join("bastion.token");
            let app = TestApp::builder()
                .configure(|config| {
                    config.bootstrap.enabled = true;
                    config.bootstrap.token_file = path;
                    config.bootstrap.require_local = Some(false);
                    configure(config);
                })
                .build()
                .await;
            let server = TestServer::new(app.router.clone()).expect("test server");
            Self {
                app,
                server,
                directory,
            }
        }

        fn manager(&self) -> BootstrapManager {
            BootstrapManager::new(&self.app.state.config)
                .expect("valid configuration")
                .expect("enabled")
        }

        fn path(&self) -> PathBuf {
            self.directory.path().join("bastion.token")
        }

        /// The token in the file, as `$(cat file)` would read it.
        fn token(&self) -> String {
            let contents = fs::read_to_string(self.path()).expect("token file");
            let token = contents.strip_suffix('\n').expect("a trailing newline");
            token.to_owned()
        }

        /// The status of a request to `path` with this token.
        async fn status(&self, path: &str, token: &str) -> StatusCode {
            self.server
                .method(Method::GET, path)
                .authorization_bearer(token)
                .await
                .status_code()
        }

        fn files(&self) -> Vec<String> {
            let entries = fs::read_dir(self.directory.path()).expect("read directory");
            entries
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        }
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        fs::metadata(path).expect("metadata").permissions().mode() & 0o777
    }

    #[cfg(unix)]
    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set mode");
    }

    #[tokio::test]
    async fn nothing_is_written_when_local_access_is_off() {
        let fx = Fixture::with(|config| config.bootstrap.enabled = false).await;

        let task = BootstrapManager::start(&fx.app.state).await.unwrap();

        assert!(task.is_none());
        assert!(fx.files().is_empty());
    }

    #[tokio::test]
    async fn the_token_administers_the_server() {
        let fx = Fixture::new().await;

        fx.manager().rotate(&fx.app.state).await.unwrap();

        let token = fx.token();
        for path in ["/api/clients", "/api/accounts"] {
            assert_eq!(fx.status(path, &token).await, StatusCode::OK, "{path}");
        }
    }

    #[tokio::test]
    async fn the_token_has_only_the_configured_scopes_and_lifetime() {
        let fx = Fixture::with(|config| {
            config.bootstrap.scopes = "bastion:admin:clients".parse().unwrap();
            config.bootstrap.ttl = Duration::from_secs(600);
        })
        .await;

        fx.manager().rotate(&fx.app.state).await.unwrap();

        let token = fx.token();
        assert_eq!(fx.status("/api/clients", &token).await, StatusCode::OK);
        assert_eq!(
            fx.status("/api/accounts", &token).await,
            StatusCode::FORBIDDEN
        );
        let claims = fx
            .app
            .state
            .token_manager
            .verify_token::<PreserveFields<OAuthClaims>>(&token, &fx.app.state.db)
            .await
            .unwrap();
        assert_eq!(claims.exp.as_second() - claims.iat.as_second(), 600);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn only_the_owner_can_read_the_file_or_enter_a_new_directory() {
        let fx = Fixture::new().await;
        let nested = fx.directory.path().join("run/bastion.token");
        let mut config = fx.app.state.config.clone();
        config.bootstrap.token_file = nested.clone();
        let mut manager = BootstrapManager::new(&config).unwrap().unwrap();

        manager.rotate(&fx.app.state).await.unwrap();

        assert_eq!(mode(&nested), 0o600);
        assert_eq!(mode(nested.parent().unwrap()), 0o700);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_directory_others_can_write_to_is_refused() {
        let fx = Fixture::new().await;

        for permissions in [0o770, 0o707, 0o1777] {
            set_mode(fx.directory.path(), permissions);

            let result = fx.manager().rotate(&fx.app.state).await;

            assert!(result.is_err(), "{permissions:o}");
            assert!(fx.files().is_empty(), "{permissions:o}");
        }
        set_mode(fx.directory.path(), 0o700);
    }

    #[tokio::test]
    async fn a_stale_file_is_replaced() {
        let fx = Fixture::new().await;
        fs::write(fx.path(), "left by a crash\n").unwrap();
        #[cfg(unix)]
        set_mode(&fx.path(), 0o644);

        fx.manager().rotate(&fx.app.state).await.unwrap();

        assert_ne!(fx.token(), "left by a crash");
        #[cfg(unix)]
        assert_eq!(mode(&fx.path()), 0o600);
    }

    /// Move the server's clock on, without waiting.
    fn pass(fx: &Fixture, duration: Duration) {
        fx.app.state.db.clock().advance(duration);
    }

    #[tokio::test]
    async fn a_replaced_token_works_until_its_life_ends() {
        let fx = Fixture::new().await;
        let mut manager = fx.manager();
        manager.rotate(&fx.app.state).await.unwrap();
        let first = fx.token();

        pass(&fx, Duration::from_secs(1800));
        manager.rotate(&fx.app.state).await.unwrap();
        manager.revoke_ended(&fx.app.state).await.unwrap();

        let second = fx.token();
        assert_ne!(first, second);
        assert_eq!(fx.status("/api/clients", &first).await, StatusCode::OK);
        assert_eq!(fx.status("/api/clients", &second).await, StatusCode::OK);
        assert_eq!(fx.files(), ["bastion.token"], "no temporary files are left");

        pass(&fx, Duration::from_secs(1800));
        manager.revoke_ended(&fx.app.state).await.unwrap();

        assert_eq!(
            fx.status("/api/clients", &first).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(fx.status("/api/clients", &second).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn retiring_revokes_replaced_tokens_too() {
        let fx = Fixture::new().await;
        let mut manager = fx.manager();
        manager.rotate(&fx.app.state).await.unwrap();
        let first = fx.token();
        manager.rotate(&fx.app.state).await.unwrap();
        let second = fx.token();

        manager.retire(&fx.app.state).await.unwrap();

        for token in [first, second] {
            assert_eq!(
                fx.status("/api/clients", &token).await,
                StatusCode::UNAUTHORIZED
            );
        }
    }

    #[tokio::test]
    async fn retiring_revokes_the_token_and_removes_the_file() {
        let fx = Fixture::new().await;
        let mut manager = fx.manager();
        manager.rotate(&fx.app.state).await.unwrap();
        let token = fx.token();

        manager.retire(&fx.app.state).await.unwrap();

        assert!(fx.files().is_empty());
        assert_eq!(
            fx.status("/api/clients", &token).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn retiring_leaves_a_file_which_someone_else_wrote() {
        let fx = Fixture::new().await;
        let mut first = fx.manager();
        first.rotate(&fx.app.state).await.unwrap();
        fx.manager().rotate(&fx.app.state).await.unwrap();
        let theirs = fx.token();

        first.retire(&fx.app.state).await.unwrap();

        assert_eq!(fx.token(), theirs);
        assert_eq!(fx.status("/api/clients", &theirs).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn shutting_down_the_task_retires_the_token() {
        let fx = Fixture::new().await;
        let task = BootstrapManager::start(&fx.app.state)
            .await
            .unwrap()
            .expect("enabled");
        let token = fx.token();

        task.shutdown().await;

        assert!(fx.files().is_empty());
        assert_eq!(
            fx.status("/api/clients", &token).await,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn the_task_replaces_at_half_life_and_revokes_at_the_end() {
        let fx = Fixture::with(|config| config.bootstrap.ttl = Duration::from_secs(600)).await;
        let task = BootstrapManager::start(&fx.app.state)
            .await
            .unwrap()
            .expect("enabled");
        let first = fx.token();
        // Let the task start its first sleep before moving the clock.
        tokio::task::yield_now().await;
        tokio::time::pause();

        pass(&fx, Duration::from_secs(200));
        tokio::time::advance(Duration::from_secs(200)).await;
        tokio::task::yield_now().await;
        assert_eq!(fx.token(), first, "not due yet");

        pass(&fx, Duration::from_secs(131));
        tokio::time::advance(Duration::from_secs(131)).await;
        tokio::time::resume();
        tokio::time::timeout(Duration::from_secs(10), async {
            while fx.token() == first {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the token is rotated");
        let second = fx.token();
        assert_eq!(fx.status("/api/clients", &first).await, StatusCode::OK);

        // Give the task time to go back to sleep, then reach the first token's end.
        tokio::time::sleep(Duration::from_millis(100)).await;
        pass(&fx, Duration::from_secs(270));
        tokio::time::timeout(Duration::from_secs(10), async {
            while fx.status("/api/clients", &first).await != StatusCode::UNAUTHORIZED {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the first token is revoked");

        assert_eq!(fx.token(), second, "not due again yet");
        assert_eq!(fx.status("/api/clients", &second).await, StatusCode::OK);
        task.shutdown().await;
    }

    #[tokio::test]
    async fn a_relative_token_file_is_beside_the_database() {
        let mut config = Config::default();
        config.bootstrap.enabled = true;
        config.database.path = "/var/lib/bastion/bastion.db".into();

        let manager = BootstrapManager::new(&config).unwrap().unwrap();

        assert_eq!(manager.path, Path::new("/var/lib/bastion/bastion.token"));
    }

    #[test]
    fn unusable_settings_are_refused() {
        let changes: [fn(&mut Config); 6] = [
            |c| c.bootstrap.scopes = ScopeSet::new(),
            |c| c.bootstrap.scopes = "bastion:admin:clients openid".parse().unwrap(),
            |c| c.bootstrap.scopes = "bastion:account".parse().unwrap(),
            |c| c.bootstrap.ttl = Duration::from_secs(59),
            |c| c.bootstrap.ttl = MAX_FILE_TTL + Duration::from_secs(1),
            |c| c.bootstrap.token_file = "..".into(),
        ];

        for (index, change) in changes.into_iter().enumerate() {
            let mut config = Config::default();
            config.bootstrap.enabled = true;
            change(&mut config);

            assert!(BootstrapManager::new(&config).is_err(), "change {index}");
        }
    }
}

//! Finding the LocalAPI of Tailscale on macOS.
//!
//! The open-source `tailscaled` listens on a unix socket, as on Linux. The two apps do not:
//! they serve the LocalAPI on a random port of `127.0.0.1`, and write the port and a token
//! (a password for HTTP Basic auth, with no user name) where only the person who may use
//! it can read. They do it in two different ways, which we try in the order Tailscale's own
//! client does (`safesocket/safesocket_darwin.go`):
//!
//! * The **App Store app** is sandboxed. It names the port and token in the name of a file it
//!   keeps open, `.tailscale.ipn.macos/sameuserproof-<port>-<token>`, in its container, which
//!   `lsof` shows. Tailscale does not document that name as an interface. This is the one
//!   fragile step, so it is the one function, [`parse_lsof`], and its tests hold the shape.
//! * The **standalone app** writes `/Library/Tailscale/ipnport`, a symlink whose target is the
//!   port, and `/Library/Tailscale/sameuserproof-<port>`, which holds the token and is readable
//!   by the `admin` group.
//!
//! Both change when the app restarts, and the files can outlive the app, so a port that does
//! not accept a connection is not used.

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::process::Command;

/// Where the standalone app writes its port and token.
const SHARED_DIR: &str = "/Library/Tailscale";

/// `lsof`, by its path rather than a search of `PATH`, which a person's environment
/// controls.
const LSOF: &str = "/usr/sbin/lsof";

/// The part of the file's name before the port.
const APP_STORE_MARKER: &str = ".tailscale.ipn.macos/sameuserproof-";

/// How long a port has to accept a connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);

/// How long `lsof` has to answer.
const LSOF_TIMEOUT: Duration = Duration::from_secs(5);

/// A port of `127.0.0.1` and the token that opens it.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Credentials {
    pub(super) port: u16,
    token: String,
}

impl Credentials {
    pub(super) fn new(port: u16, token: String) -> Self {
        Self { port, token }
    }

    /// The `Authorization` header value: HTTP Basic, with no user name.
    pub(super) fn authorization(&self) -> String {
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(format!(":{}", self.token));
        format!("Basic {encoded}")
    }
}

/// The token is a credential: it is never printed.
impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

/// Why neither app could be found. It names both, so that an operator can tell which of
/// them they should have.
#[derive(Debug, thiserror::Error)]
#[error("no Tailscale app found. App Store app: {app_store}. Standalone app: {standalone}")]
pub struct NotFound {
    app_store: String,
    standalone: String,
}

/// How to find the apps. The defaults are where they are on a Mac; a test points them at a
/// directory of its own.
#[derive(Debug, Clone)]
pub(super) struct Discovery {
    shared_dir: PathBuf,
    /// `None` when there is no `lsof` to ask.
    lsof: Option<PathBuf>,
    uid: u32,
}

impl Default for Discovery {
    fn default() -> Self {
        Self {
            shared_dir: PathBuf::from(SHARED_DIR),
            lsof: Some(PathBuf::from(LSOF)),
            uid: rustix::process::geteuid().as_raw(),
        }
    }
}

impl Discovery {
    #[cfg(test)]
    pub(super) fn in_directory(shared_dir: &std::path::Path) -> Self {
        Self {
            shared_dir: shared_dir.to_owned(),
            lsof: None,
            uid: 0,
        }
    }

    /// The port and token of the app that is running: the App Store app, then the standalone
    /// app.
    pub(super) async fn find(&self) -> Result<Credentials, NotFound> {
        let app_store = match self.app_store().await {
            Ok(found) => return Ok(found),
            Err(error) => error,
        };
        match self.standalone().await {
            Ok(found) => Ok(found),
            Err(standalone) => Err(NotFound {
                app_store,
                standalone,
            }),
        }
    }

    async fn app_store(&self) -> Result<Credentials, String> {
        let lsof = self.lsof.as_ref().ok_or("lsof is not available")?;
        let output = Command::new(lsof)
            // Numeric addresses: no lookups.
            .arg("-n")
            // Both of the following must hold: this user's, and the app's.
            .arg("-a")
            .arg(format!("-u{}", self.uid))
            .args(["-c", "IPNExtension"])
            // Machine-readable.
            .arg("-F")
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output();
        let output = tokio::time::timeout(LSOF_TIMEOUT, output)
            .await
            .map_err(|_| "lsof did not answer in time".to_owned())?
            .map_err(|error| format!("lsof failed to run: {error}"))?;

        let credentials =
            parse_lsof(&String::from_utf8_lossy(&output.stdout)).ok_or_else(|| {
                format!(
                    "the app is not running as this user (uid {}), or it is not the App Store app",
                    self.uid
                )
            })?;
        reachable(&credentials).await?;
        Ok(credentials)
    }

    async fn standalone(&self) -> Result<Credentials, String> {
        let link = self.shared_dir.join("ipnport");
        let port = tokio::fs::read_link(&link)
            .await
            .map_err(|error| format!("{}: {error}", link.display()))?;
        let port = port.to_string_lossy().into_owned();
        let number: u16 = port
            .parse()
            .map_err(|_| format!("{} points to {port:?}, which is not a port", link.display()))?;

        let file = self.shared_dir.join(format!("sameuserproof-{port}"));
        let token = tokio::fs::read_to_string(&file)
            .await
            .map_err(|error| format!("{}: {error}", file.display()))?;
        let token = token.trim();
        if token.is_empty() {
            return Err(format!("{} is empty", file.display()));
        }

        let credentials = Credentials::new(number, token.to_owned());
        reachable(&credentials).await?;
        Ok(credentials)
    }
}

/// Whether the port accepts a connection. The files can outlive the app.
async fn reachable(credentials: &Credentials) -> Result<(), String> {
    let port = credentials.port;
    match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(("127.0.0.1", port))).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(error)) => Err(format!("nothing is listening on port {port}: {error}")),
        Err(_) => Err(format!("port {port} did not accept a connection in time")),
    }
}

/// The port and token in the output of `lsof -F`, if the App Store app is in it.
///
/// Each line of `-F` output is a field letter and its value. The app holds a file open whose
/// path ends `.tailscale.ipn.macos/sameuserproof-<port>-<token>`.
pub(super) fn parse_lsof(output: &str) -> Option<Credentials> {
    output.lines().find_map(|line| {
        let (_, rest) = line.split_once(APP_STORE_MARKER)?;
        // A path may have more after it: lsof marks a deleted file.
        let rest = rest.split_whitespace().next()?;
        let (port, token) = rest.split_once('-')?;
        let port = port.parse().ok()?;
        let token = token.trim();
        (!token.is_empty() && token.bytes().all(|byte| byte.is_ascii_alphanumeric()))
            .then(|| Credentials::new(port, token.to_owned()))
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use tokio::net::TcpListener;

    use super::*;

    /// In the shape of `lsof -F` output: a process id, its command, and a field line per open
    /// file. It is written from what Tailscale's own client looks for, **not recorded from a
    /// real App Store app**: the paths, port and token are made up. Replace it with a recording
    /// when there is one.
    const LSOF_OUTPUT: &str = "\
p912
cIPNExtension
u501
fcwd
a
n/
f0
n/dev/null
f9
tREG
n/Users/alice/Library/Group Containers/W5364U7YZB.io.tailscale.ipn.macos/Library/Caches/tailscaled.log
f12
tREG
n/Users/alice/Library/Group Containers/W5364U7YZB.io.tailscale.ipn.macos/.tailscale.ipn.macos/sameuserproof-51234-0123456789abcdef0123
f13
tIPv4
n127.0.0.1:51234
";

    #[test]
    fn the_app_store_apps_port_and_token_are_in_the_name_of_a_file() {
        let found = parse_lsof(LSOF_OUTPUT).expect("credentials");

        assert_eq!(found.port, 51234);
        assert_eq!(
            found,
            Credentials::new(51234, "0123456789abcdef0123".to_owned())
        );
    }

    #[test]
    fn output_without_the_app_has_no_credentials() {
        for output in [
            "",
            "p1\ncLaunchd\nn/\n",
            // The right directory, but not a name we understand.
            "n/x/.tailscale.ipn.macos/sameuserproof-\n",
            "n/x/.tailscale.ipn.macos/sameuserproof-abc-token\n",
            "n/x/.tailscale.ipn.macos/sameuserproof-99999-token\n",
            "n/x/.tailscale.ipn.macos/sameuserproof-1234\n",
            "n/x/.tailscale.ipn.macos/sameuserproof-1234-\n",
            "n/x/.tailscale.ipn.macos/sameuserproof-1234-a/b\n",
        ] {
            assert_eq!(parse_lsof(output), None, "{output:?}");
        }
    }

    #[test]
    fn the_token_is_not_printed() {
        let found = Credentials::new(1, "secret-token".into());

        assert!(!format!("{found:?}").contains("secret"));
    }

    #[test]
    fn the_token_is_the_password_of_basic_auth_with_no_user() {
        let found = Credentials::new(1, "abc".into());

        // base64(":abc")
        assert_eq!(found.authorization(), "Basic OmFiYw==");
    }

    /// The standalone app's files, for a port that is listening.
    async fn standalone(dir: &Path, token: &str) -> TcpListener {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let _ = std::fs::remove_file(dir.join("ipnport"));
        std::os::unix::fs::symlink(&port, dir.join("ipnport")).unwrap();
        std::fs::write(
            dir.join(format!("sameuserproof-{port}")),
            format!("{token}\n"),
        )
        .unwrap();
        listener
    }

    #[tokio::test]
    async fn the_standalone_app_is_a_symlink_and_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let listener = standalone(dir.path(), "feedface").await;

        let found = Discovery::in_directory(dir.path()).find().await.unwrap();

        assert_eq!(
            found,
            Credentials::new(listener.local_addr().unwrap().port(), "feedface".into())
        );
    }

    #[tokio::test]
    async fn files_which_outlived_the_app_are_not_used() {
        let dir = tempfile::tempdir().unwrap();
        // Nothing listens once the listener is dropped.
        drop(standalone(dir.path(), "feedface").await);

        let error = Discovery::in_directory(dir.path())
            .find()
            .await
            .unwrap_err();

        assert!(error.standalone.contains("nothing is listening"), "{error}");
    }

    #[tokio::test]
    async fn neither_app_is_an_error_naming_both() {
        let dir = tempfile::tempdir().unwrap();

        let error = Discovery::in_directory(dir.path())
            .find()
            .await
            .unwrap_err();

        let message = error.to_string();
        assert!(message.contains("App Store app"), "{message}");
        assert!(message.contains("Standalone app"), "{message}");
    }

    #[tokio::test]
    async fn an_empty_token_or_a_port_that_is_not_one_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let _listener = standalone(dir.path(), "").await;
        let discovery = Discovery::in_directory(dir.path());
        assert!(
            discovery
                .find()
                .await
                .unwrap_err()
                .standalone
                .contains("empty")
        );

        std::fs::remove_file(dir.path().join("ipnport")).unwrap();
        std::os::unix::fs::symlink("not-a-port", dir.path().join("ipnport")).unwrap();
        assert!(
            discovery
                .find()
                .await
                .unwrap_err()
                .standalone
                .contains("not a port")
        );
    }
}

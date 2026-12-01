//! Where the server listens: a TCP port, a unix domain socket, both, or the
//! sockets systemd passes in.

use std::io;
use std::net::SocketAddr;

use axum::Router;
use axum::extract::connect_info::Connected;
use axum::serve::IncomingStream;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::config::ServerConfig;
use crate::error::{Error, Result};

/// Who is at the other end of a connection.
///
/// A router served without this (`into_make_service_with_connect_info::<Peer>()`)
/// treats no request as local.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Peer {
    /// A TCP client, at this address.
    Tcp(SocketAddr),
    /// A process on this machine, connected to a unix domain socket.
    Unix,
}

impl Connected<IncomingStream<'_, TcpListener>> for Peer {
    fn connect_info(stream: IncomingStream<'_, TcpListener>) -> Self {
        Peer::Tcp(*stream.remote_addr())
    }
}

#[cfg(unix)]
impl Connected<IncomingStream<'_, tokio::net::UnixListener>> for Peer {
    fn connect_info(_: IncomingStream<'_, tokio::net::UnixListener>) -> Self {
        Peer::Unix
    }
}

/// A socket which is ready to accept connections.
#[derive(Debug)]
pub enum Listener {
    /// A TCP port.
    Tcp(TcpListener),
    /// A unix domain socket, with its file if this process made it.
    #[cfg(unix)]
    Unix(tokio::net::UnixListener, Option<unix::SocketFile>),
}

impl Listener {
    /// Serve `app` on this listener until `stopped` becomes true.
    async fn serve(self, app: Router, mut stopped: watch::Receiver<bool>) -> io::Result<()> {
        let service = app.into_make_service_with_connect_info::<Peer>();
        let stop = async move {
            // An error means the sender is gone, which is also a reason to stop.
            let _ = stopped.wait_for(|stop| *stop).await;
        };
        match self {
            Listener::Tcp(listener) => {
                axum::serve(listener, service)
                    .with_graceful_shutdown(stop)
                    .await
            }
            // The file is removed when this returns.
            #[cfg(unix)]
            Listener::Unix(listener, _file) => {
                axum::serve(listener, service)
                    .with_graceful_shutdown(stop)
                    .await
            }
        }
    }
}

/// Open every listener the configuration asks for.
pub async fn bind(server: &ServerConfig) -> Result<Vec<Listener>> {
    if server.systemd {
        return systemd();
    }

    let mut listeners = Vec::new();
    if server.tcp {
        let address = format!("{}:{}", server.host, server.port);
        let listener = TcpListener::bind(&address)
            .await
            .map_err(|error| Error::internal(format!("Failed to bind {address}: {error}")))?;
        tracing::info!("Server listening on {address}");
        listeners.push(Listener::Tcp(listener));
    }

    if let Some(path) = &server.socket {
        #[cfg(unix)]
        {
            let (listener, file) = unix::bind(path).map_err(|error| {
                Error::internal(format!("Failed to bind {}: {error}", path.display()))
            })?;
            tracing::info!("Server listening on {}", path.display());
            listeners.push(Listener::Unix(listener, Some(file)));
        }
        #[cfg(not(unix))]
        return Err(Error::config(format!(
            "server.socket {} needs unix domain sockets, which this platform lacks",
            path.display()
        )));
    }

    if listeners.is_empty() {
        return Err(Error::config(
            "nothing to listen on: server.tcp is off and there is no server.socket",
        ));
    }
    Ok(listeners)
}

#[cfg(unix)]
fn systemd() -> Result<Vec<Listener>> {
    use std::os::fd::AsFd as _;

    let failed = |error: &dyn std::fmt::Display| {
        Error::config(format!("Cannot use the sockets from systemd: {error}"))
    };
    let sockets = systemd_connector::sockets().map_err(|error| failed(&error))?;
    let mut listeners = Vec::new();
    for socket in sockets {
        // A duplicate, so that nothing here needs to take over a raw descriptor.
        let descriptor = socket
            .as_fd()
            .try_clone_to_owned()
            .map_err(|error| failed(&error))?;
        let listener = unix::adopt(descriptor).map_err(|error| failed(&error))?;
        tracing::info!(
            name = socket.name(),
            ?listener,
            "Listening on a systemd socket"
        );
        listeners.push(listener);
    }
    if listeners.is_empty() {
        return Err(Error::config("systemd passed no sockets"));
    }
    Ok(listeners)
}

#[cfg(not(unix))]
fn systemd() -> Result<Vec<Listener>> {
    Err(Error::config(
        "systemd socket activation is not available on this platform",
    ))
}

/// Serve `app` on every listener until `shutdown` resolves, or one of them fails.
pub async fn serve(
    listeners: Vec<Listener>,
    app: Router,
    shutdown: impl Future<Output = ()>,
) -> Result<()> {
    let (stop, stopped) = watch::channel(false);
    let mut servers = JoinSet::new();
    for listener in listeners {
        servers.spawn(listener.serve(app.clone(), stopped.clone()));
    }

    let mut shutdown = std::pin::pin!(shutdown);
    let mut stopping = false;
    let mut result = Ok(());
    loop {
        tokio::select! {
            _ = &mut shutdown, if !stopping => {}
            finished = servers.join_next() => {
                let Some(finished) = finished else { break };
                let finished = finished
                    .map_err(|error| error.to_string())
                    .and_then(|served| served.map_err(|error| error.to_string()));
                if let Err(error) = finished {
                    result = Err(Error::internal(format!("Server error: {error}")));
                }
            }
        }
        stopping = true;
        stop.send_replace(true);
    }
    result
}

#[cfg(unix)]
pub mod unix {
    //! Unix domain sockets.

    use std::fs;
    use std::io;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};

    use tokio::net::{TcpListener, UnixListener};

    use super::Listener;

    /// The owner and group may connect.
    const SOCKET_MODE: u32 = 0o660;

    /// The file of a socket this process bound, which is removed when dropped.
    #[derive(Debug)]
    pub struct SocketFile {
        path: PathBuf,
        /// To tell our file from one which has since replaced it.
        identity: (u64, u64),
    }

    impl Drop for SocketFile {
        fn drop(&mut self) {
            if identity(&self.path).ok() == Some(self.identity)
                && let Err(error) = fs::remove_file(&self.path)
            {
                tracing::warn!(%error, path = %self.path.display(), "Cannot remove the socket");
            }
        }
    }

    fn identity(path: &Path) -> io::Result<(u64, u64)> {
        let metadata = fs::symlink_metadata(path)?;
        Ok((metadata.dev(), metadata.ino()))
    }

    /// Bind a socket at `path`, replacing one which nothing is listening on.
    pub(super) fn bind(path: &Path) -> io::Result<(UnixListener, SocketFile)> {
        remove_stale(path)?;
        let listener = UnixListener::bind(path)?;
        let file = SocketFile {
            path: path.to_owned(),
            identity: identity(path)?,
        };
        fs::set_permissions(path, fs::Permissions::from_mode(SOCKET_MODE))?;
        Ok((listener, file))
    }

    /// Remove the socket a crashed server left. Anything else at `path` is an error.
    fn remove_stale(path: &Path) -> io::Result<()> {
        let metadata = match fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            other => other?,
        };
        if !metadata.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "a file which is not a socket is in the way",
            ));
        }
        match UnixStream::connect(path) {
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "another server is listening there",
            )),
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => fs::remove_file(path),
            Err(error) => Err(error),
        }
    }

    /// Listen on a socket which someone else bound, of either family.
    pub(super) fn adopt(descriptor: OwnedFd) -> io::Result<Listener> {
        // Only a unix socket has a unix address, which is how the two are told apart.
        let socket = std::os::unix::net::UnixListener::from(descriptor);
        if socket.local_addr().is_ok() {
            socket.set_nonblocking(true)?;
            return Ok(Listener::Unix(UnixListener::from_std(socket)?, None));
        }

        let socket = std::net::TcpListener::from(OwnedFd::from(socket));
        socket.local_addr()?;
        socket.set_nonblocking(true)?;
        Ok(Listener::Tcp(TcpListener::from_std(socket)?))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;
    use std::time::Duration;

    use tempfile::TempDir;
    use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
    use tokio::net::{TcpStream, UnixStream};
    use tokio::sync::oneshot;

    use super::*;
    use crate::testing::TestApp;

    /// A server configuration with a socket in `directory` and any free port.
    fn config(directory: &TempDir) -> ServerConfig {
        ServerConfig {
            port: 0,
            socket: Some(directory.path().join("bastion.sock")),
            ..Default::default()
        }
    }

    /// An app which requires local tokens to be used locally, and such a token.
    async fn app() -> (TestApp, String) {
        let app = TestApp::builder()
            .configure(|config| config.bootstrap.require_local = Some(true))
            .build()
            .await;
        let scopes = app.state.config.bootstrap.scopes.clone();
        let (token, _) = crate::bootstrap::mint(
            &app.state.token_manager,
            &app.state.db,
            &scopes,
            Duration::from_secs(600),
        )
        .await
        .expect("mint");
        (app, token.revealed().to_owned())
    }

    /// The status line of `GET /api/clients` with the token.
    async fn status(
        mut stream: impl AsyncRead + AsyncWrite + Unpin,
        token: &str,
        headers: &str,
    ) -> String {
        let request = format!(
            "GET /api/clients HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
             Authorization: Bearer {token}\r\n{headers}\r\n"
        );
        stream.write_all(request.as_bytes()).await.expect("send");
        let mut response = String::new();
        stream.read_to_string(&mut response).await.expect("receive");
        response.lines().next().unwrap_or_default().to_owned()
    }

    async fn over_unix(path: &Path, token: &str, headers: &str) -> String {
        let stream = UnixStream::connect(path).await.expect("connect");
        status(stream, token, headers).await
    }

    fn tcp_address(listeners: &[Listener]) -> SocketAddr {
        listeners
            .iter()
            .find_map(|listener| match listener {
                Listener::Tcp(listener) => listener.local_addr().ok(),
                Listener::Unix(..) => None,
            })
            .expect("a TCP listener")
    }

    #[tokio::test]
    async fn tcp_and_a_socket_are_served_together_and_both_are_local() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bastion.sock");
        let (app, token) = app().await;
        let listeners = bind(&config(&directory)).await.unwrap();
        let address = tcp_address(&listeners);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o660
        );
        let (stop, stopped) = oneshot::channel();
        let server = tokio::spawn(serve(listeners, app.router.clone(), async {
            let _ = stopped.await;
        }));

        let tcp = TcpStream::connect(address).await.unwrap();
        assert_eq!(status(tcp, &token, "").await, "HTTP/1.1 200 OK");
        assert_eq!(over_unix(&path, &token, "").await, "HTTP/1.1 200 OK");

        // Passed on by a proxy, so not local by either route.
        let forwarded = "X-Forwarded-For: 127.0.0.1\r\n";
        let tcp = TcpStream::connect(address).await.unwrap();
        for status in [
            status(tcp, &token, forwarded).await,
            over_unix(&path, &token, forwarded).await,
        ] {
            assert_eq!(status, "HTTP/1.1 401 Unauthorized");
        }

        stop.send(()).unwrap();
        server.await.unwrap().unwrap();
        assert!(!path.exists(), "the socket is removed");
        assert!(TcpStream::connect(address).await.is_err());
    }

    #[tokio::test]
    async fn a_socket_alone_can_be_served() {
        let directory = tempfile::tempdir().unwrap();
        let server = ServerConfig {
            tcp: false,
            ..config(&directory)
        };

        let listeners = bind(&server).await.unwrap();

        assert!(matches!(listeners.as_slice(), [Listener::Unix(..)]));
    }

    #[tokio::test]
    async fn there_must_be_something_to_listen_on() {
        let server = ServerConfig {
            tcp: false,
            ..Default::default()
        };

        assert!(bind(&server).await.is_err());
    }

    #[tokio::test]
    async fn a_socket_left_behind_is_replaced() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bastion.sock");
        // The standard listener does not remove its file, as after a crash.
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());

        assert!(bind(&config(&directory)).await.is_ok());
    }

    #[tokio::test]
    async fn a_socket_in_use_or_another_file_is_left_alone() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bastion.sock");

        let running = bind(&config(&directory)).await.unwrap();
        assert!(bind(&config(&directory)).await.is_err());
        assert!(path.exists());
        drop(running);
        assert!(!path.exists());

        fs::write(&path, "precious").unwrap();
        assert!(bind(&config(&directory)).await.is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "precious");
    }

    #[tokio::test]
    async fn sockets_of_either_family_are_adopted() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("given.sock");
        let (app, token) = app().await;
        let unix_socket = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let tcp_socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = tcp_socket.local_addr().unwrap();

        let listeners = vec![
            unix::adopt(OwnedFd::from(unix_socket)).unwrap(),
            unix::adopt(OwnedFd::from(tcp_socket)).unwrap(),
        ];
        assert!(matches!(
            listeners.as_slice(),
            [Listener::Unix(_, None), Listener::Tcp(_)]
        ));
        let (stop, stopped) = oneshot::channel();
        let server = tokio::spawn(serve(listeners, app.router.clone(), async {
            let _ = stopped.await;
        }));

        assert_eq!(over_unix(&path, &token, "").await, "HTTP/1.1 200 OK");
        let tcp = TcpStream::connect(address).await.unwrap();
        assert_eq!(status(tcp, &token, "").await, "HTTP/1.1 200 OK");

        stop.send(()).unwrap();
        server.await.unwrap().unwrap();
        assert!(path.exists(), "a socket we did not make is not removed");
    }
}

//! Whether a request comes from this machine, for `bootstrap.require_local`.
//!
//! A request is local if it arrives over a unix domain socket or from a loopback
//! address. Neither means anything behind a reverse proxy on the same machine,
//! where every request arrives that way, so:
//!
//! * A request over a unix socket with no forwarding headers is local.
//! * With `client_addr.kind = "connection"` (the default), a request with
//!   forwarding headers is not local, however it arrived.
//! * With another `client_addr`, the proxy's header says where the client is.
//!
//! A proxy which adds no forwarding headers at all cannot be told apart from a
//! local script. Everything fails closed: if the address cannot be found, the
//! request is not local.

use std::net::IpAddr;
use std::str::FromStr as _;

use axum::extract::ConnectInfo;
use http::{Extensions, HeaderMap, HeaderName, header};
use oath_redirect::extract::{
    ClientAddrError, ExtractClientAddr, ForwardedHeader, TrustedHeader, XForwardedHeaders,
};

use crate::config::{BootstrapConfig, ClientAddrConfig};
use crate::error::{Error, Result};
use crate::listen::Peer;

/// Why a request is not local. For logs: the caller is only told it is unauthorized.
#[derive(Debug, thiserror::Error)]
pub enum NotLocal {
    /// The server was not told who is connected.
    #[error("the connection's address is unknown")]
    UnknownPeer,

    /// Forwarding headers, where the connection's own address is what counts.
    #[error("the request came through a proxy")]
    Proxied,

    /// The client is somewhere else.
    #[error("{0} is not a loopback address")]
    Remote(IpAddr),

    /// The proxy's header did not say where the client is.
    #[error(transparent)]
    ClientAddr(#[from] ClientAddrError),
}

/// Whether a request may use the local-access token.
pub type Locality = std::result::Result<(), NotLocal>;

/// Where the client's address is read from.
#[derive(Debug, Clone)]
enum Source {
    Connection,
    Forwarded(ForwardedHeader),
    XForwardedFor(XForwardedHeaders),
    Trusted(HeaderName, TrustedHeader),
}

/// The configured check on where a local-access token may be used from.
#[derive(Debug, Clone)]
pub struct LocalPolicy {
    /// `None` when requests need not be local.
    source: Option<Source>,
}

impl LocalPolicy {
    /// The policy the configuration asks for.
    ///
    /// It applies to every local-access token, including one from `bastion token`,
    /// whether or not the server writes its own.
    pub fn new(config: &BootstrapConfig) -> Result<Self> {
        let source = match &config.client_addr {
            ClientAddrConfig::Connection => Source::Connection,
            ClientAddrConfig::Forwarded => Source::Forwarded(ForwardedHeader::new()),
            ClientAddrConfig::XForwardedFor => Source::XForwardedFor(XForwardedHeaders::new()),
            ClientAddrConfig::TrustedHeader { header } => {
                let name = HeaderName::from_str(header).map_err(|_| {
                    Error::config(format!(
                        "bootstrap.client_addr.header {header:?} is not a header name"
                    ))
                })?;
                Source::Trusted(name.clone(), TrustedHeader::from(name))
            }
        };
        Ok(Self {
            source: config
                .require_local
                .unwrap_or(config.enabled)
                .then_some(source),
        })
    }

    /// Check a request, given its headers and extensions.
    pub fn check(&self, headers: &HeaderMap, extensions: &Extensions) -> Locality {
        let Some(source) = &self.source else {
            return Ok(());
        };
        let ConnectInfo(peer) = extensions
            .get::<ConnectInfo<Peer>>()
            .ok_or(NotLocal::UnknownPeer)?;

        let proxied = has_forwarding_headers(headers)
            || matches!(source, Source::Trusted(name, _) if headers.contains_key(name));
        // Something on this machine, talking to the socket itself.
        if *peer == Peer::Unix && !proxied {
            return Ok(());
        }

        let client = match source {
            Source::Connection => match peer {
                Peer::Tcp(address) if !proxied => address.ip(),
                _ => return Err(NotLocal::Proxied),
            },
            Source::Forwarded(extractor) => extractor.client_addr(headers)?,
            Source::XForwardedFor(extractor) => extractor.client_addr(headers)?,
            Source::Trusted(_, extractor) => extractor.client_addr(headers)?,
        };

        // `::ffff:127.0.0.1` is loopback too.
        let client = client.to_canonical();
        if client.is_loopback() {
            Ok(())
        } else {
            Err(NotLocal::Remote(client))
        }
    }
}

/// Whether anything says the request was passed on by a proxy.
fn has_forwarding_headers(headers: &HeaderMap) -> bool {
    headers.keys().any(|name| {
        *name == header::FORWARDED
            || name.as_str().starts_with("x-forwarded-")
            || name.as_str() == "x-real-ip"
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tower::ServiceExt as _;

    use super::*;
    use crate::testing::TestApp;

    const LOOPBACK: Option<&str> = Some("127.0.0.1:5000");
    const REMOTE: Option<&str> = Some("203.0.113.5:5000");

    fn policy(client_addr: ClientAddrConfig) -> LocalPolicy {
        LocalPolicy::new(&BootstrapConfig {
            require_local: Some(true),
            client_addr,
            ..Default::default()
        })
        .expect("valid policy")
    }

    /// Whether a request is local. A `peer` of `None` is a unix socket.
    fn is_local(policy: &LocalPolicy, peer: Option<&str>, headers: &[(&str, &str)]) -> bool {
        let mut map = HeaderMap::new();
        for (name, value) in headers {
            map.append(HeaderName::from_str(name).unwrap(), value.parse().unwrap());
        }
        let mut extensions = Extensions::new();
        extensions.insert(ConnectInfo(
            peer.map_or(Peer::Unix, |address| Peer::Tcp(address.parse().unwrap())),
        ));
        policy.check(&map, &extensions).is_ok()
    }

    #[test]
    fn nothing_is_checked_unless_required() {
        let policy = LocalPolicy::new(&BootstrapConfig::default()).unwrap();

        assert!(policy.check(&HeaderMap::new(), &Extensions::new()).is_ok());
        assert!(is_local(&policy, REMOTE, &[]));
    }

    #[test]
    fn an_unknown_peer_is_not_local() {
        let policy = policy(ClientAddrConfig::Connection);

        assert!(matches!(
            policy.check(&HeaderMap::new(), &Extensions::new()),
            Err(NotLocal::UnknownPeer)
        ));
    }

    #[test]
    fn loopback_and_unix_connections_are_local() {
        let policy = policy(ClientAddrConfig::Connection);

        for peer in [
            LOOPBACK,
            Some("127.8.9.10:1"),
            Some("[::1]:5000"),
            Some("[::ffff:127.0.0.1]:5000"),
            None,
        ] {
            assert!(is_local(&policy, peer, &[]), "{peer:?}");
        }
        for peer in [REMOTE, Some("10.0.0.1:1"), Some("[2001:db8::1]:1")] {
            assert!(!is_local(&policy, peer, &[]), "{peer:?}");
        }
    }

    #[test]
    fn a_proxied_request_is_not_local_by_its_connection() {
        let policy = policy(ClientAddrConfig::Connection);

        for header in [
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-proto",
            "x-forwarded-host",
            "x-real-ip",
        ] {
            for peer in [LOOPBACK, None] {
                let headers = [(header, "127.0.0.1")];
                assert!(!is_local(&policy, peer, &headers), "{header} {peer:?}");
            }
        }
    }

    #[test]
    fn a_proxy_header_says_where_the_client_is() {
        let cases = [
            (ClientAddrConfig::Forwarded, "forwarded", "for="),
            (ClientAddrConfig::XForwardedFor, "x-forwarded-for", ""),
            (
                ClientAddrConfig::TrustedHeader {
                    header: "X-Client".into(),
                },
                "x-client",
                "",
            ),
        ];

        for (config, header, prefix) in cases {
            let policy = policy(config);
            let local = format!("{prefix}127.0.0.1");
            let remote = format!("{prefix}203.0.113.5");

            // The proxy may be on this machine or another: the header decides.
            for peer in [LOOPBACK, REMOTE, None] {
                assert!(is_local(&policy, peer, &[(header, &local)]), "{header}");
                assert!(!is_local(&policy, peer, &[(header, &remote)]), "{header}");
            }
            // A spoofed earlier value does not help.
            let spoofed = format!("{local}, {remote}");
            assert!(!is_local(&policy, LOOPBACK, &[(header, &spoofed)]));
            // Without the header, only the unix socket itself is local.
            assert!(!is_local(&policy, LOOPBACK, &[]), "{header}");
            assert!(is_local(&policy, None, &[]), "{header}");
        }
    }

    #[test]
    fn a_unix_request_with_other_forwarding_headers_is_not_local() {
        let policy = policy(ClientAddrConfig::XForwardedFor);

        assert!(!is_local(&policy, None, &[("x-forwarded-proto", "https")]));
        assert!(!is_local(&policy, None, &[("forwarded", "for=127.0.0.1")]));
    }

    /// The status of `GET /api/clients`, with a local token or an administrator's
    /// session, from `peer`.
    async fn status(app: &TestApp, peer: Option<&str>, credential: (HeaderName, &str)) -> u16 {
        let mut request = http::Request::get("/api/clients")
            .header(credential.0, credential.1)
            .body(axum::body::Body::empty())
            .unwrap();
        if let Some(peer) = peer {
            request
                .extensions_mut()
                .insert(ConnectInfo(Peer::Tcp(peer.parse().unwrap())));
        }
        let response = app.router.clone().oneshot(request).await.unwrap();
        response.status().as_u16()
    }

    #[tokio::test]
    async fn only_the_local_token_is_held_to_this_machine() {
        let app = TestApp::builder()
            .configure(|config| config.bootstrap.require_local = Some(true))
            .account("admin@example.com", "correct-horse", true)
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
        .unwrap();
        let bearer = format!("Bearer {}", token.revealed());
        let bearer = (header::AUTHORIZATION, bearer.as_str());
        let session = app.login("admin@example.com", "correct-horse").await;
        let session = format!("{}={}", session.name(), session.value());

        assert_eq!(status(&app, LOOPBACK, bearer.clone()).await, 200);
        assert_eq!(status(&app, REMOTE, bearer.clone()).await, 401);
        assert_eq!(status(&app, None, bearer).await, 401);
        assert_eq!(
            status(&app, REMOTE, (header::COOKIE, session.as_str())).await,
            200
        );
    }

    #[test]
    fn a_bad_header_name_is_refused() {
        let config = BootstrapConfig {
            client_addr: ClientAddrConfig::TrustedHeader {
                header: "not a header".into(),
            },
            ..Default::default()
        };

        assert!(LocalPolicy::new(&config).is_err());
    }
}

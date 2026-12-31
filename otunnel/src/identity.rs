//! Headers which tell the upstream who is signed in.

use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use otool::user::AppUser;
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};

use crate::config::Config;

/// What is escaped in a display name, besides everything outside ASCII. `%` keeps decoding
/// unambiguous, and `+` protects it from decoders which turn it into a space.
const NAME_ESCAPES: &AsciiSet = &CONTROLS.add(b'%').add(b'+');

/// Headers which describe the connection or the message, or which otunnel sets itself. The
/// identity can't be sent in them.
const RESERVED: [&str; 17] = [
    "connection",
    "content-length",
    "forwarded",
    "host",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "via",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-proxy-request-id",
];

/// The `[proxy]` identity header settings can't be used.
#[derive(Debug, thiserror::Error)]
pub enum IdentityHeadersError {
    #[error("proxy.{setting} is not a valid header name: {name:?}")]
    Invalid { setting: &'static str, name: String },
    #[error("proxy.{setting} can't be {name}, which otunnel or HTTP itself uses")]
    Reserved {
        setting: &'static str,
        name: HeaderName,
    },
    #[error("proxy.{first} and proxy.{second} name the same header")]
    Duplicate {
        first: &'static str,
        second: &'static str,
    },
}

/// The person's `sub` can't be sent in a header without changing it.
#[derive(Debug, thiserror::Error)]
#[error("the user's identifier can't be sent in a header")]
pub struct UnsendableIdentity;

/// The headers which carry the signed-in person's identity.
#[derive(Debug, Clone, Default)]
pub struct IdentityHeaders {
    identity: Option<HeaderName>,
    provider: Option<HeaderName>,
    name: Option<HeaderName>,
}

impl IdentityHeaders {
    /// The headers `config` asks for.
    pub fn from_config(config: &Config) -> Result<Self, IdentityHeadersError> {
        let proxy = &config.proxy;
        let headers = Self {
            identity: parse("identity_header", proxy.identity_header.as_deref())?,
            provider: parse("provider_header", proxy.provider_header.as_deref())?,
            name: parse("name_header", proxy.name_header.as_deref())?,
        };

        let named = [
            ("identity_header", &headers.identity),
            ("provider_header", &headers.provider),
            ("name_header", &headers.name),
        ];
        for (i, (second, b)) in named.iter().enumerate() {
            for (first, a) in &named[..i] {
                if let (Some(a), Some(b)) = (a, b)
                    && same_variable(a, b)
                {
                    return Err(IdentityHeadersError::Duplicate { first, second });
                }
            }
        }

        let providers =
            config.providers.providers.len() + usize::from(config.providers.provider.is_some());
        if headers.identity.is_some() && headers.provider.is_none() && providers > 1 {
            tracing::warn!(
                "proxy.identity_header is set without proxy.provider_header: \
                 the upstream can't tell apart people from different providers"
            );
        }
        Ok(headers)
    }

    /// Replace the client's copies of the headers with `user`'s identity.
    pub fn apply(&self, headers: &mut HeaderMap, user: &AppUser) -> Result<(), UnsendableIdentity> {
        let configured: Vec<_> = [&self.identity, &self.provider, &self.name]
            .into_iter()
            .flatten()
            .collect();
        if configured.is_empty() {
            return Ok(());
        }

        let forged: Vec<_> = headers
            .keys()
            .filter(|sent| configured.iter().any(|name| same_variable(sent, name)))
            .cloned()
            .collect();
        for name in forged {
            headers.remove(name);
        }
        refuse_http_upgrade(headers);

        if let Some(name) = &self.identity {
            headers.insert(name, identity_value(&user.username)?);
        }
        if let Some(name) = &self.provider {
            headers.insert(name, identity_value(user.provider.as_str())?);
        }
        if let (Some(name), Some(display_name)) = (&self.name, &user.display_name) {
            let encoded = utf8_percent_encode(display_name, NAME_ESCAPES).to_string();
            let value = HeaderValue::try_from(encoded).expect("only printable ASCII is left");
            headers.insert(name, value);
        }
        Ok(())
    }
}

fn parse(
    setting: &'static str,
    name: Option<&str>,
) -> Result<Option<HeaderName>, IdentityHeadersError> {
    let Some(name) = name else { return Ok(None) };
    let name: HeaderName = name.parse().map_err(|_| IdentityHeadersError::Invalid {
        setting,
        name: name.to_owned(),
    })?;
    if RESERVED
        .iter()
        .any(|reserved| same_variable(&HeaderName::from_static(reserved), &name))
    {
        return Err(IdentityHeadersError::Reserved { setting, name });
    }
    Ok(Some(name))
}

/// Whether an upstream might take one header for the other. CGI and WSGI turn header names
/// into variable names, where `X-User` and `X_User` are the same.
fn same_variable(a: &HeaderName, b: &HeaderName) -> bool {
    let variable = |byte: u8| {
        if byte.is_ascii_alphanumeric() {
            byte
        } else {
            b'_'
        }
    };
    a.as_str()
        .bytes()
        .map(variable)
        .eq(b.as_str().bytes().map(variable))
}

/// Forward a request to switch to another version of HTTP (such as `h2c`) as an ordinary
/// request, which RFC 9110 allows. After the switch, the client could send further requests
/// with any headers it likes, as otunnel only relays the bytes of an upgraded connection.
fn refuse_http_upgrade(headers: &mut HeaderMap) {
    let is_http = |protocol: &[u8]| {
        let name = protocol.split(|&b| b == b'/').next().unwrap_or_default();
        let name = name.trim_ascii();
        // `TLS` switches to HTTP over TLS (RFC 2817).
        [&b"h2c"[..], b"h2", b"http", b"tls"]
            .iter()
            .any(|http| name.eq_ignore_ascii_case(http))
    };
    let refused = headers
        .get_all(header::UPGRADE)
        .iter()
        .any(|value| value.as_bytes().split(|&b| b == b',').any(is_http));
    if refused {
        headers.remove(header::UPGRADE);
        headers.remove(header::CONNECTION);
    }
}

/// `id` exactly as it is. Two people must never look the same to the upstream, so this fails
/// if the upstream could read back something else, such as after trimming spaces.
fn identity_value(id: &str) -> Result<HeaderValue, UnsendableIdentity> {
    let printable = id.bytes().all(|b| matches!(b, b' '..=b'~'));
    if id.is_empty() || !printable || id.trim() != id {
        return Err(UnsendableIdentity);
    }
    HeaderValue::from_str(id).map_err(|_| UnsendableIdentity)
}

#[cfg(test)]
mod tests {
    use oath::server::ProviderId;

    use super::*;

    fn headers() -> IdentityHeaders {
        IdentityHeaders {
            identity: Some(HeaderName::from_static("x-user")),
            provider: None,
            name: Some(HeaderName::from_static("x-name")),
        }
    }

    fn user(sub: &str) -> AppUser {
        AppUser::new(ProviderId::default(), sub.to_owned())
    }

    #[test]
    fn display_names_are_percent_encoded() {
        for (name, expected) in [
            ("Alice Smith", "Alice Smith"),
            ("Zoë", "Zo%C3%AB"),
            ("100% + 1", "100%25 %2B 1"),
            ("a\r\nX-User: b", "a%0D%0AX-User: b"),
        ] {
            let mut map = HeaderMap::new();
            let user = user("1").with_display_name(Some(name.to_owned()));
            headers().apply(&mut map, &user).unwrap();
            assert_eq!(map["x-name"], expected);
        }
    }

    #[test]
    fn a_sub_which_would_change_is_refused() {
        for sub in ["", " alice", "alice ", "zoë", "a\nb", "a\tb"] {
            let result = headers().apply(&mut HeaderMap::new(), &user(sub));
            assert!(result.is_err(), "{sub:?}");
        }
        let mut map = HeaderMap::new();
        headers().apply(&mut map, &user("auth0|50%")).unwrap();
        assert_eq!(map["x-user"], "auth0|50%");
    }

    #[test]
    fn switching_to_http_is_refused() {
        for (upgrade, kept) in [
            ("websocket", true),
            ("h2c", false),
            ("websocket, H2C", false),
            ("HTTP/2.0", false),
            ("TLS/1.2, HTTP/1.1", false),
        ] {
            let mut map = HeaderMap::new();
            map.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            map.insert(header::UPGRADE, HeaderValue::from_static(upgrade));
            headers().apply(&mut map, &user("1")).unwrap();
            assert_eq!(map.contains_key(header::UPGRADE), kept, "{upgrade}");
            assert_eq!(map.contains_key(header::CONNECTION), kept, "{upgrade}");
        }
    }
}

//! Headers which tell an app who is signed in.
//!
//! The `sub` is sent as it is, and the display name as percent-encoded UTF-8. Whatever forwards
//! requests to the app has to remove the client's own copies of the headers.

use http::header::{HeaderMap, HeaderName, HeaderValue};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};

use crate::config::ProvidersConfig;
use crate::user::AppUser;

/// What is escaped in a display name, besides everything outside ASCII. `%` keeps decoding
/// unambiguous, and `+` protects it from decoders which turn it into a space.
const NAME_ESCAPES: &AsciiSet = &CONTROLS.add(b'%').add(b'+');

/// Headers which describe the connection or the message, or which a proxy sets itself. The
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

/// The settings which name the headers, as an app's config has them.
#[derive(Debug, Clone, Copy, Default)]
pub struct IdentityHeaderNames<'a> {
    /// The config table the settings are in, for error messages.
    pub section: &'static str,
    /// `identity_header`: holds the person's `sub`.
    pub identity: Option<&'a str>,
    /// `provider_header`: holds the ID of the provider they signed in with.
    pub provider: Option<&'a str>,
    /// `name_header`: holds their display name.
    pub name: Option<&'a str>,
}

/// The identity header settings can't be used.
#[derive(Debug, thiserror::Error)]
pub enum IdentityHeadersError {
    /// Not a header name.
    #[error("{section}.{setting} is not a valid header name: {name:?}")]
    Invalid {
        /// The config table.
        section: &'static str,
        /// The setting in it.
        setting: &'static str,
        /// What it was set to.
        name: String,
    },
    /// The header already has a meaning.
    #[error("{section}.{setting} can't be {name}, which HTTP or the proxy itself uses")]
    Reserved {
        /// The config table.
        section: &'static str,
        /// The setting in it.
        setting: &'static str,
        /// What it was set to.
        name: HeaderName,
    },
    /// Two settings name one header.
    #[error("{section}.{first} and {section}.{second} name the same header")]
    Duplicate {
        /// The config table.
        section: &'static str,
        /// One setting.
        first: &'static str,
        /// The other setting.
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
    /// Check the configured `names`. Logs a warning if people from different `providers` could
    /// look the same.
    pub fn new(
        names: IdentityHeaderNames<'_>,
        providers: &ProvidersConfig,
    ) -> Result<Self, IdentityHeadersError> {
        let section = names.section;
        let headers = Self {
            identity: parse(section, "identity_header", names.identity)?,
            provider: parse(section, "provider_header", names.provider)?,
            name: parse(section, "name_header", names.name)?,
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
                    return Err(IdentityHeadersError::Duplicate {
                        section,
                        first,
                        second,
                    });
                }
            }
        }

        let providers = providers.providers.len() + usize::from(providers.provider.is_some());
        if headers.identity.is_some() && headers.provider.is_none() && providers > 1 {
            tracing::warn!(
                "{section}.identity_header is set without {section}.provider_header: \
                 the app can't tell apart people from different providers"
            );
        }
        Ok(headers)
    }

    /// Whether no header is configured.
    pub fn is_empty(&self) -> bool {
        self.configured().next().is_none()
    }

    fn configured(&self) -> impl Iterator<Item = &HeaderName> {
        [&self.identity, &self.provider, &self.name]
            .into_iter()
            .flatten()
    }

    /// Remove the client's copies of the headers, however they are spelled.
    pub fn remove(&self, headers: &mut HeaderMap) {
        let forged: Vec<_> = headers
            .keys()
            .filter(|sent| self.configured().any(|name| same_variable(sent, name)))
            .cloned()
            .collect();
        for name in forged {
            headers.remove(name);
        }
    }

    /// Set the headers to `user`'s identity. The display name is left out if it isn't known.
    pub fn insert(
        &self,
        headers: &mut HeaderMap,
        user: &AppUser,
    ) -> Result<(), UnsendableIdentity> {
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
    section: &'static str,
    setting: &'static str,
    name: Option<&str>,
) -> Result<Option<HeaderName>, IdentityHeadersError> {
    let Some(name) = name else { return Ok(None) };
    let name: HeaderName = name.parse().map_err(|_| IdentityHeadersError::Invalid {
        section,
        setting,
        name: name.to_owned(),
    })?;
    if RESERVED
        .iter()
        .any(|reserved| same_variable(&HeaderName::from_static(reserved), &name))
    {
        return Err(IdentityHeadersError::Reserved {
            section,
            setting,
            name,
        });
    }
    Ok(Some(name))
}

/// Whether an app might take one header for the other. CGI and WSGI turn header names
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

/// `id` exactly as it is. Two people must never look the same to the app, so this fails
/// if the app could read back something else, such as after trimming spaces.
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
            headers().insert(&mut map, &user).unwrap();
            assert_eq!(map["x-name"], expected);
        }
    }

    #[test]
    fn a_sub_which_would_change_is_refused() {
        for sub in ["", " alice", "alice ", "zoë", "a\nb", "a\tb"] {
            let result = headers().insert(&mut HeaderMap::new(), &user(sub));
            assert!(result.is_err(), "{sub:?}");
        }
        let mut map = HeaderMap::new();
        headers().insert(&mut map, &user("auth0|50%")).unwrap();
        assert_eq!(map["x-user"], "auth0|50%");
    }
}

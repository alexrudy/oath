//! Which redirect URIs a client may register.

use http::Uri;
use http::uri::Authority;

const MAX_URI_LEN: usize = 2048;

/// Schemes which are never a place to send a person back to.
const REFUSED_SCHEMES: [&str; 8] = [
    "javascript",
    "data",
    "file",
    "vbscript",
    "about",
    "blob",
    "ftp",
    "ws",
];

/// Whether `pattern` covers `host`, whatever the case of either. A pattern is a host, or
/// `*.example.com` for any host below `example.com`, at any depth, but not `example.com`
/// itself.
pub(crate) fn host_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    let host = host.to_ascii_lowercase();
    match pattern.strip_prefix("*.") {
        Some(parent) => host
            .strip_suffix(parent)
            .is_some_and(|rest| rest.len() > 1 && rest.ends_with('.')),
        None => host == pattern,
    }
}

/// Check a redirect domain: a host, or `*.example.com` for any host below one.
///
/// A wildcard is only for a confidential client. Somebody who can answer for one host below
/// the domain could start a sign-in of their own which ends there, and a public client has no
/// secret to stop them from redeeming the code.
///
/// The parent of a wildcard needs a dot in it, which refuses `*.com`. Other suffixes which
/// anyone may register under, such as `co.uk`, are not recognized.
pub fn check_redirect_domain(domain: &str, confidential: bool) -> Result<(), String> {
    domain
        .parse::<Authority>()
        .map_err(|_| format!("invalid redirect domain: {domain}"))?;
    if !domain.contains('*') {
        return Ok(());
    }
    let valid = domain.strip_prefix("*.").is_some_and(|parent| {
        parent.contains('.')
            && parent.split('.').all(|label| {
                !label.is_empty()
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    });
    if !valid {
        return Err(format!(
            "invalid redirect domain: {domain} (a wildcard is *.example.com, with no port)"
        ));
    }
    if !confidential {
        return Err(format!(
            "invalid redirect domain: {domain} (only a confidential client may have a wildcard)"
        ));
    }
    Ok(())
}

/// Check a redirect URI of a client that names itself.
pub fn check_redirect_uri(uri: &str) -> Result<Uri, String> {
    if uri.len() > MAX_URI_LEN {
        return Err("a redirect URI is too long".into());
    }
    if uri.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("a redirect URI may not hold spaces or control characters".into());
    }
    if uri.contains('#') {
        return Err("a redirect URI may not have a fragment".into());
    }
    let parsed: Uri = uri.parse().map_err(|_| format!("{uri:?} is not a URI"))?;
    let scheme = parsed
        .scheme_str()
        .ok_or_else(|| format!("{uri:?} has no scheme"))?
        .to_ascii_lowercase();

    match scheme.as_str() {
        "https" => {
            if parsed.host().is_none() {
                return Err("an https redirect URI needs a host".into());
            }
        }
        // RFC 8252 §7.3: a native client listens on a loopback address, on any port.
        "http" => {
            if !matches!(parsed.host(), Some("127.0.0.1" | "[::1]")) {
                return Err(
                    "an http redirect URI must be 127.0.0.1 or [::1]: anything else needs https"
                        .into(),
                );
            }
        }
        scheme if REFUSED_SCHEMES.contains(&scheme) => {
            return Err(format!("the scheme {scheme} is not allowed"));
        }
        // RFC 8252 §7.1: a private-use scheme, which the client's app handles.
        _ => {}
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wildcard_covers_the_hosts_below_its_parent() {
        for host in ["a.example.com", "a.b.example.com", "A.Example.COM"] {
            assert!(host_matches("*.example.com", host), "{host}");
        }
        for host in [
            "example.com",
            ".example.com",
            "badexample.com",
            "a.example.com.evil.test",
            "evil.test",
        ] {
            assert!(!host_matches("*.example.com", host), "{host}");
        }
        assert!(host_matches("a.example.com", "a.example.com"));
        assert!(!host_matches("a.example.com", "b.a.example.com"));
    }

    #[test]
    fn a_wildcard_domain_is_one_leading_label_of_a_confidential_client() {
        assert!(check_redirect_domain("*.example.com", true).is_ok());
        assert!(check_redirect_domain("*.example.com", false).is_err());
        for plain in ["app.example.com", "localhost", "localhost:8080"] {
            assert!(check_redirect_domain(plain, false).is_ok(), "{plain}");
        }
        for bad in [
            "*",
            "*.",
            "*.com",
            "*.com.",
            "*..com",
            "*example.com",
            "a.*.example.com",
            "*.*.example.com",
            "*.example.com:8443",
            "user@*.example.com",
            "*.user@example.com",
        ] {
            assert!(check_redirect_domain(bad, true).is_err(), "{bad}");
        }
    }
}

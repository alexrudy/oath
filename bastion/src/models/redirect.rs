//! Which redirect URIs a client may register.

use http::Uri;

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

/// Check a redirect URI of a client that names itself.
pub(crate) fn check_redirect_uri(uri: &str) -> Result<Uri, String> {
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

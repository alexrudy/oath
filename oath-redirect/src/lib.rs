//! Encode and decode redirect URIs.

use std::borrow::Cow;

use http::Uri;

pub mod config;
pub mod cookie;
pub mod extract;

/// Parse a `return_to` value that is either a Base64 token (as produced by
/// [`encode_return_to_str`]) or a plain same-origin path, returning the
/// validated plain path.
///
/// The two forms can't be confused: a plain path starts with `/`, which is
/// not in the Base64 URL alphabet.
pub fn parse_return_to(value: &str) -> Option<String> {
    if value.starts_with('/') {
        sanitize_return_to(value).map(str::to_owned)
    } else {
        decode_redirect_uri(Some(value)).map(Cow::into_owned)
    }
}

/// Decode a proposed redirect URI as a `Cow<str>`, returning `None` if decoding fails.
pub fn decode_redirect_uri(proposed: Option<&'_ str>) -> Option<Cow<'_, str>> {
    if let Some(proposed) = proposed {
        if let Ok(decoded) = data_encoding::BASE64URL_NOPAD.decode(proposed.as_bytes()) {
            if let Ok(data) = String::from_utf8(decoded) {
                if let Some(propsed) = sanitize_return_to(&data) {
                    return propsed.parse::<Uri>().map_or_else(
                        |error| {
                            tracing::trace!(
                                "Failed to decode proposed redirect URI: {} {}",
                                data,
                                error
                            );
                            None
                        },
                        |uri| {
                            tracing::trace!("Decoded proposed redirect URI: {}", uri);
                            uri.path_and_query().map_or_else(
                                || {
                                    tracing::trace!("Proposed redirect URI has no path: {}", uri);
                                    None
                                },
                                |p| Some(Cow::Owned(p.as_str().to_string())),
                            )
                        },
                    );
                } else {
                    tracing::trace!("Proposed redirect URI is invalid: {}", data);
                }
            } else {
                tracing::trace!(
                    "Failed to decode proposed redirect URI as utf-8: {}",
                    proposed
                );
            }
        } else {
            tracing::trace!(
                "Failed to decode proposed redirect URI from base64url: {}",
                proposed
            );
        }
    };
    None
}

/// Decode a proposed redirect URI as a relative path, falling back to the given fallback if decoding fails.
pub fn relative_redirect<'a>(proposed: Option<&'a str>, fallback: &'a str) -> Cow<'a, str> {
    decode_redirect_uri(proposed).unwrap_or_else(|| {
        tracing::debug!(proposed=%proposed.is_some(), "Using fallback redirect URI: {}", fallback);
        fallback.into()
    })
}

/// Encode a URI as a `return_to` token.
pub fn encode_redirect(uri: Uri) -> String {
    encode_return_to(&uri).expect("Mounted with path and query")
}

/// Encode a URI's path-and-query into a `return_to` token, or `None` if there
/// is nothing to preserve. Non-panicking variant for use in middleware.
pub fn encode_return_to(uri: &Uri) -> Option<String> {
    uri.path_and_query().and_then(|pq| {
        Some(data_encoding::BASE64URL_NOPAD.encode(sanitize_return_to(pq.as_str())?.as_bytes()))
    })
}

/// Encode a `return_to` token from a string value.
pub fn encode_return_to_str(value: &str) -> Option<String> {
    Some(data_encoding::BASE64URL_NOPAD.encode(sanitize_return_to(value)?.as_bytes()))
}

/// Validate a post-login `return_to` target, returning it if it's
/// safe to redirect to.
///
/// Only same-origin absolute paths are accepted, e.g.
/// `/profile?tab=1`. Rejected:
///
/// - anything not starting with exactly one `/`: absolute URLs,
///   scheme-relative `//host`, relative paths;
/// - backslashes, ASCII control characters, and whitespace anywhere:
///   browsers treat `\` as `/` and strip tabs and newlines, which
///   turns `/\host` or `/\t/host` into `//host`;
/// - `.` / `..` path segments (including `%2e`), which browsers
///   resolve before following the redirect;
/// - values over 2048 bytes, or that aren't a valid URI path and
///   query.
pub fn sanitize_return_to(value: &str) -> Option<&str> {
    const MAX_LEN: usize = 2048;

    if value.len() > MAX_LEN || !value.starts_with('/') {
        return None;
    }
    if matches!(value.as_bytes().get(1), Some(b'/' | b'\\')) {
        return None;
    }
    if value
        .bytes()
        .any(|b| b == b'\\' || b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }

    let path = value.split(['?', '#']).next().unwrap_or_default();
    let dot_segment = path.split('/').any(|segment| {
        let segment = segment.to_ascii_lowercase().replace("%2e", ".");
        segment == "." || segment == ".."
    });
    if dot_segment {
        return None;
    }

    value.parse::<http::uri::PathAndQuery>().ok()?;
    Some(value)
}

/// Sanitizes a loopback URL, returning `None` if it matches the given prefix.
pub fn sanitize_loopback<'l>(value: &'l str, prefix: &str) -> Option<&'l str> {
    let path = value.split(['?', '#']).next().unwrap_or_default();

    let prefix = prefix.trim_end_matches('/');
    if !prefix.is_empty()
        && (path == prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/')))
    {
        return None;
    }

    value.parse::<http::uri::PathAndQuery>().ok()?;
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_same_origin_paths() {
        for value in [
            "/",
            "/profile",
            "/a/b?c=1&d=2",
            "/authors",
            "/a%2Fb",
            "/x.y/z",
        ] {
            assert_eq!(sanitize_return_to(value), Some(value), "{value:?}");
        }
    }

    #[test]
    fn roundtrip() {
        for value in [
            "/",
            "/profile",
            "/a/b?c=1&d=2",
            "/authors",
            "/a%2Fb",
            "/x.y/z",
        ] {
            assert_eq!(
                decode_redirect_uri(encode_return_to_str(value).as_deref()).unwrap(),
                value
            );
        }
    }

    #[test]
    fn parse_accepts_token_or_plain_path() {
        assert_eq!(parse_return_to("/a/b?c=1").as_deref(), Some("/a/b?c=1"));
        let token = encode_return_to_str("/a/b?c=1").unwrap();
        assert_eq!(parse_return_to(&token).as_deref(), Some("/a/b?c=1"));
        assert!(parse_return_to("//evil.example.com").is_none());
        let evil = data_encoding::BASE64URL_NOPAD.encode(b"//evil.example.com");
        assert!(parse_return_to(&evil).is_none());
    }

    #[test]
    fn rejects_other_origins_and_relative_paths() {
        for value in [
            "",
            "profile",
            "https://evil.example.com",
            "//evil.example.com/path",
            "/\\evil.example.com",
            "/\t/evil.example.com",
            "/\n/evil.example.com",
            "/a\\b",
            "/a b",
        ] {
            assert!(
                sanitize_return_to(value).is_none(),
                "{value:?} should be rejected"
            );
        }
    }

    #[test]
    fn rejects_dot_segments() {
        for value in ["/a/../b", "/./b", "/a/%2e%2e/b", "/a/%2E/b", "/a/..?x=1"] {
            assert!(
                sanitize_return_to(value).is_none(),
                "{value:?} should be rejected"
            );
        }
    }

    #[test]
    fn rejects_overlong_values() {
        assert!(sanitize_return_to(&format!("/{}", "a".repeat(2048))).is_none());
    }
}

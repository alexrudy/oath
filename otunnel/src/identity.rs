//! Tells the upstream who is signed in, in place of whatever the client claims.

use http::header::{self, HeaderMap};
use otool::identity::{IdentityHeaders, UnsendableIdentity};
use otool::user::AppUser;

/// Replace the client's copies of the `identity` headers with `user`'s identity.
pub fn apply(
    identity: &IdentityHeaders,
    headers: &mut HeaderMap,
    user: &AppUser,
) -> Result<(), UnsendableIdentity> {
    if identity.is_empty() {
        return Ok(());
    }
    identity.remove(headers);
    refuse_http_upgrade(headers);
    identity.insert(headers, user)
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

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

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
            refuse_http_upgrade(&mut map);
            assert_eq!(map.contains_key(header::UPGRADE), kept, "{upgrade}");
            assert_eq!(map.contains_key(header::CONNECTION), kept, "{upgrade}");
        }
    }
}

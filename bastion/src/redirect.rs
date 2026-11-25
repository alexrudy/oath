use std::borrow::Cow;

use http::Uri;

pub fn relative_redirect<'a>(proposed: Option<&str>, fallback: &'a str) -> Cow<'a, str> {
    if let Some(proposed) = proposed {
        if let Ok(decoded) = data_encoding::BASE64URL_NOPAD.decode(proposed.as_bytes()) {
            if let Ok(data) = String::from_utf8(decoded) {
                return data.parse::<Uri>().map_or_else(
                    |error| {
                        tracing::trace!(
                            "Failed to decode proposed redirect URI: {} {}",
                            data,
                            error
                        );
                        fallback.into()
                    },
                    |uri| {
                        tracing::trace!("Decoded proposed redirect URI: {}", uri);
                        uri.path_and_query().map_or_else(
                            || {
                                tracing::trace!("Proposed redirect URI has no path: {}", uri);
                                fallback.into()
                            },
                            |p| p.as_str().to_string().into(),
                        )
                    },
                );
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
    tracing::trace!(proposed=%proposed.is_some(), "Using fallback redirect URI: {}", fallback);
    fallback.into()
}

pub fn encode_redirect(uri: Uri) -> String {
    encode_return_to(&uri).expect("Mounted with path and query")
}

/// Encode a URI's path-and-query into a `return_to` token, or `None` if there
/// is nothing to preserve. Non-panicking variant for use in middleware.
pub fn encode_return_to(uri: &Uri) -> Option<String> {
    uri.path_and_query()
        .map(|pq| data_encoding::BASE64URL_NOPAD.encode(pq.as_str().as_bytes()))
}

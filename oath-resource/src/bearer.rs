//! Taking a bearer token from a request (RFC 6750 §2.1).

use http::{HeaderMap, header::AUTHORIZATION};

/// A request had an `Authorization` header which is not one bearer token.
///
/// It must be refused, and not treated as having no credential: otherwise a bad token would
/// fall through to whatever else would admit the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the Authorization header is not a bearer token")]
pub struct MalformedCredential;

/// The token of a request's `Authorization: Bearer <token>` header, or `None` if the request
/// has no `Authorization` header at all.
pub fn bearer_token(headers: &HeaderMap) -> Result<Option<&str>, MalformedCredential> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(MalformedCredential);
    }
    let (scheme, token) = value
        .to_str()
        .ok()
        .and_then(|value| value.split_once(' '))
        .ok_or(MalformedCredential)?;
    let token = token.trim();
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() || token.contains(' ') {
        return Err(MalformedCredential);
    }
    Ok(Some(token))
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    fn headers(values: &[&'static str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(AUTHORIZATION, HeaderValue::from_static(value));
        }
        headers
    }

    #[test]
    fn one_bearer_token_is_taken() {
        assert_eq!(bearer_token(&headers(&[])), Ok(None));
        assert_eq!(bearer_token(&headers(&["Bearer abc"])), Ok(Some("abc")));
        assert_eq!(bearer_token(&headers(&["bearer abc"])), Ok(Some("abc")));
    }

    #[test]
    fn anything_else_is_malformed_rather_than_absent() {
        for values in [
            &["Basic dXNlcg=="][..],
            &["Bearer"],
            &["Bearer "],
            &["abc"],
            &["Bearer a b"],
            &["Bearer a", "Bearer b"],
        ] {
            assert_eq!(
                bearer_token(&headers(values)),
                Err(MalformedCredential),
                "{values:?}"
            );
        }
    }
}

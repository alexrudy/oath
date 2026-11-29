//! Helpers for retaining a `return_to` token in a cookie instead of the URL.
//!
//! The cookie holds the same Base64 token used in the `return_to` query
//! parameter. Tokens are validated before they are stored and again when read
//! back, so the cookie does not need to be trusted (though callers may still
//! sign or encrypt it).

use ::cookie::{Cookie, SameSite, time::Duration};

use crate::decode_redirect_uri;

/// Default cookie name for a retained `return_to` token.
pub const RETURN_TO_COOKIE: &str = "return-to";

/// How long a retained `return_to` token is kept.
const MAX_AGE: Duration = Duration::minutes(30);

/// Build a cookie retaining `token` (a Base64 `return_to` value), or `None` if
/// the token doesn't decode to a safe same-origin path.
pub fn return_to_cookie(name: &'static str, token: &str) -> Option<Cookie<'static>> {
    decode_redirect_uri(Some(token))?;
    Some(
        Cookie::build((name, token.to_owned()))
            .path("/")
            .http_only(true)
            .same_site(SameSite::Lax)
            .max_age(MAX_AGE)
            .build(),
    )
}

/// The token held by a `return_to` cookie, if it is still valid.
pub fn cookie_return_to(cookie: Option<&Cookie<'_>>) -> Option<String> {
    let value = cookie?.value();
    decode_redirect_uri(Some(value)).map(|_| value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode_return_to_str;

    #[test]
    fn roundtrip() {
        let token = encode_return_to_str("/a/b?c=1").unwrap();
        let cookie = return_to_cookie(RETURN_TO_COOKIE, &token).unwrap();
        assert_eq!(cookie_return_to(Some(&cookie)), Some(token));
    }

    #[test]
    fn rejects_invalid_tokens() {
        let evil = data_encoding::BASE64URL_NOPAD.encode(b"//evil.example.com");
        assert!(return_to_cookie(RETURN_TO_COOKIE, &evil).is_none());
        assert!(return_to_cookie(RETURN_TO_COOKIE, "/plain").is_none());

        let cookie = Cookie::new(RETURN_TO_COOKIE, evil);
        assert!(cookie_return_to(Some(&cookie)).is_none());
        assert!(cookie_return_to(None).is_none());
    }
}

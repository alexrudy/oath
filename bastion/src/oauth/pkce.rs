//! PKCE (Proof Key for Code Exchange, RFC 7636) verification.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;

/// Verify a PKCE `code_verifier` against the stored `code_challenge`.
///
/// `method` is the `code_challenge_method` recorded at authorization time:
/// - `"S256"` (recommended): the verifier is SHA-256 hashed and base64url (no pad) encoded,
///   then compared to the challenge.
/// - `"plain"` or absent: the verifier is compared to the challenge directly.
/// - anything else: rejected.
pub fn verify_pkce(verifier: &str, challenge: &str, method: Option<&str>) -> bool {
    match method.unwrap_or("plain") {
        "S256" => {
            let digest = Sha256::digest(verifier.as_bytes());
            let computed = URL_SAFE_NO_PAD.encode(digest);
            computed.as_bytes().ct_eq(challenge.as_bytes()).into()
        }
        "plain" => verifier.as_bytes().ct_eq(challenge.as_bytes()).into(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_s256_success() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        assert!(verify_pkce(verifier, &challenge, Some("S256")));
    }

    #[test]
    fn test_s256_failure() {
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(b"correct-verifier"));
        assert!(!verify_pkce("wrong-verifier", &challenge, Some("S256")));
    }

    #[test]
    fn test_plain_success() {
        assert!(verify_pkce("abc123", "abc123", Some("plain")));
        assert!(verify_pkce("abc123", "abc123", None));
    }

    #[test]
    fn test_plain_failure() {
        assert!(!verify_pkce("abc123", "xyz789", Some("plain")));
        assert!(!verify_pkce("abc123", "xyz789", None));
    }

    #[test]
    fn test_unknown_method_rejected() {
        assert!(!verify_pkce("abc", "abc", Some("S512")));
    }
}

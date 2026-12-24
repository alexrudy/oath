//! Test fixtures for what is kept in the database.

use serde_json::json;
use webauthn_rs::prelude::{CredentialID, Passkey, Url, Webauthn, WebauthnBuilder};

use super::entities::PasskeyRow;

/// A syntactically valid passkey. Nothing verifies it cryptographically: the
/// tests only need WebAuthn's own serde representation to survive a round trip.
pub fn passkey(credential_id: &[u8]) -> Passkey {
    use data_encoding::BASE64URL_NOPAD;

    serde_json::from_value(json!({
        "cred": {
            "cred_id": BASE64URL_NOPAD.encode(credential_id),
            "cred": {
                "type_": "ES256",
                "key": { "EC_EC2": {
                    "curve": "SECP256R1",
                    "x": BASE64URL_NOPAD.encode(&[1u8; 32]),
                    "y": BASE64URL_NOPAD.encode(&[2u8; 32]),
                }},
            },
            "counter": 7,
            "transports": null,
            "user_verified": true,
            "backup_eligible": false,
            "backup_state": false,
            "registration_policy": "required",
            "extensions": {},
            "attestation": { "data": "None", "metadata": "None" },
            "attestation_format": "none",
        }
    }))
    .expect("passkey fixture")
}

/// How a passkey with this credential id is named in the database, and so in a URL.
pub fn credential_key(id: &CredentialID) -> String {
    PasskeyRow::credential_key(id)
}

/// A relying party for starting real ceremonies in tests.
pub fn webauthn() -> Webauthn {
    WebauthnBuilder::new("localhost", &Url::parse("http://localhost:3000").unwrap())
        .unwrap()
        .build()
        .unwrap()
}

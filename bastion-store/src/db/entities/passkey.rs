use data_encoding::BASE64URL_NOPAD;
use toasty::{Deferred, Json};
use uuid::Uuid;
use webauthn_rs::prelude::{CredentialID, Passkey};

use super::AccountRow;

/// A WebAuthn credential registered to an account.
#[derive(Debug, toasty::Model)]
#[table = "passkeys"]
pub struct PasskeyRow {
    /// URL-safe base64 of the WebAuthn credential id.
    #[key]
    pub credential_id: String,

    #[index]
    pub account_id: Uuid,

    #[belongs_to]
    pub account: Deferred<AccountRow>,

    /// User-facing name for this passkey.
    pub name: String,

    /// The full credential. WebAuthn updates its signature counter after each
    /// authentication, so it is rewritten as a whole.
    #[column(type = text)]
    pub passkey: Json<Passkey>,

    pub created_at: i64,
}

impl PasskeyRow {
    /// The primary-key encoding of a WebAuthn credential id.
    pub fn credential_key(id: &CredentialID) -> String {
        BASE64URL_NOPAD.encode(id.as_ref())
    }
}

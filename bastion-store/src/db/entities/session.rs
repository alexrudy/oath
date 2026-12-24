use crate::models::AuthenticationState;
use toasty::Json;
use uuid::Uuid;
use webauthn_rs::prelude::PasskeyRegistration;

/// An in-flight WebAuthn authentication ceremony.
///
/// The ceremony metadata and the WebAuthn state are one row, so they are
/// written and deleted atomically.
#[derive(Debug, toasty::Model)]
#[table = "auth_sessions"]
pub struct AuthSessionRow {
    #[key]
    pub id: Uuid,

    /// The account being authenticated, or none for a discoverable ceremony.
    /// Not a Toasty relation: a ceremony that outlives its account just fails
    /// when the account is looked up.
    pub account_id: Option<Uuid>,

    pub return_to: Option<String>,

    #[column(type = text)]
    pub state: Json<AuthenticationState>,

    pub created_at: i64,

    #[index]
    pub expires_at: i64,
}

/// An in-flight WebAuthn registration ceremony.
///
/// Keyed by the registration link `token` it was started from. The domain
/// session also has its own `session_id`, kept as a plain column.
#[derive(Debug, toasty::Model)]
#[table = "registration_sessions"]
pub struct RegistrationSessionRow {
    #[key]
    pub token: Uuid,

    pub session_id: Uuid,

    /// The account being created or changed. For a new account this is the id it
    /// will be created with, so no account row exists yet.
    pub account_id: Uuid,

    /// The name the user chose for the new passkey.
    pub passkey_name: String,

    pub return_to: Option<String>,

    #[column(type = text)]
    pub state: Json<PasskeyRegistration>,

    pub created_at: i64,

    #[index]
    pub expires_at: i64,
}

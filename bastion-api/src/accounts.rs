//! Account administration and registration: `/api/accounts` and `/api/register/{token}`.

use crate::RegistrationToken;
use base64urlsafedata::HumanBinaryData;
use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::account_grants::AccountGrants;
use crate::ids::AccountId;
use crate::passwords::{Passcode, Password};

/// Status of an account
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "lowercase")]
pub enum AccountStatus {
    /// Account is active and can be used
    Active,

    /// Account is disabled and cannot be used
    Disabled,
}

impl AccountStatus {
    /// Whether the account can be used.
    pub fn is_active(&self) -> bool {
        matches!(self, AccountStatus::Active)
    }
}

/// Information we might show to the user
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PasskeyInfo {
    /// Passkey credential ID
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub id: HumanBinaryData,

    /// User-friendly name for this passkey
    pub name: String,

    /// When this passkey was registered
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub created_at: Timestamp,
}

/// An account, as the account administration API returns it
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AccountInfo {
    /// The account's id
    pub id: AccountId,

    /// Email address of the account
    pub email: String,

    /// The name the person gave for the account, if any
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,

    /// Is this user an admin
    pub admin: bool,

    /// Account Status
    pub status: AccountStatus,

    /// Passkey Information
    pub passkeys: Vec<PasskeyInfo>,

    /// Password Information
    pub password: bool,
}

/// Mail is sent unless the request says not to.
fn notify_by_default() -> bool {
    true
}

/// The body of `POST /api/accounts`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateAccountRequest {
    /// The new account's address.
    pub email: String,

    /// Whether the new account is an administrator's.
    #[serde(default)]
    pub admin: bool,

    /// Whether to mail the link to the address.
    #[serde(default = "notify_by_default")]
    pub notify: bool,

    /// What the account may do in each client, by client id, from the moment it exists. Each is
    /// checked against the client's grants schema. The registration link is how the person
    /// claims it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub grants: BTreeMap<String, AccountGrants>,
}

/// A credential which a reset link replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "lowercase")]
pub enum Credential {
    /// The account's passkeys.
    Passkey,

    /// The account's password.
    Password,
}

/// The body of `POST /api/accounts/{id}/reset`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ResetAccountRequest {
    /// What the link replaces.
    pub credential: Credential,

    /// Whether to mail the link to the account's address.
    #[serde(default = "notify_by_default")]
    pub notify: bool,
}

/// What a person needs to complete a registration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RegistrationLinkInfo {
    /// The account the link is for. For a new account, the id it will have.
    pub account: AccountId,
    /// The address to send the link to: the new account's, or the existing
    /// account's current one.
    pub email: String,
    /// What identifies the link, and the credential for completing it.
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub token: RegistrationToken,
    /// What must be entered along with the link, if anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub code: Option<Passcode>,
}

/// A registration link, as the API returns it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct LinkResponse {
    /// The link itself.
    #[serde(flatten)]
    pub link: RegistrationLinkInfo,

    /// Where to complete the registration.
    pub url: String,
}

/// Request body for the registration endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RegistrationRequest {
    /// The address the link was made for.
    pub email: String,
    /// The emailed code, for a link that needs one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
    pub code: Option<Passcode>,
    /// The password the account will have.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = Password))]
    pub password: Password,
}

/// The account which a registration created.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RegistrationResponse {
    /// The account's id.
    pub account: AccountId,
    /// The account's address.
    pub email: String,
}

//! Typed identifiers, so that the id of one kind of thing cannot be passed where another's is
//! wanted.
//!
//! An id is made from a [`Uuid`] only where one enters Bastion: a database row, a token's
//! claims, a cookie, a request or the command line. Everywhere else it is passed along as
//! itself. Bastion's database rows hold the bare `Uuid`, and its repositories convert.
//!
//! Each of these serializes exactly as its `Uuid` does. [`PasskeyId`] is not a `Uuid`: an
//! authenticator chooses it.

use std::fmt;
use std::str::FromStr;

use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

macro_rules! uuid_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(
            Debug,
            Clone,
            Copy,
            PartialEq,
            Eq,
            Hash,
            PartialOrd,
            Ord,
            Serialize,
            Deserialize,
        )]
        #[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            /// The id that `uuid` is.
            pub const fn new(uuid: Uuid) -> Self {
                Self(uuid)
            }

            /// The bare `Uuid`, for storage and for protocols that know nothing of this type.
            pub const fn uuid(self) -> Uuid {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }

        impl FromStr for $name {
            type Err = uuid::Error;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(s).map(Self)
            }
        }
    };
}

uuid_id! {
    /// An account's identity. Refer to an account by this, not by its email.
    AccountId
}

impl AccountId {
    /// A new id, for an account that does not exist yet.
    pub fn generate() -> Self {
        Self(Uuid::now_v7())
    }
}

uuid_id! {
    /// A trusted publisher's identity.
    PublisherId
}

impl PublisherId {
    /// A new id, for a publisher that does not exist yet.
    pub fn generate() -> Self {
        Self(Uuid::now_v7())
    }
}

uuid_id! {
    /// The `jti` of a token that Bastion signed, or the id of an API token, which is what
    /// revokes it.
    ///
    /// The `jti` of a token from elsewhere, such as the OIDC token a publisher presents, is
    /// whatever string its issuer chose, and is not one of these.
    TokenId
}

/// A passkey's WebAuthn credential id.
///
/// It is written as unpadded URL-safe base64, so that it can be a segment of a path.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "utoipa", schema(value_type = String))]
#[serde(try_from = "String", into = "String")]
pub struct PasskeyId(Vec<u8>);

impl PasskeyId {
    /// The id that the credential id `bytes` is.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// The bare credential id, as WebAuthn knows it.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl fmt::Display for PasskeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&BASE64URL_NOPAD.encode(&self.0))
    }
}

/// A string which is not a [`PasskeyId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a passkey id is unpadded URL-safe base64")]
pub struct InvalidPasskeyId;

impl FromStr for PasskeyId {
    type Err = InvalidPasskeyId;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        BASE64URL_NOPAD
            .decode(s.as_bytes())
            .map(Self)
            .map_err(|_| InvalidPasskeyId)
    }
}

impl TryFrom<String> for PasskeyId {
    type Error = InvalidPasskeyId;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<PasskeyId> for String {
    fn from(id: PasskeyId) -> Self {
        id.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_is_written_as_its_uuid() {
        let uuid = Uuid::now_v7();
        let id = AccountId::new(uuid);

        assert_eq!(id.to_string(), uuid.to_string());
        assert_eq!(uuid.to_string().parse(), Ok(id));
        assert_eq!(
            serde_json::to_value(id).unwrap(),
            serde_json::to_value(uuid).unwrap()
        );
        assert_eq!(
            serde_json::from_value::<AccountId>(serde_json::json!(uuid)).unwrap(),
            id
        );
    }

    #[test]
    fn a_passkey_id_is_written_as_url_safe_base64() {
        let id = PasskeyId::new([0xfb, 0xff]);

        assert_eq!(id.to_string(), "-_8");
        assert_eq!("-_8".parse(), Ok(id.clone()));
        assert_eq!(serde_json::to_value(&id).unwrap(), serde_json::json!("-_8"));
        assert_eq!(
            serde_json::from_value::<PasskeyId>(serde_json::json!("-_8")).unwrap(),
            id
        );
        assert_eq!("+/8=".parse::<PasskeyId>(), Err(InvalidPasskeyId));
    }
}

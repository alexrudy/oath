//! Typed identifiers, so that the id of one kind of thing cannot be passed where another's is
//! wanted.
//!
//! An id is made from a [`Uuid`] only where one enters Bastion: a database row, a token's
//! claims, a cookie, a request or the command line. Everywhere else it is passed along as
//! itself. Bastion's database rows hold the bare `Uuid`, and its repositories convert.
//!
//! Each serializes exactly as its `Uuid` does.

use std::fmt;
use std::str::FromStr;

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
}

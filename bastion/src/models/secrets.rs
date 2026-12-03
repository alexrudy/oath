//! The values bastion issues which are worth something to whoever holds them.
//!
//! Each is redacted from `Debug` and has no `Display`, so recording one in a span or a
//! log takes a deliberate call to `reveal`. They serialize as the bare value.

use std::fmt;

pub use bastion_api::RegistrationToken;
use secret::Secret;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

macro_rules! redacted_debug {
    ($name:ident) => {
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(****)"))
            }
        }
    };
}

macro_rules! secret_string {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(Secret);

        impl $name {
            /// The value itself, to store it or to hand it to its owner.
            pub fn reveal(&self) -> &str {
                self.0.revealed()
            }
        }

        impl From<String> for $name {
            fn from(value: String) -> Self {
                Self(value.into())
            }
        }

        impl From<Secret> for $name {
            fn from(value: Secret) -> Self {
                Self(value)
            }
        }

        redacted_debug!($name);
    };
}

/// Names a WebAuthn ceremony which is in progress.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionId(Uuid);

impl SessionId {
    /// A new, time-ordered id.
    pub fn generate() -> Self {
        Self(Uuid::now_v7())
    }

    /// The id itself, to store it or to hand it to its owner.
    pub fn reveal(self) -> Uuid {
        self.0
    }
}

impl From<Uuid> for SessionId {
    fn from(value: Uuid) -> Self {
        Self(value)
    }
}

redacted_debug!(SessionId);

secret_string!(
    /// A single-use OAuth authorization code.
    AuthorizationCode
);

secret_string!(
    /// What a device polls for its tokens with (RFC 8628).
    DeviceCode
);

secret_string!(
    /// What a person types to answer a device's request, without a separator.
    UserCode
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_not_shown_but_serialize_bare() {
        let token = RegistrationToken::generate();
        assert_eq!(format!("{token:?}"), "RegistrationToken(****)");
        assert_eq!(
            serde_json::to_value(token).unwrap(),
            token.reveal().to_string()
        );

        let code = AuthorizationCode::from("abc".to_string());
        assert_eq!(format!("{code:?}"), "AuthorizationCode(****)");
        assert_eq!(serde_json::to_value(&code).unwrap(), "abc");
    }
}

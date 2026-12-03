use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The token in a registration link. Holding it is what opens the link.
///
/// It is redacted from `Debug` and has no `Display`, so recording it takes a deliberate
/// call to [`RegistrationToken::reveal`]. It serializes as the bare value.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RegistrationToken(Uuid);

impl RegistrationToken {
    /// A new random token.
    pub fn generate() -> Self {
        Self(Uuid::new_v4())
    }

    /// The token itself, to store it or to hand it to its owner.
    pub fn reveal(self) -> Uuid {
        self.0
    }
}

impl From<Uuid> for RegistrationToken {
    fn from(value: Uuid) -> Self {
        Self(value)
    }
}

impl fmt::Debug for RegistrationToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RegistrationToken(****)")
    }
}

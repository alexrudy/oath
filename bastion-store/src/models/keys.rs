pub use oath_jwks::WebKeySet;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

/// A private key in PEM form, and the id which names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PEMKey {
    /// The serialized PEM-encoded key.
    pub pem: Zeroizing<String>,
    /// The ID of the signing key.
    pub id: Uuid,
}

impl PEMKey {
    /// Wrap a PEM-encoded key, deriving its id.
    pub fn new(pem: Zeroizing<String>) -> Self {
        Self {
            pem,
            id: Uuid::new_v4(),
        }
    }
}

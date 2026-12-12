//! Common types for OAuth

pub mod discovery;
pub mod grant;
pub mod nonce;
pub mod oidc;
pub mod registration;
pub mod scopes;
pub mod token;
pub mod uri;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub use self::discovery::ProviderMetadata;
pub use self::nonce::Nonce;
pub use self::scopes::{Scope, ScopeSet};

/// Extra fields that are not part of the inner type.
pub type ExtraFields = BTreeMap<String, serde_json::Value>;

/// A wrapper around a type that preserves extra fields that are not part of the inner type.
///
/// This is used when processing foreign JSON data and we want to allow e.g. vendor-specific
/// fields to be recovered. Many types in OAuth2 support vendor-specified or other additional
/// fields, but we don't want to support them on e.g. outbound types when making a request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreserveFields<T> {
    /// The inner type.
    #[serde(flatten)]
    pub inner: T,

    /// Extra fields that are not part of the inner type.
    #[serde(flatten)]
    pub extra: ExtraFields,
}

impl<T> PreserveFields<T> {
    /// Creates a new [`PreserveFields`] with the given inner type.
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            extra: BTreeMap::new(),
        }
    }

    /// Returns the inner type and extra fields as separate values.
    pub fn into_parts(self) -> (T, ExtraFields) {
        (self.inner, self.extra)
    }
}

impl<T> AsRef<T> for PreserveFields<T> {
    fn as_ref(&self) -> &T {
        &self.inner
    }
}

impl<T> From<T> for PreserveFields<T> {
    fn from(inner: T) -> Self {
        Self::new(inner)
    }
}

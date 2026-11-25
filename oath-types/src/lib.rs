//! Common types for OAuth

pub mod discovery;
pub mod grant;
pub mod identity;
pub mod nonce;
pub mod scopes;
pub mod token;
pub mod uri;

pub use self::discovery::ProviderMetadata;
pub use self::identity::IdClaims;
pub use self::nonce::Nonce;
pub use self::scopes::{Scope, ScopeSet};

//! Common types for OAuth

pub mod discovery;
// pub mod grant;
// pub mod identity;
pub mod scopes;
// pub mod token;
pub mod uri;

pub use self::scopes::{Scope, ScopeSet};
pub use discovery::ProviderMetadata;

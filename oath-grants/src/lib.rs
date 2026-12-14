//! Grants: what a caller may do, and where.
//!
//! A [`Grant`] gives some *actions* on the things of one *kind* which a *pattern* covers: `read`
//! and `publish` on the repositories of `org/*`, or `deploy` on the hosts `*.example.com`. A
//! service describes its kinds and actions in a [`Schema`], and a grant is only valid against one.
//! [`Grants`] is a set of them, and answers whether a particular action on a particular thing is
//! allowed.
//!
//! This crate only decides. It knows nothing of tokens, HTTP or storage: how a service learns a
//! caller's grants, and which route needs which action, are for the service.
//!
//! ```
//! use oath_grants::{Grants, PatternKind, Schema};
//!
//! let schema = Schema::new()
//!     .kind("repository", PatternKind::Repository, ["read", "publish"])
//!     .default_kind("repository");
//!
//! let grants = Grants::parse(&schema, ["acme/*=read", "acme/app=read,publish"])?;
//! assert!(grants.allows("repository", "acme/app", "publish"));
//! assert!(!grants.allows("repository", "acme/other", "publish"));
//! # Ok::<(), oath_grants::GrantError>(())
//! ```
//!
//! Wherever something is not understood, the answer is no. A pattern never covers a name which
//! is not valid for its kind, and a grant which names an unknown kind or action is refused when
//! it is read, not ignored.

mod error;
mod grant;
mod pattern;
mod schema;

pub use error::GrantError;
pub use grant::{Detail, Grant, Grants};
pub use pattern::{HostPattern, Pattern, PatternKind, PrefixPattern, RepoPattern};
pub use schema::{KindSchema, Schema};

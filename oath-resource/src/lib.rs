//! What a *resource server* needs to accept bearer tokens.
//!
//! [`oath`](https://github.com/alexrudy/oath) is about consuming APIs and signing people in.
//! This is the other side: a service which is handed a token and must decide whether to
//! believe it.
//!
//! 1. [`bearer_token`] takes the token from a request's headers.
//! 2. [`JwtVerifier`] checks that it was issued by a configured [`Issuer`], for this service.
//!    It fetches the issuer's keys, and follows their rotation.
//! 3. [`ClaimMatch`] decides, for a token which is not about a person (a CI job's), which of a
//!    service's rules it satisfies.
//!
//! What a verified caller may *do* is the service's business, and is not decided here.
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use oath_resource::{HttpKeySource, Issuer, JwtVerifier};
//! # async fn example(headers: &http::HeaderMap) -> Result<(), Box<dyn std::error::Error>> {
//! let issuer = Issuer::new("idp", "https://idp.example.com").audience("my-service");
//! let verifier = JwtVerifier::new([issuer], Arc::new(HttpKeySource::new()))?;
//!
//! if let Some(token) = oath_resource::bearer_token(headers)? {
//!     let verified = verifier.verify(token).await?;
//!     println!("{}:{}", verified.provider, verified.sub);
//! }
//! # Ok(())
//! # }
//! ```

mod bearer;
mod keys;
mod rules;
mod verify;

pub use bearer::{MalformedCredential, bearer_token};
pub use keys::{HttpKeySource, KeySource, KeySourceError};
pub use rules::{ClaimMatch, ClaimMatchError};
pub use verify::{Issuer, IssuerError, JwtVerifier, Verified, VerifyError};

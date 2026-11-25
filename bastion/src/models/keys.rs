use std::sync::Arc;

use http::Uri;
use jaws::key::{JwkSet, PublicWebKey};
use jiff::Timestamp;

use crate::models::TrustedIssuer;

#[derive(Debug, Clone)]
pub struct WebKeySet {
    pub issuer: TrustedIssuer,

    pub uri: Uri,

    pub keys: Arc<JwkSet<PublicWebKey>>,

    pub fetched_at: Timestamp,
}

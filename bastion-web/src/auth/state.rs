//! What deciding who is calling needs, apart from the rest of the application.

use std::ops::Deref;
use std::sync::Arc;

use axum::extract::FromRef;
use axum_extra::extract::cookie::Key;

use super::audit::AuditLog;
use super::local::LocalPolicy;
use crate::ceilings::CeilingFiles;
use crate::config::ApiTokensConfig;
use crate::db::Database;
use crate::oauth::TokenManager;

/// The state of the extractors that authenticate a caller. A router may use them if its state
/// can produce this.
#[derive(Debug, Clone)]
pub struct AccessState(Arc<AccessStateInner>);

/// The fields of [`AccessState`].
#[derive(Debug)]
pub struct AccessStateInner {
    /// Accounts, publishers, registrars and API tokens.
    pub db: Database,
    /// Verifies bearer tokens.
    pub token_manager: Arc<TokenManager>,
    /// Where the local-access token may be used from.
    pub local_policy: LocalPolicy,
    /// Which API tokens are accepted.
    pub api_tokens: ApiTokensConfig,
    /// Registrar ceilings read from files.
    pub ceiling_files: CeilingFiles,
    /// Reads session cookies.
    pub cookie_key: Key,
    /// Whether session cookies carry `Secure`, which is so when the public origin is `https`.
    /// Off for a plain `http` origin, since some browsers refuse `Secure` cookies there.
    pub secure_cookies: bool,
}

impl AccessState {
    /// Gather what the extractors need.
    pub fn new(inner: AccessStateInner) -> Self {
        Self(Arc::new(inner))
    }

    /// The log that refusals and changes are recorded in.
    pub fn audit_log(&self) -> AuditLog {
        AuditLog::new(self.db.clone())
    }
}

impl Deref for AccessState {
    type Target = AccessStateInner;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl FromRef<AccessState> for Key {
    fn from_ref(state: &AccessState) -> Self {
        state.cookie_key.clone()
    }
}

use axum::extract::FromRef;
use cookie::Key;

use crate::config::Config;

#[derive(Debug, Clone)]
pub struct AppState {
    pub inner: otool::state::AppState,
}

impl AppState {
    pub async fn new(config: Config) -> Result<Self, otool::store::StoreError> {
        let providers = config.providers_config();
        Ok(Self {
            inner: otool::state::AppState::new(config.oath, providers, config.sessions).await?,
        })
    }
}

impl FromRef<AppState> for Key {
    fn from_ref(input: &AppState) -> Self {
        input.inner.cookie_key.clone()
    }
}

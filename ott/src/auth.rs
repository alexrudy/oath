//! `CurrentUser` extractors for ott's handlers.
//!
//! These wrap [`otool::auth`]: they identify the user from the session
//! cookie, then load ott's full [`AppUser`] record. ott is a browser app,
//! so a missing session redirects to the sign-in page at `/` (with a
//! `return_to` pointing back at the requested page) rather than
//! returning a 401.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::response::Redirect;
use oath::server::UserStore as _;

use crate::state::AppState;
use crate::user::AppUser;

/// Authenticated user, loaded from the session cookie and user store.
#[derive(Debug, Clone)]
pub struct CurrentUser(pub AppUser);

impl FromRequestParts<AppState> for CurrentUser {
    type Rejection = Redirect;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let redirect_home = |parts: &Parts| {
            let return_to = parts.uri.path_and_query().map(|p| p.as_str());
            Redirect::to(&state.state.oauth_router.with_return_to("/", return_to))
        };

        let session = otool::auth::CurrentUser::from_request_parts(parts, &state.state)
            .await
            .map_err(|_| redirect_home(parts))?;
        let user = state
            .state
            .users_store
            .get(&session.0.provider, &session.0.username)
            .await
            .ok()
            .flatten()
            .ok_or_else(|| redirect_home(parts))?;
        Ok(CurrentUser(user))
    }
}

/// Like [`CurrentUser`] but never rejects: returns `None` when there's
/// no valid session. Use this from handlers that want to branch on auth
/// state without forcing a redirect (e.g. the `/` landing page).
#[derive(Debug, Clone)]
pub struct OptionalCurrentUser(pub Option<AppUser>);

impl FromRequestParts<AppState> for OptionalCurrentUser {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let inner = CurrentUser::from_request_parts(parts, state)
            .await
            .ok()
            .map(|CurrentUser(user)| user);
        Ok(OptionalCurrentUser(inner))
    }
}

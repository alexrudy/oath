//! HTTP handlers for ott's own routes.

use std::sync::Arc;

use axum::extract::{Query, Request, State};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Redirect, Response};
use http::{HeaderName, HeaderValue, StatusCode};
use minijinja::context;
use oath::server::ServerError;
use serde::Deserialize;

use crate::auth::{CurrentUser, OptionalCurrentUser};
use crate::state::{AppState, ProviderLink};

#[derive(Debug, Deserialize)]
pub struct HomeParams {
    /// Where to go after signing in.
    #[serde(default)]
    return_to: Option<String>,
}

/// `GET /` — anonymous landing and provider chooser.
///
/// If the request carries a valid session cookie + user record, we
/// redirect to `return_to` (if valid) or `/profile`; otherwise render
/// the home template, carrying `return_to` into each provider's login
/// link.
pub async fn home(
    State(state): State<AppState>,
    OptionalCurrentUser(user): OptionalCurrentUser,
    Query(params): Query<HomeParams>,
) -> axum::response::Response {
    let return_to =
        oath_redirect::decode_redirect_uri(params.return_to.as_deref()).and_then(|proposed| {
            oath_redirect::sanitize_loopback(&proposed, &state.state.oauth_router.route_prefix)
                .map(|path| path.to_owned())
        });

    if user.is_some() {
        let dest = return_to.as_deref().unwrap_or("/profile");
        return Redirect::to(dest).into_response();
    }

    let router = &state.state.oauth_router;
    let providers = &state.state.providers;
    let root = providers
        .provider
        .iter()
        .map(|config| (router.login_path(), router.callback_path(), config));
    let named = providers.providers.iter().map(|(id, config)| {
        (
            router.provider_login_path(id),
            router.provider_callback_path(id),
            config,
        )
    });
    let providers: Vec<ProviderLink> = root
        .chain(named)
        .map(|(login_path, callback_path, config)| ProviderLink {
            login_path: router.with_return_to(&login_path, return_to.as_deref()),
            callback_uri: config
                .redirect_uri(&callback_path)
                .map(|uri| uri.to_string())
                .unwrap_or(callback_path),
            name: config.provider_name.clone(),
        })
        .collect();

    let tmpl = state
        .templates
        .get_template("home.html")
        .expect("home.html template was registered at startup");
    let body = tmpl
        .render(context! { providers => providers })
        .expect("home.html renders cleanly with built-in context");
    Html(body).into_response()
}

/// `GET /profile` — authenticated landing.
///
/// `CurrentUser` redirects to `/` if the session cookie is missing
/// or invalid, so by the time the body runs we have a real user.
pub async fn profile(
    State(state): State<AppState>,
    CurrentUser(user): CurrentUser,
) -> axum::response::Response {
    let user_json = serde_json::to_string_pretty(&user)
        .unwrap_or_else(|e| format!("(failed to serialize user: {e})"));
    let tmpl = state
        .templates
        .get_template("profile.html")
        .expect("profile.html template was registered at startup");
    let body = tmpl
        .render(context! {
            user => &user,
            user_json => user_json,
        })
        .expect("profile.html renders cleanly with built-in context");
    Html(body).into_response()
}

/// `GET /healthz` — reverse-proxy friendly probe.
pub async fn health() -> &'static str {
    "ok\n"
}

/// Header HTMX sets on every request it issues.
const HX_REQUEST: &str = "hx-request";

/// Header HTMX sets to the browser's current URL.
const HX_CURRENT_URL: &str = "hx-current-url";

/// Top-level response-rendering middleware.
///
/// Handlers and extractors return [`ServerError`], whose `IntoResponse` stashes it in
/// the response extensions with only a status code (see
/// `Error::into_response`). This layer removes it and renders the presentation
/// that fits the request:
///
/// * Unauthenticated (`401`) navigation → redirect to `/`, the sign-in page
///   listing every provider, with a `return_to` pointing back at the page
///   (for HTMX requests, the page in `HX-Current-URL`, not the fragment
///   endpoint); for HTMX requests an `HX-Redirect` header is used instead so
///   the browser performs a full-page navigation.
/// * Other HTMX requests → a small inline alert fragment, status preserved.
/// * Everything else → the full `error.html` page, status preserved.
///
/// Authenticated-but-forbidden failures use `403` (see `Error::forbidden`) and
/// therefore fall through to the error page rather than bouncing to login.
pub async fn render_errors(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let is_htmx = request.headers().contains_key(HX_REQUEST);
    let return_to = if is_htmx {
        request
            .headers()
            .get(HX_CURRENT_URL)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<http::Uri>().ok())
            .and_then(|uri| uri.path_and_query().map(|p| p.to_string()))
    } else {
        request.uri().path_and_query().map(|p| p.to_string())
    };

    let mut response = next.run(request).await;

    let Some(error) = response.extensions_mut().remove::<Arc<ServerError>>() else {
        return response;
    };

    let status = error.status_code();
    tracing::error!(error = %error, ?status, is_htmx, "request error");

    // Unauthenticated navigation: send them to the sign-in page. There's no
    // single login route to target, since `/auth/login` is only routed when
    // a default provider is configured.
    if status == StatusCode::UNAUTHORIZED {
        let location = state
            .state
            .oauth_router
            .with_return_to("/", return_to.as_deref());
        let location = location.as_str();
        if is_htmx {
            let mut response = StatusCode::NO_CONTENT.into_response();
            if let Ok(value) = HeaderValue::from_str(location) {
                response
                    .headers_mut()
                    .insert(HeaderName::from_static("hx-redirect"), value);
            }
            return response;
        }
        return Redirect::to(location).into_response();
    }

    // HTMX swaps responses into a fragment target, so a full page would be wrong.
    if is_htmx {
        let body = format!(
            "<div class=\"alert alert-danger\" role=\"alert\">{}</div>",
            html_escape(&error.to_string())
        );
        return (status, Html(body)).into_response();
    }

    // Default browser presentation: the full error page.
    let tmpl = state
        .templates
        .get_template("error.html")
        .expect("error.html template was registered at startup");

    match tmpl.render(context! { error => error.status_code().canonical_reason(), error_description => &error.to_string() }) {
        Ok(html) => (status, Html(html)).into_response(),
        Err(render_error) => {
            tracing::error!(error = %render_error, "failed to render error.html");
            (
                status,
                Html("An internal server error occurred".to_string()),
            )
                .into_response()
        }
    }
}

/// Minimal HTML-text escaping for values interpolated into an inline fragment.
fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

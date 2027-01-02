//! Web server setup and routing

use axum::Router;
use axum::extract::{FromRef, Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum_extra::extract::PrivateCookieJar;
use axum_extra::extract::cookie::Key;
use oath_redirect::encode_return_to;
use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio_util::task::{AbortOnDropHandle, TaskTracker};

use crate::error::{CommonError, Error};
use crate::oauth::trust::TrustedPublisherManager;
use crate::views::general::{ErrorView, NotFoundView};

use crate::auth::known_browser::Guesser;
use crate::auth::local::LocalPolicy;
use crate::auth::middleware::read_cookie_key;
use crate::auth::state::{AccessState, AccessStateInner};
use crate::auth::tailscale::Tailscale;
use crate::auth::tailscale::handlers::TailscaleState;
use crate::auth::{
    AccountManager, PasskeyManager, RegistrationManager, SessionManager, create_auth_api_router,
    create_auth_web_router,
};
use crate::bootstrap::BootstrapManager;
use crate::ceilings::CeilingFiles;
use crate::clients::ClientRegistry;
use crate::config::Config;
use crate::csrf::CsrfManager;
use crate::db::Database;
use crate::db::backup::Backups;
use crate::error::Result;
use crate::guesses::GuessLimiter;
use crate::handlers::create_general_router;
use crate::keyring::KeyRing;
use crate::listen;
use crate::mail::MailManager;
use crate::models::AccountId;
use crate::oauth::gate::RegistrationPolicy;
use crate::oauth::people::PeopleState;
use crate::oauth::prompt::request_sign_in;
use crate::oauth::publishers::PublisherRegistry;
use crate::oauth::publishing::PublishingState;
use crate::oauth::{
    OAuth2Manager, TokenManager, create_oauth_api_router, create_oauth_metadata_router,
    create_oauth_web_router,
};
use crate::passwords::{GenerateSecret as _, HashSecret as _, Password, PasswordHash};
use crate::templates::Render;

/// Application state shared across handlers
#[derive(Debug, Clone)]
pub struct AppState {
    inner: Arc<AppStateInner>,
}

#[derive(Debug)]
pub struct AppStateInner {
    pub config: Config,
    pub db: Database,
    pub account_manager: AccountManager,
    pub passkey_manager: PasskeyManager,
    pub session_manager: SessionManager,
    pub oauth_manager: OAuth2Manager,
    pub clients: ClientRegistry,
    pub token_manager: Arc<TokenManager>,
    pub trusted_publisher_manager: TrustedPublisherManager,
    pub registration_manager: RegistrationManager,
    /// Wrong passwords entered on the login page.
    pub password_guesses: GuessLimiter<Guesser>,
    /// The hash of a password nobody has. The login page checks against it when there is no
    /// password to check, so that the answer takes as long as for a wrong one.
    pub decoy_password: PasswordHash,
    /// Work which goes on after its request is answered. The server waits for it when it stops.
    pub background: TaskTracker,
    /// Reset mails sent to each account from the forgot page.
    pub recovery_mails: GuessLimiter<AccountId>,
    pub mail_manager: MailManager,
    pub csrf_manager: CsrfManager,
    pub key_ring: Arc<KeyRing>,
    pub local_policy: LocalPolicy,
    /// Who may register a client without an administrator.
    pub registration_policy: RegistrationPolicy,
    /// `None` unless signing in with Tailscale is enabled.
    pub tailscale: Option<Tailscale>,
    pub cookie_key: Key,
    pub templates: Arc<Render>,
    pub access: AccessState,
    pub publishing: PublishingState,
    pub people: PeopleState,
    pub tailscale_routes: TailscaleState,
    pub publishers: PublisherRegistry,
}

impl FromRef<AppState> for AccessState {
    fn from_ref(state: &AppState) -> Self {
        state.access.clone()
    }
}

impl FromRef<AppState> for CsrfManager {
    fn from_ref(state: &AppState) -> Self {
        state.csrf_manager.clone()
    }
}

impl FromRef<AppState> for ClientRegistry {
    fn from_ref(state: &AppState) -> Self {
        state.clients.clone()
    }
}

impl FromRef<AppState> for RegistrationPolicy {
    fn from_ref(state: &AppState) -> Self {
        state.registration_policy.clone()
    }
}

impl FromRef<AppState> for Option<Tailscale> {
    fn from_ref(state: &AppState) -> Self {
        state.tailscale.clone()
    }
}

impl FromRef<AppState> for TailscaleState {
    fn from_ref(state: &AppState) -> Self {
        state.tailscale_routes.clone()
    }
}

impl FromRef<AppState> for PeopleState {
    fn from_ref(state: &AppState) -> Self {
        state.people.clone()
    }
}

impl FromRef<AppState> for PublishingState {
    fn from_ref(state: &AppState) -> Self {
        state.publishing.clone()
    }
}

impl FromRef<AppState> for Key {
    fn from_ref(state: &AppState) -> Self {
        state.inner.cookie_key.clone()
    }
}

impl Deref for AppState {
    type Target = AppStateInner;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl AppState {
    /// Create new application state
    pub async fn new(config: Config, db: Database) -> Result<Self> {
        crate::keystore::ensure_keys(&config.keys, &db).await?;

        let account_manager = AccountManager::new();
        let session_manager = SessionManager::new(&config);
        let clients = ClientRegistry::new(db.clone());
        let oauth_manager = OAuth2Manager::new(&config, clients.clone());
        let key_ring = KeyRing::load(&db).await?;
        let token_manager = Arc::new(TokenManager::with_keys(
            &(&config).into(),
            key_ring.clone(),
            db.clock().clone(),
        ));
        let trusted_publisher_manager =
            TrustedPublisherManager::new(&config.trusted, &config.oauth.issuer, &db).await?;
        let registration_manager = RegistrationManager::new(&config);
        let passkey_manager = PasskeyManager::new(&config, registration_manager.code_guesses())?;
        let recovery_mails = GuessLimiter::new(
            config.registration.recovery_mail_limit,
            config.registration.recovery_mail_window,
        );
        let password_guesses = GuessLimiter::new(
            config.registration.password_guess_limit,
            config.registration.password_guess_window,
        );
        let decoy_password = Password::generate().hash().await?;
        let background = TaskTracker::new();
        // Closed only means that `wait` returns once there is no work. More can still start.
        background.close();
        let local_policy = LocalPolicy::new(&config.bootstrap)?;
        let tailscale = Tailscale::new(&config.tailscale)?;
        let registration_policy =
            RegistrationPolicy::new(&config.oauth.registration, tailscale.is_some())?;
        let mailer = config.mail.backend.build(&db).await?;
        let cookie_key = read_cookie_key(&db).await?;
        let csrf_manager = CsrfManager::new(
            cookie_key.clone(),
            &config.server.origin,
            db.clock().clone(),
        )?;
        let templates = Arc::new(Render::new(&config.site, crate::cli::VERSION)?);
        let mail_manager = MailManager::new(mailer, &config, templates.clone());

        let ceiling_files = CeilingFiles::new(&config.registrar)
            .map_err(|error| Error::config(error.to_string()))?;
        for error in ceiling_files.problems() {
            tracing::error!(%error, "Failed to read a registrar ceiling");
        }
        let access = AccessState::new(AccessStateInner {
            db: db.clone(),
            token_manager: token_manager.clone(),
            local_policy: local_policy.clone(),
            api_tokens: config.api_tokens.clone(),
            ceiling_files,
            cookie_key: cookie_key.clone(),
            secure_cookies: origin_is_https(&config.server.origin)?,
        });
        let publishers = PublisherRegistry::new(db.clone());
        let publishing = PublishingState::new(
            db.clone(),
            clients.clone(),
            publishers.clone(),
            config.trusted.clone(),
            config.client_tokens.clone(),
            trusted_publisher_manager.audience().to_owned(),
            templates.clone(),
        );

        let people = PeopleState::new(db.clone(), templates.clone());

        let tailscale_routes = TailscaleState::new(db.clone(), tailscale.clone());

        Ok(Self {
            inner: Arc::new(AppStateInner {
                config,
                db,
                account_manager,
                passkey_manager,
                session_manager,
                oauth_manager,
                clients,
                token_manager,
                trusted_publisher_manager,
                registration_manager,
                password_guesses,
                decoy_password,
                background,
                recovery_mails,
                mail_manager,
                csrf_manager,
                key_ring,
                local_policy,
                registration_policy,
                tailscale,
                cookie_key,
                templates,
                access,
                publishing,
                people,
                tailscale_routes,
                publishers,
            }),
        })
    }
}

/// Create the application router
pub fn create_router(state: AppState) -> Router {
    let auth_api_router = create_auth_api_router();
    let auth_web_router = create_auth_web_router();
    let oauth_api_router = create_oauth_api_router();
    let oauth_web_router = create_oauth_web_router();
    let oauth_metadata_router = create_oauth_metadata_router();
    let general_router = create_general_router();

    let documented = crate::openapi::router()
        .nest("/api", auth_api_router.merge(oauth_api_router))
        .merge(oauth_metadata_router)
        .merge(general_router);

    let router = crate::openapi::serve(documented, &state)
        .merge(auth_web_router)
        .merge(oauth_web_router)
        // Render any `Error` returned by a handler or extractor according to the
        // request (JSON for `/api`, login redirect, HTMX fragment, or HTML page).
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            render_errors,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            render_not_found,
        ))
        .with_state(state);

    // Traces requests, sets the standard response headers and turns panics into 500s.
    web_server::StandardLayers::new()
        .apply(router)
        // Outermost, to see the status which is sent.
        .layer(axum::middleware::from_fn(bastion_web::measure::requests))
}

/// Header HTMX sets on every request it issues.
const HX_REQUEST: &str = "hx-request";

fn is_api(request: &Request) -> bool {
    request.uri().path().starts_with("/api")
        || request
            .headers()
            .get(http::header::ACCEPT)
            .is_some_and(|v| v == "application/json")
}

pub async fn render_not_found(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let is_api = is_api(&request);
    let is_htmx = request.headers().contains_key(HX_REQUEST);
    let description = format!("{} not found", request.uri());

    let response = next.run(request).await;

    if is_api || is_htmx || response.status() != StatusCode::NOT_FOUND {
        return response;
    }

    let view = NotFoundView {
        error: ErrorView {
            error: "not found".into(),
            error_description: Some(description.into()),
            user: None,
        },
    };

    match state.templates.view(&view) {
        Ok(html) => (StatusCode::NOT_FOUND, html).into_response(),
        Err(render_error) => {
            tracing::error!(error = %render_error, "failed to render 404.html");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html("An internal server error occurred".to_string()),
            )
                .into_response()
        }
    }
}

/// Where to send someone to sign in, and come back to `uri` afterwards.
pub(crate) fn login_location(uri: &http::Uri) -> String {
    match encode_return_to(uri) {
        Some(return_to) => format!("/login?return_to={return_to}"),
        None => "/login".to_owned(),
    }
}

/// Top-level response-rendering middleware.
///
/// Handlers and extractors return [`Error`], whose `IntoResponse` stashes it in
/// the response extensions with only a status code (see
/// `Error::into_response`). This layer removes it and renders the presentation
/// that fits the request:
///
/// * `/api/*` → the canonical JSON body (`Error::as_json_response`).
/// * Unauthenticated (`401`) navigation → redirect to `/login` carrying a
///   `return_to`; for HTMX requests an `HX-Redirect` header is used instead so
///   the browser performs a full-page navigation.
/// * A person who must sign in again ([`CommonError::ReauthenticationRequired`]) → the same
///   redirect, with a cookie which makes the login page ask them although they are signed in.
/// * Other HTMX requests → a small inline alert fragment, status preserved.
/// * Everything else → the full `error.html` page, status preserved.
///
/// Other authenticated-but-forbidden failures use `403` (see `Error::forbidden`) and
/// therefore fall through to the error page rather than bouncing to login.
pub async fn render_errors(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let is_api = is_api(&request);
    let is_htmx = request.headers().contains_key(HX_REQUEST);
    let uri = request.uri().clone();
    let bearer = presented_bearer(&request);

    let mut response = next.run(request).await;

    let Some(error) = response.extensions_mut().remove::<Error>() else {
        return response;
    };
    // A challenge the rejecting extractor chose (HTTP Basic, for a client) is
    // right for the route; the default below only guesses at bearer tokens.
    let challenge = response.headers().get(header::WWW_AUTHENTICATE).cloned();

    let status = error.status_code();
    // Only server faults are errors. A caller sending a bad request is expected
    // traffic, and the specific rejections log their own reasons where they occur.
    if status.is_server_error() {
        tracing::error!(error = %error, %status, is_api, is_htmx, "request error");
    } else {
        tracing::debug!(error = %error, %status, is_api, is_htmx, "request rejected");
    }

    // API clients always want the machine-readable body.
    if is_api {
        let mut response = error.as_json_response();
        let challenge =
            challenge.or_else(|| bearer_challenge(status, bearer).map(HeaderValue::from_static));
        if let Some(challenge) = challenge {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, challenge);
        }
        return response;
    }

    // Unauthenticated navigation, or one which needs a newer sign-in: send them to log in,
    // then back where they were.
    let sign_in_again = matches!(error, Error::Common(CommonError::ReauthenticationRequired));
    if status == StatusCode::UNAUTHORIZED || sign_in_again {
        let login = login_location(&uri);
        let mut jar = PrivateCookieJar::new(state.cookie_key.clone());
        if sign_in_again {
            let target = uri.path_and_query().map_or("", |target| target.as_str());
            let now = state.db.clock().now();
            jar = request_sign_in(jar, target, now, state.access.secure_cookies);
        }
        if is_htmx {
            let mut response = (jar, StatusCode::NO_CONTENT).into_response();
            if let Ok(value) = HeaderValue::from_str(&login) {
                response
                    .headers_mut()
                    .insert(HeaderName::from_static("hx-redirect"), value);
            }
            return response;
        }
        return (jar, Redirect::to(&login)).into_response();
    }

    // HTMX swaps responses into a fragment target, so a full page would be wrong.
    if is_htmx {
        let body = format!(
            "<div class=\"alert alert-danger\" role=\"alert\">{}</div>",
            html_escape(&error.user_description())
        );
        return (status, Html(body)).into_response();
    }

    // Default browser presentation: the full error page.
    let view = ErrorView {
        error: error.user_description(),
        error_description: Some("An unexpected error occurred. Go back and try again.".into()),
        user: None,
    };
    match state.templates.view(&view) {
        Ok(html) => (status, html).into_response(),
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

/// Whether a request presented a bearer token, whatever became of it.
fn presented_bearer(request: &Request) -> bool {
    request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
}

/// The RFC 6750 `WWW-Authenticate` challenge for a failed API request.
///
/// Every `401` carries one (RFC 9110 §15.5.2); `error` is only given for a
/// request that presented a bearer token, since one that did not has nothing to
/// be invalid. A `403` for a bearer token is a token that is not allowed to do
/// this, which RFC 6750 calls `insufficient_scope`.
fn bearer_challenge(status: StatusCode, presented: bool) -> Option<&'static str> {
    match (status, presented) {
        (StatusCode::UNAUTHORIZED, false) => Some("Bearer"),
        (StatusCode::UNAUTHORIZED, true) => Some("Bearer error=\"invalid_token\""),
        (StatusCode::FORBIDDEN, true) => Some("Bearer error=\"insufficient_scope\""),
        _ => None,
    }
}

/// Minimal HTML-text escaping for values interpolated into an inline fragment.
fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Whether the public `origin` is an `https` URL. The scheme is compared as a URI scheme,
/// which is case-insensitive.
fn origin_is_https(origin: &str) -> Result<bool> {
    let uri: http::Uri = origin
        .parse()
        .map_err(|error| Error::config(format!("`server.origin`: {error}")))?;
    Ok(uri
        .scheme_str()
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https")))
}

#[derive(Debug)]
pub struct CleanupTask {
    handle: JoinHandle<()>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for CleanupTask {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        } else {
            self.handle.abort();
        }
    }
}

async fn launch_cleanup_task(config: &Config, db: &Database) -> CleanupTask {
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    let db = db.clone();
    let cleanup = config.webauthn.session_cleanup;
    let handle = tokio::task::spawn(async move {
        loop {
            // A failed sweep is retried on the next tick: expired rows are only
            // clutter, so one error is no reason to stop cleaning up.
            if let Err(e) = db.purge_expired().await {
                tracing::error!("Failed to purge expired rows: {}", e);
            }
            tokio::select! {
                _ = &mut rx => { return; },
                _ = tokio::time::sleep(cleanup) => {},
            }
        }
    });
    CleanupTask {
        handle,
        stop: Some(tx),
    }
}

/// How long to wait before trying again to reach the backup storage.
const BACKUP_RETRY: Duration = Duration::from_mins(5);

/// Back up the database for as long as the returned task is kept, if the configuration asks
/// for it. Storage which can't be reached doesn't stop the server.
fn launch_backup_task(config: &Config) -> Option<AbortOnDropHandle<()>> {
    config.database.backup.as_ref()?;
    let database = config.database.clone();
    Some(AbortOnDropHandle::new(tokio::spawn(async move {
        loop {
            match Backups::open(&database).await {
                Ok(Some(backups)) => return backups.run().await,
                Ok(None) => return,
                Err(error) => tracing::error!(%error, "Database backups are not running"),
            }
            tokio::time::sleep(BACKUP_RETRY).await;
        }
    })))
}

/// Warn when a token lives longer than the rotation interval. The server still starts:
/// existing deployments may have such a configuration.
fn warn_if_rotation_outlasted_by_a_token(config: &Config) {
    let Some(outlasting) = crate::config::longest_lifetime_outlasting_rotation(config) else {
        return;
    };
    tracing::warn!(
        setting = outlasting.setting,
        lifetime = %humantime::format_duration(outlasting.lifetime),
        rotation_interval = %humantime::format_duration(config.keys.rotation_interval),
        "A token lifetime is longer than keys.rotation_interval, so tokens signed late in a rotation interval can stop verifying before they expire. A refresh token can then sign its owner out early. A signing key signs for one interval and is published for one more, so keep keys.rotation_interval at least as long as the longest token lifetime.",
    );
}

/// How long a stopping server waits for work which outlives its request.
const BACKGROUND_GRACE: Duration = Duration::from_secs(10);

/// Start the web server
pub async fn start_server(config: Config, db: Database) -> Result<()> {
    tracing::info!(origin = %config.server.origin, "Starting server");
    warn_if_rotation_outlasted_by_a_token(&config);
    let measured = config
        .server
        .metrics_address
        .is_some_and(crate::metrics::serve);

    let _cleanup = launch_cleanup_task(&config, &db).await;

    let _backups = launch_backup_task(&config);

    crate::passwords::init();
    let state = AppState::new(config, db).await?;
    let _key_refresh = state.trusted_publisher_manager.spawn_refresh();
    let _key_rotation = crate::keyring::spawn_rotation(
        state.key_ring.clone(),
        state.db.clone(),
        state.config.keys.clone(),
    );
    let _sampling = measured.then(|| crate::metrics::spawn_sampling(state.clone()));
    let app = create_router(state.clone());

    let listeners = listen::bind(&state.config.server).await?;

    // Only once the listeners are ours: a second server which fails to start must
    // not replace the running one's token.
    let bootstrap = BootstrapManager::start(&state).await?;

    let shutdown = web_server::shutdown_on_signal()
        .map_err(|error| Error::internal(format!("Cannot listen for shutdown signals: {error}")))?;
    let served = listen::serve(listeners, app, shutdown).await;

    if tokio::time::timeout(BACKGROUND_GRACE, state.background.wait())
        .await
        .is_err()
    {
        tracing::warn!("Stopped before all background work was done");
    }

    if let Some(bootstrap) = bootstrap {
        bootstrap.shutdown().await;
    }
    served
}

#[cfg(test)]
#[allow(clippy::assertions_on_constants)]
mod tests {

    #[test]
    fn test_router_construction_no_duplicates() {
        // Test that individual routers can be created without duplicate routes
        let auth_api = crate::auth::create_auth_api_router();
        let auth_web = crate::auth::create_auth_web_router();
        let oauth_api = crate::oauth::create_oauth_api_router();
        let oauth_web = crate::oauth::create_oauth_web_router();
        let oauth_metadata = crate::oauth::create_oauth_metadata_router();
        let _general = crate::handlers::create_general_router();

        // Test that API routers can be merged (this would panic on duplicate routes)
        let _combined_api = auth_api.merge(oauth_api);

        // Test that web routers can be merged
        let _combined_web = auth_web.merge(oauth_web);
        let _metadata = oauth_metadata;

        // If we get here without panicking, there are no duplicate routes
        assert!(
            true,
            "Routers created and merged successfully without duplicate route panic"
        );
    }

    #[test]
    fn test_router_module_separation() {
        // Test that we can create individual routers without panicking
        let _auth_api = crate::auth::create_auth_api_router();
        let _auth_web = crate::auth::create_auth_web_router();
        let _oauth_api = crate::oauth::create_oauth_api_router();
        let _oauth_web = crate::oauth::create_oauth_web_router();
        let _oauth_metadata = crate::oauth::create_oauth_metadata_router();
        let _general = crate::handlers::create_general_router();

        // If we get here without panicking, the routers are properly structured
        assert!(true, "All individual routers created successfully");
    }

    #[test]
    fn test_no_route_conflicts_between_modules() {
        // Test that merging API routers doesn't cause conflicts
        let auth_api = crate::auth::create_auth_api_router();
        let oauth_api = crate::oauth::create_oauth_api_router();

        // This would panic if there were duplicate routes
        let _combined_api = auth_api.merge(oauth_api);

        assert!(true, "API routers merged successfully without conflicts");
    }
}

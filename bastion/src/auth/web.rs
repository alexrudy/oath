//! Authentication-related HTML page handlers

use crate::models::RegistrationToken;
use crate::models::{AccountId, AuditAction};
use crate::oauth::people::PeopleState;
use crate::oauth::prompt::sign_in_requested;
use std::borrow::Cow;

use axum::Form;
use axum::extract::FromRef as _;
use axum::response::Response;
use axum::{
    extract::{OriginalUri, Path, Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Redirect},
};
use axum_extra::extract::PrivateCookieJar;
use axum_extra::extract::cookie::Key;
use jiff::Timestamp;
use oath_redirect::cookie::{cookie_return_to, return_to_cookie};
use oath_redirect::relative_redirect;
use serde::{Deserialize, Serialize};
use tracing::Instrument as _;

use crate::auth::api_tokens;
use crate::auth::known_browser::{self, Guesser};
use crate::auth::middleware::{AdminUser, AuthenticatedUser, cookie};
use crate::auth::registration::load_link;
use crate::csrf::CsrfToken;
use crate::db::repos::Administered;
use crate::error::{AuthError, AuthErrorKind, CeremonyType, Error, Result};
use crate::models::registration::RegistrationMode;
use crate::models::{Account, RegistrationLink};
use crate::oauth::account_access_web::{clients_by_id, rows_for_account};
use crate::passwords::{Passcode, Password, PasswordError};
use crate::server::AppState;
use crate::views::account::{AccountView, AccountsView, RegistrationLinkView};
use crate::views::api_tokens::ApiTokensSection;
use crate::views::general::ErrorView;
use crate::views::sign_in::{ForgotView, LoginView, RegisterView, SetPasswordView};
use crate::views::tailscale::TailscaleSection;
use bastion_web::measure::{self, SignIn, SignInResult};

#[derive(Debug, Deserialize)]
pub struct LoginQuery {
    error: Option<String>,
    return_to: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LoginForm {
    pub email: String,
    pub password: Password,
    pub via: String,
    pub return_to: Option<String>,
    pub csrf: String,
}

/// The forgot form. A reset needs no password, and the login page sends none when passwords
/// are off.
#[derive(Debug, Deserialize)]
pub struct ForgotForm {
    pub email: String,
    pub via: String,
    pub csrf: String,
}

/// Name of the cookie which retains the (Base64-encoded) post-login destination.
const RETURN_TO_COOKIE: &str = "bastion-return-to";

/// What the login page says to someone who has entered too many wrong passwords.
const TOO_MANY_PASSWORDS: &str = "Too many wrong passwords. Wait a few minutes, then try again, or sign in with a passkey if you have one.";

/// What the login page says whenever a password does not sign in, whatever the reason.
const WRONG_CREDENTIALS: &str = "Incorrect email or password";

/// What the login page says to someone who knows the password of a disabled account.
const ACCOUNT_DISABLED: &str = "This account is disabled. Ask an administrator to enable it.";

/// Read a stored return-to value from the cookie, if it is still valid.
fn stored_return_to(jar: &PrivateCookieJar<Key>) -> Option<String> {
    cookie_return_to(jar.get(RETURN_TO_COOKIE).as_ref())
}

/// When a request which needs a new sign-in sent the person here, if one did: `return_to` leads
/// back to that request. It is an app's, or for a page of Bastion's own.
fn sign_in_asked_at(
    state: &AppState,
    jar: &PrivateCookieJar<Key>,
    return_to: Option<&str>,
) -> Option<Timestamp> {
    let target = relative_redirect(return_to, "");
    sign_in_requested(jar, &target, state.db.clock().now())
}

/// Whether a signed-in person has nothing to do on the login page: nothing asked for a
/// new sign-in, or this is one.
fn signed_in_since(user: &AuthenticatedUser, asked_at: Option<Timestamp>) -> bool {
    asked_at.is_none_or(|asked_at| user.authenticated_at() >= asked_at)
}

/// Login page
pub async fn login_page(
    State(state): State<AppState>,
    OriginalUri(original): OriginalUri,
    Query(params): Query<LoginQuery>,
    token: CsrfToken,
    jar: PrivateCookieJar<Key>,
    user: Option<AuthenticatedUser>,
) -> Result<Response> {
    // A valid query parameter takes precedence and is retained in a cookie;
    // otherwise fall back to a previously stored cookie value.
    let query_cookie = params
        .return_to
        .as_deref()
        .and_then(|value| return_to_cookie(RETURN_TO_COOKIE, value));
    let return_to = query_cookie
        .as_ref()
        .map(|cookie| cookie.value().to_owned())
        .or_else(|| stored_return_to(&jar));

    let asked_at = sign_in_asked_at(&state, &jar, return_to.as_deref());
    let again = user.is_some();
    if user.is_some_and(|user| signed_in_since(&user, asked_at)) {
        let uri = relative_redirect(return_to.as_deref(), "/account/@me");
        tracing::trace!("User already logged in, redirecting");
        return Ok((jar.remove(RETURN_TO_COOKIE), Redirect::to(&uri)).into_response());
    }

    // Move the destination out of the URL and into the cookie, then reload
    // the page without the (long) query parameter.
    if let Some(cookie) = query_cookie {
        let mut location = original.path().to_owned();
        if let Some(error) = params.error.as_deref() {
            let query = serde_urlencoded::to_string([("error", error)])
                .map_err(|e| Error::internal(e.to_string()))?;
            location.push('?');
            location.push_str(&query);
        }
        return Ok((jar.add(cookie), Redirect::to(&location)).into_response());
    }

    let html = state.templates.view(&LoginView {
        passwords_allowed: state.config.registration.allow_password_accounts,
        recovery_enabled: state.config.registration.recovery_enabled,
        error: params.error.as_deref().map(Cow::from),
        return_to: return_to.as_deref(),
        csrf: token.generate(),
        tailscale: state.tailscale.is_some(),
        again,
    })?;

    // Setting this header makes it easier to extract the return-to value
    // from the response.
    let mut headers = http::HeaderMap::new();
    if let Some(return_to) = return_to.as_deref() {
        headers.insert("x-return-to", return_to.parse().unwrap());
    }
    Ok((headers, html).into_response())
}

pub async fn post_login(
    State(state): State<AppState>,
    token: CsrfToken,
    jar: PrivateCookieJar<Key>,
    user: Option<AuthenticatedUser>,
    Form(login): Form<LoginForm>,
) -> Result<Response> {
    let return_to = login.return_to.clone().or_else(|| stored_return_to(&jar));

    let asked_at = sign_in_asked_at(&state, &jar, return_to.as_deref());
    let again = user.is_some();
    if user.is_some_and(|user| signed_in_since(&user, asked_at)) {
        let uri = relative_redirect(return_to.as_deref(), "/account/@me");
        tracing::trace!("User already logged in, redirecting");
        return Ok((jar.remove(RETURN_TO_COOKIE), Redirect::to(&uri)).into_response());
    }

    token.verify(&login.csrf)?;

    if login.via != "password" {
        return Err(AuthError::builder(AuthErrorKind::InvalidCredentials)
            .email(&login.email)
            .ceremony_type(CeremonyType::Authentication)
            .context("invalid login method")
            .build()
            .into());
    }

    if !state.config.registration.allow_password_accounts {
        return Err(AuthError::builder(AuthErrorKind::InvalidCredentials)
            .email(&login.email)
            .ceremony_type(CeremonyType::Authentication)
            .context("passwords are disabled")
            .build()
            .into());
    }

    tracing::debug!("Starting password authentication");

    // From here on, an email with no account, a disabled account, and one with no password are
    // answered like a wrong password, after the same work. Otherwise anyone could find out who
    // has an account.
    let account = state.db.accounts().get_by_email(&login.email).await?;

    let login_error = |status: StatusCode, error: &'static str| -> Result<Response> {
        let html = state.templates.view(&LoginView {
            passwords_allowed: state.config.registration.allow_password_accounts,
            recovery_enabled: state.config.registration.recovery_enabled,
            error: Some(error.into()),
            return_to: return_to.as_deref(),
            csrf: token.generate(),
            tailscale: state.tailscale.is_some(),
            again,
        })?;
        Ok((status, html).into_response())
    };

    // Refused before the password is checked, so that a guesser does not learn that one is
    // right.
    let now = state.db.clock().now();
    let guesser = Guesser::identify(&jar, &login.email, account.as_ref(), now);
    let account_id = account
        .as_ref()
        .map(|account| tracing::field::display(account.id));
    let Some(guess) = state.password_guesses.guess(guesser) else {
        tracing::warn!(
            account_id,
            known_browser = matches!(guesser, Guesser::Known(_)),
            "Too many wrong passwords"
        );
        measure::sign_in(SignIn::Password, SignInResult::Limited);
        return login_error(StatusCode::TOO_MANY_REQUESTS, TOO_MANY_PASSWORDS);
    };

    let credential = account
        .as_ref()
        .and_then(|account| Some((account, account.password.as_ref()?)));
    let hash = credential.map_or(&state.decoy_password, |(_, password)| password);
    let checked = hash.verify(&login.password).await;

    match (checked, credential) {
        (Ok(()), Some((account, _))) if !account.is_active() => {
            guess.forgive();
            tracing::info!(account_id = %account.id, "Refused the right password of a disabled account");
            measure::sign_in(SignIn::Password, SignInResult::Refused);
            login_error(StatusCode::FORBIDDEN, ACCOUNT_DISABLED)
        }
        (Ok(()), Some((account, password))) => {
            guess.forgive();

            // Create the session cookie (see `cookie` for how long it lasts)
            let secure = state.access.secure_cookies;
            let jar = jar
                .add(cookie(account.id, now, secure))
                .add(known_browser::cookie(account.id, password, now, secure))
                .remove(RETURN_TO_COOKIE);

            tracing::info!(
                account_id = %account.id,
                "Password authentication completed successfully"
            );
            measure::sign_in(SignIn::Password, SignInResult::Ok);

            let uri = relative_redirect(return_to.as_deref(), "/account/@me");
            Ok((jar, Redirect::to(&uri)).into_response())
        }
        (Err(PasswordError::Internal(msg)), _) => {
            guess.forgive();
            measure::sign_in(SignIn::Password, SignInResult::Error);
            Err(Error::internal(msg))
        }
        // Not even the decoy's own password signs in, since it belongs to no account.
        (Err(PasswordError::Invalid), _) | (Ok(()), None) => {
            tracing::info!(
                account_id,
                has_password = credential.is_some(),
                "Password sign-in refused"
            );
            measure::sign_in(SignIn::Password, SignInResult::Refused);
            // Recoverable: re-render the login form with an inline error. This is
            // a successful response, not an `Err`, so it keeps the page's context
            // (including a fresh CSRF token).
            login_error(StatusCode::UNAUTHORIZED, WRONG_CREDENTIALS)
        }
    }
}

pub async fn logout_page(
    user: Option<AuthenticatedUser>,
    Query(logout): Query<LoginQuery>,
) -> impl IntoResponse {
    let uri = relative_redirect(logout.return_to.as_deref(), "/");
    match user {
        Some(user) => (user.logout(), Redirect::to(&uri)).into_response(),
        None => {
            tracing::debug!("User was not logged in");
            Redirect::to(&uri).into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct RegisterQuery {
    error: Option<String>,
    return_to: Option<String>,
}

/// Registration page
pub async fn register_page(
    State(state): State<AppState>,
    csrf: CsrfToken,
    Path(token): Path<RegistrationToken>,
    Query(query): Query<RegisterQuery>,
) -> Result<Response> {
    // Load registration link
    let link = load_link(&state.db, token).await?;

    // Check if valid
    if !link.is_valid(state.db.clock().now()) {
        return invalid_link_page(&state, &link);
    }

    // The address shown on the page: the one a new account will have, or the
    // current address of the account an existing-account link is for.
    let existing_email = match &link.registration {
        RegistrationMode::NewAccount { .. } | RegistrationMode::AddPasskey { .. } => None,
        RegistrationMode::ResetPasskey { account, .. }
        | RegistrationMode::ResetPassword { account, .. }
        | RegistrationMode::SetPassword { account } => {
            let Some(account) = state.db.accounts().get_by_id(*account).await? else {
                tracing::info!(account_id = %account, "Registration link is for an account that no longer exists");
                return invalid_link_page(&state, &link);
            };
            Some(account.email)
        }
    };

    let view = match &link.registration {
        RegistrationMode::NewAccount {
            email, code_hash, ..
        } => RegisterView {
            create: true,
            mode: if state.config.registration.allow_password_accounts {
                "password"
            } else {
                "passkey"
            },
            needs_password: code_hash.is_some(),
            min_password_length: Password::MIN_LENGTH,
            email: email.as_str(),
            token,
            error: query.error.as_deref().map(Cow::Borrowed),
            return_to: query.return_to.as_deref(),
            csrf: csrf.generate(),
            user: None,
        },

        RegistrationMode::ResetPasskey { .. } => RegisterView {
            create: false,
            mode: "passkey",
            needs_password: true,
            min_password_length: Password::MIN_LENGTH,
            email: existing_email.as_deref().unwrap_or_default(),
            token,
            error: query.error.as_deref().map(Cow::Borrowed),
            return_to: query.return_to.as_deref(),
            csrf: csrf.generate(),
            user: None,
        },

        RegistrationMode::ResetPassword { .. } => RegisterView {
            create: false,
            mode: "password",
            needs_password: false,
            min_password_length: Password::MIN_LENGTH,
            email: existing_email.as_deref().unwrap_or_default(),
            token,
            error: query.error.as_deref().map(Cow::Borrowed),
            return_to: query.return_to.as_deref(),
            csrf: csrf.generate(),
            user: None,
        },

        // Set-password links are refused: a password is set from the signed-in page.
        RegistrationMode::AddPasskey { .. } | RegistrationMode::SetPassword { .. } => {
            tracing::warn!(
                "Rejecting registration link for existing account via new account link path"
            );
            return invalid_link_page(&state, &link);
        }
    };

    let html = state.templates.view(&view)?;
    Ok(html.into_response())
}

/// Render the "registration link invalid" error page for a used/expired link.
fn invalid_link_page(state: &AppState, link: &RegistrationLink) -> Result<Response> {
    let html = state.templates.view(&ErrorView {
        error: "Registration Link Invalid".into(),
        error_description: Some(if link.used {
            "This registration link has already been used.".into()
        } else {
            "This registration link has expired.".into()
        }),
        user: None,
    })?;
    Ok((StatusCode::BAD_REQUEST, html).into_response())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RegistrationForm {
    pub email: String,
    pub registration_code: Option<Passcode>,
    pub password: Password,
    pub password_confirm: Password,
    pub token: RegistrationToken,
    pub via: String,
    pub return_to: Option<String>,
    pub csrf: String,
}

impl RegistrationForm {
    pub fn validate(&self) -> Result<(), AuthError> {
        if self.via != "password" {
            return Err(AuthError::builder(AuthErrorKind::InvalidCredentials)
                .context("Invalid registration method")
                .build());
        }

        if !self.password.matches(&self.password_confirm) {
            tracing::trace!("passwords must match");
            return Err(AuthError::builder(AuthErrorKind::PasswordMismatch)
                .email(&self.email)
                .ceremony_type(CeremonyType::Registration)
                .context("Passwords must match")
                .build());
        }
        Ok(())
    }
}

pub async fn register_post(
    State(state): State<AppState>,
    mut jar: PrivateCookieJar<Key>,
    csrf: CsrfToken,
    Path(token): Path<RegistrationToken>,
    Form(registration): Form<RegistrationForm>,
) -> Result<Response> {
    // Load registration link
    let link = load_link(&state.db, token).await?;

    tracing::debug!("Finish registration");

    match registration.validate() {
        Ok(()) => {}
        Err(e) if e.kind() == AuthErrorKind::PasswordMismatch => {
            return register_error_page(
                &state,
                &registration,
                token,
                link.requires_code(),
                "Passwords do not match",
                csrf.generate(),
            );
        }
        Err(e) => return Err(e.into()),
    }

    csrf.verify(&registration.csrf)?;

    // Complete the registration ceremony
    let account = match state
        .registration_manager
        .finish_password_registration(
            &state.db,
            registration.token,
            registration.registration_code.as_ref(),
            &registration.password,
        )
        .await
    {
        Ok(account) => account,
        Err(Error::Auth(e)) if e.kind() == AuthErrorKind::RegistrationLinkInvalid => {
            return register_error_page(
                &state,
                &registration,
                token,
                link.requires_code(),
                "Link has expired",
                csrf.generate(),
            );
        }
        Err(Error::Auth(e)) if e.kind() == AuthErrorKind::PasswordTooShort => {
            return register_error_page(
                &state,
                &registration,
                token,
                link.requires_code(),
                "The password is too short",
                csrf.generate(),
            );
        }
        Err(Error::Auth(e)) if e.kind() == AuthErrorKind::InvalidCredentials => {
            return register_error_page(
                &state,
                &registration,
                token,
                link.requires_code(),
                "Invalid registration code",
                csrf.generate(),
            );
        }
        Err(Error::Auth(e)) if e.kind() == AuthErrorKind::TooManyAttempts => {
            let mut response = register_error_page(
                &state,
                &registration,
                token,
                link.requires_code(),
                "Too many wrong codes. Wait a few minutes, then try again.",
                csrf.generate(),
            )?;
            *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
            return Ok(response);
        }
        Err(e) => return Err(e),
    };

    tracing::info!(
        account_id = %account.id,
        "Registration completed successfully"
    );

    let (now, secure) = (state.db.clock().now(), state.access.secure_cookies);
    jar = jar.add(cookie(account.id, now, secure));
    if let Some(password) = &account.password {
        jar = jar.add(known_browser::cookie(account.id, password, now, secure));
    }

    let uri = relative_redirect(registration.return_to.as_deref(), "/account/@me");
    Ok((jar, Redirect::to(&uri)).into_response())
}

/// Re-render the password registration form with an inline error. The fresh
/// `csrf` token is required so the next submission passes CSRF verification.
fn register_error_page(
    state: &AppState,
    registration: &RegistrationForm,
    token: RegistrationToken,
    needs_password: bool,
    error: &'static str,
    csrf: String,
) -> Result<Response> {
    let html = state.templates.view(&RegisterView {
        create: true,
        mode: "password",
        needs_password,
        min_password_length: Password::MIN_LENGTH,
        email: registration.email.as_str(),
        token,
        error: Some(error.into()),
        return_to: registration.return_to.as_deref(),
        csrf,
        user: None,
    })?;
    Ok((StatusCode::BAD_REQUEST, html).into_response())
}

/// Account management page
pub async fn account_page(
    State(state): State<AppState>,
    csrf: CsrfToken,
    user: AuthenticatedUser,
    Path(account): Path<String>,
) -> Result<Html<String>> {
    let account_id = user.manage(&account)?;

    // Load account
    let account = state
        .account_manager
        .load_account(&state.db, account_id.id())
        .await?;

    // Load authorizations
    let authorizations = state
        .oauth_manager
        .list_authorizations(&state.db, account.id)
        .await?;

    // Administrators see and revoke any account's API tokens. Only its owner adds one.
    let api_tokens = if user.admin {
        api_tokens_section(&state, &user, account.id).await?
    } else {
        None
    };

    let tailscale = tailscale_section(&state, &user, account.id).await?;

    let account = account.info();
    let people = PeopleState::from_ref(&state);
    let clients = clients_by_id(&people).await?;
    let access = rows_for_account(&people, &account, &clients).await?;

    state.templates.view(&AccountView {
        access,
        api_tokens,
        tailscale,
        account,
        authorizations: authorizations.into_iter().map(Into::into).collect(),
        user: &user,
        page: "profile",
        passwords_allowed: state.config.registration.allow_password_accounts,
        csrf: csrf.generate(),
    })
}

/// What the account page says of Tailscale. Nothing if it is off and the account has no
/// identities linked.
async fn tailscale_section(
    state: &AppState,
    user: &AuthenticatedUser,
    account: AccountId,
) -> Result<Option<TailscaleSection>> {
    let enabled = state.tailscale.is_some();
    let links = state.db.tailscale().list_for(account).await?;
    if !enabled && links.is_empty() {
        return Ok(None);
    }

    Ok(Some(TailscaleSection {
        enabled,
        can_approve: enabled && user.id == account,
        links: links.into_iter().map(Into::into).collect(),
    }))
}

/// What an account page says of its API tokens. Nothing if the account has none left,
/// unless it is the viewer's own and they could make one.
async fn api_tokens_section(
    state: &AppState,
    user: &AuthenticatedUser,
    account: AccountId,
) -> Result<Option<ApiTokensSection>> {
    let own = user.id == account;
    let config = &state.config.api_tokens;
    let now = state.db.clock().now();
    let mut tokens = state.db.api_tokens().list_for(account).await?;
    tokens.retain(|token| token.revoked_at.is_none() && now < token.expires_at);
    if tokens.is_empty() && !(own && config.enabled) {
        return Ok(None);
    }

    let format = |ttl| humantime::format_duration(ttl).to_string();
    Ok(Some(ApiTokensSection {
        own,
        tokens,
        enabled: config.enabled,
        signed_in_recently: user.signed_in_recently(state.db.clock().now()),
        default_ttl: format(api_tokens::DEFAULT_TTL.min(config.max_ttl)),
        max_ttl: format(config.max_ttl),
    }))
}

pub async fn accounts_page(
    State(state): State<AppState>,
    csrf: CsrfToken,
    user: AdminUser,
) -> Result<Html<String>> {
    let accounts = state
        .account_manager
        .list_accounts(&state.db)
        .await?
        .iter()
        .map(Account::info)
        .collect();

    state.templates.view(&AccountsView {
        accounts,
        user: &user,
        page: "list-accounts",
        csrf: csrf.generate(),
    })
}

#[derive(Debug, Clone, Deserialize)]
pub struct DisplayNameForm {
    csrf: String,
    #[serde(default)]
    display_name: String,
}

/// Change a display name: the signed-in person's own, or, for an administrator,
/// anyone's (see `AuthenticatedUser::manage`).
#[tracing::instrument(skip_all)]
pub async fn display_name_form(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    csrf: CsrfToken,
    Path(account): Path<String>,
    Form(form): Form<DisplayNameForm>,
) -> Result<Redirect> {
    csrf.verify(&form.csrf)?;
    let account = user.manage(&account)?;
    state
        .account_manager
        .set_display_name(&state.db, account.id(), &form.display_name)
        .await?;
    Ok(Redirect::to(&format!("/account/{}", account.id())))
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeleteAccountForm {
    csrf: String,
}

/// Delete another person's account, with its passkeys, authorizations and API tokens.
#[tracing::instrument(skip_all)]
pub async fn delete_account_form(
    State(state): State<AppState>,
    user: AdminUser,
    csrf: CsrfToken,
    Path(account): Path<AccountId>,
    Form(form): Form<DeleteAccountForm>,
) -> Result<Redirect> {
    csrf.verify(&form.csrf)?;
    if account == user.id() {
        return Err(Error::invalid_request("Can't delete current user"));
    }

    let label = state.account_label(account).await;
    let outcome = state.db.accounts().remove(account).await?;
    tracing::info!(admin_id = %user.id(), account_id = %account, %outcome, "Deleting account");
    match outcome {
        Administered::Done => {
            state
                .audit(&user.caller(), AuditAction::AccountDelete, label, None)
                .await;
            Ok(Redirect::to("/accounts"))
        }
        // Already gone is what was asked for.
        Administered::NotFound => Ok(Redirect::to("/accounts")),
        Administered::LastAdmin => Err(Error::invalid_request(
            "there must be an active administrator",
        )),
    }
}

pub async fn new_passkey(
    State(state): State<AppState>,
    csrf: CsrfToken,
    user: AuthenticatedUser,
) -> Result<Response> {
    let link = state
        .registration_manager
        .add_passkey(&state.db, user.id)
        .await?;

    let html = state.templates.view(&RegisterView {
        create: false,
        needs_password: false,
        min_password_length: Password::MIN_LENGTH,
        mode: "passkey",
        email: user.email.as_str(),
        token: link.token,
        error: None,
        return_to: None,
        csrf: csrf.generate(),
        user: Some(&user),
    })?;

    Ok(html.into_response())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewAccountFormRequest {
    pub email: String,
    /// A checkbox: present when ticked.
    #[serde(default)]
    pub admin: Option<String>,
    pub csrf: String,
}

/// Page for creating a link to register a new account
pub async fn registration_link_page(
    State(state): State<AppState>,
    user: AdminUser,
    csrf: CsrfToken,
    Form(req): Form<NewAccountFormRequest>,
) -> Result<Html<String>> {
    csrf.verify(&req.csrf)?;

    let manager = &state.registration_manager;
    let link = if req.admin.is_some() {
        tracing::info!(account_id = %user.id(), "Inviting an administrator");
        manager.new_admin_account(&state.db, &req.email).await?
    } else {
        manager.new_account(&state.db, &req.email).await?
    };

    state
        .audit(
            &user.caller(),
            AuditAction::AccountInvite,
            link.email.clone(),
            req.admin
                .is_some()
                .then(|| "as an administrator".to_string()),
        )
        .await;

    state
        .mail_manager
        .registration(&link.email, &link, &state.config.server.origin)
        .await?;

    state.templates.view(&RegistrationLinkView {
        user: &user,
        link,
        page: "registration-link",
        origin: &state.config.server.origin,
        kind: "Registration",
    })
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResetAccountRequest {
    account: AccountId,
    csrf: String,
}

pub async fn reset_passkey_page(
    State(state): State<AppState>,
    user: AdminUser,
    csrf: CsrfToken,
    Form(req): Form<ResetAccountRequest>,
) -> Result<Html<String>> {
    csrf.verify(&req.csrf)?;

    let link = state
        .registration_manager
        .reset_account(&state.db, req.account)
        .await?;

    state
        .audit(
            &user.caller(),
            AuditAction::CredentialReset,
            link.email.clone(),
            Some("passkey".into()),
        )
        .await;

    state
        .mail_manager
        .reset_passkey(&link.email, &link, &state.config.server.origin)
        .await?;

    state.templates.view(&RegistrationLinkView {
        user: &user,
        link,
        page: "registration-link",
        origin: &state.config.server.origin,
        kind: "Reset",
    })
}

pub async fn reset_password_page(
    State(state): State<AppState>,
    user: AdminUser,
    csrf: CsrfToken,
    Form(req): Form<ResetAccountRequest>,
) -> Result<Html<String>> {
    csrf.verify(&req.csrf)?;

    let link = state
        .registration_manager
        .reset_password(&state.db, req.account)
        .await?;

    state
        .audit(
            &user.caller(),
            AuditAction::CredentialReset,
            link.email.clone(),
            Some("password".into()),
        )
        .await;

    state
        .mail_manager
        .reset_password(&link.email, &link, &state.config.server.origin)
        .await?;

    state.templates.view(&RegistrationLinkView {
        user: &user,
        link,
        page: "registration-link",
        origin: &state.config.server.origin,
        kind: "Reset",
    })
}

/// The form for setting or changing the password of the signed-in account.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct SetPasswordForm {
    /// The current password. Left out by an account which has none.
    pub old_password: Option<Password>,
    pub password: Password,
    pub password_confirm: Password,
    pub csrf: String,
}

/// Page for setting or changing the password of the signed-in account
pub async fn set_password_page(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    csrf: CsrfToken,
) -> Result<Html<String>> {
    let account = state
        .account_manager
        .load_account(&state.db, user.id)
        .await?;

    state.templates.view(&SetPasswordView {
        has_password: account.password.is_some(),
        min_password_length: Password::MIN_LENGTH,
        email: user.email.as_str(),
        error: None,
        csrf: csrf.generate(),
        user: Some(&user),
    })
}

/// Set or change the password of the signed-in account.
///
/// An account which has a password must give it, and it is checked before the new one is
/// set. Wrong ones are limited as on the login page, but counted apart from it. The refusals
/// for the new password come first, so that a mistake there costs no check.
pub async fn set_password_post(
    State(state): State<AppState>,
    mut jar: PrivateCookieJar<Key>,
    csrf: CsrfToken,
    user: AuthenticatedUser,
    Form(form): Form<SetPasswordForm>,
) -> Result<Response> {
    csrf.verify(&form.csrf)?;

    let account = state
        .account_manager
        .load_account(&state.db, user.id)
        .await?;
    let has_password = account.password.is_some();

    match state
        .registration_manager
        .check_new_password(&form.password)
    {
        Ok(()) => {}
        Err(Error::Auth(e)) if e.kind() == AuthErrorKind::PasswordTooShort => {
            return set_password_error(
                &state,
                &user,
                has_password,
                StatusCode::BAD_REQUEST,
                "The password is too short",
                csrf.generate(),
            );
        }
        Err(e) => return Err(e),
    }

    if !form.password.matches(&form.password_confirm) {
        return set_password_error(
            &state,
            &user,
            has_password,
            StatusCode::BAD_REQUEST,
            "Passwords do not match",
            csrf.generate(),
        );
    }

    // The hash that the current password is checked against, to be checked again when the
    // change is written.
    let verified = account.password.clone();
    if let Some(hash) = &account.password {
        let guesser = Guesser::SignedIn(account.id);
        let Some(guess) = state.password_guesses.guess(guesser) else {
            tracing::warn!(account_id = %account.id, "Too many wrong current passwords");
            return set_password_error(
                &state,
                &user,
                has_password,
                StatusCode::TOO_MANY_REQUESTS,
                TOO_MANY_PASSWORDS,
                csrf.generate(),
            );
        };

        let checked = match &form.old_password {
            Some(current) => hash.verify(current).await,
            None => Err(PasswordError::Invalid),
        };
        match checked {
            Ok(()) => guess.forgive(),
            Err(PasswordError::Internal(msg)) => {
                guess.forgive();
                return Err(Error::internal(msg));
            }
            Err(PasswordError::Invalid) => {
                return set_password_error(
                    &state,
                    &user,
                    has_password,
                    StatusCode::UNAUTHORIZED,
                    "Incorrect Password",
                    csrf.generate(),
                );
            }
        }
    }

    let account = match state
        .registration_manager
        .change_password(&state.db, user.id, verified.as_ref(), &form.password)
        .await
    {
        Ok(account) => account,
        Err(Error::Auth(e)) if e.kind() == AuthErrorKind::InvalidCredentials => {
            return set_password_error(
                &state,
                &user,
                has_password,
                StatusCode::CONFLICT,
                "The password changed while this form was open. Try again.",
                csrf.generate(),
            );
        }
        Err(e) => return Err(e),
    };

    // The known-browser cookie is bound to the password, so a new one replaces the old. The
    // session is left as it is.
    let (now, secure) = (state.db.clock().now(), state.access.secure_cookies);
    if let Some(password) = &account.password {
        jar = jar.add(known_browser::cookie(account.id, password, now, secure));
    }

    Ok((jar, Redirect::to("/account/@me")).into_response())
}

/// Re-render the set-password form with an inline error. The fresh `csrf` token is required
/// so the next submission passes CSRF verification.
fn set_password_error(
    state: &AppState,
    user: &AuthenticatedUser,
    has_password: bool,
    status: StatusCode,
    error: &'static str,
    csrf: String,
) -> Result<Response> {
    let html = state.templates.view(&SetPasswordView {
        has_password,
        min_password_length: Password::MIN_LENGTH,
        email: user.email.as_str(),
        error: Some(error.into()),
        csrf,
        user: Some(user),
    })?;
    Ok((status, html).into_response())
}

pub async fn forgot_post(
    State(state): State<AppState>,
    token: CsrfToken,
    Form(login): Form<ForgotForm>,
) -> Result<Response> {
    token.verify(&login.csrf)?;

    // Refused before the account is looked up, so that every address gets the same answer.
    // Resets an administrator starts do not come through here.
    if !state.config.registration.recovery_enabled {
        return Err(Error::forbidden());
    }

    if !(login.via == "forgot-password" || login.via == "forgot-passkey") {
        return Err(AuthError::builder(AuthErrorKind::InvalidCredentials)
            .email(&login.email)
            .ceremony_type(CeremonyType::Authentication)
            .context("invalid login method")
            .build()
            .into());
    }

    if !state.config.registration.allow_password_accounts && login.via == "forgot-password" {
        return Err(AuthError::builder(AuthErrorKind::InvalidCredentials)
            .email(&login.email)
            .ceremony_type(CeremonyType::Authentication)
            .context("passwords are disabled")
            .build()
            .into());
    }

    // The rest happens after the answer, which is the same for every address. Looking up the
    // account and sending mail first would take longer for an address with an account.
    let mode = if login.via == "forgot-password" {
        "password"
    } else {
        "passkey"
    };
    let background = state.clone();
    state.background.spawn(
        async move {
            if let Err(error) = send_reset(&background, &login.email, mode).await {
                tracing::error!(%error, "Could not send a reset mail");
            }
        }
        .in_current_span(),
    );

    let html = state.templates.view(&ForgotView { mode })?;
    Ok(html.into_response())
}

/// Mail a reset link for the `mode` of the account with this email, if there is one which may
/// have it.
async fn send_reset(state: &AppState, email: &str, mode: &str) -> Result<()> {
    let Some(account) = state.db.accounts().get_by_email(email).await? else {
        tracing::info!("No account has the email a reset was requested for");
        return Ok(());
    };
    if !account.is_active() {
        tracing::info!(account_id = %account.id, "Not sending a reset mail to a disabled account");
        return Ok(());
    }

    // Nobody guesses anything here, but the limit is the same: each mail counts, and none is
    // forgiven.
    if state.recovery_mails.guess(account.id).is_none() {
        tracing::warn!(account_id = %account.id, "Too many reset mails, not sending another");
        return Ok(());
    }

    let origin = &state.config.server.origin;
    let (links, mail) = (&state.registration_manager, &state.mail_manager);
    if mode == "password" {
        let link = links.reset_password(&state.db, account.id).await?;
        mail.reset_password(&link.email, &link, origin).await
    } else {
        let link = links.reset_account(&state.db, account.id).await?;
        mail.reset_passkey(&link.email, &link, origin).await
    }
}

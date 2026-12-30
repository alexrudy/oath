//! End-to-end tests for the password authentication and registration flows.

use crate::auth::middleware::{COOKIE_NAME, cookie};
use crate::models::{Account, AccountId, RegistrationLink, RegistrationToken};
use axum::http::{StatusCode, header};
use axum_extra::extract::PrivateCookieJar;
use axum_extra::extract::cookie::Cookie;
use axum_test::TestResponse;
use http::Uri;
use jiff::Timestamp;
use serde::Serialize;
use std::time::Duration;

use super::support::TestApp;

/// The session cookie in a response, as the server sent it. The raw `Set-Cookie` header is
/// read, not the test client's cookie store, so that the `Secure` attribute is what the
/// server wrote.
fn session_set_cookie(response: &TestResponse) -> Cookie<'static> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| Cookie::parse(value.to_str().ok()?.to_owned()).ok())
        .find(|cookie| cookie.name() == COOKIE_NAME)
        .expect("a session cookie")
}

#[tokio::test]
async fn login_succeeds_and_grants_a_session() {
    let app = TestApp::spawn().await;
    app.seed_account("alice@example.com", "correct-horse", false)
        .await;

    let resp = app.login("alice@example.com", "correct-horse").await;
    assert!(
        resp.status_code().is_redirection(),
        "expected a redirect after login, got {}",
        resp.status_code()
    );

    // The session cookie is now retained, so a protected page loads.
    let me = app.server.get("/account/@me").await;
    assert_eq!(me.status_code(), StatusCode::OK);
}

#[tokio::test]
async fn login_with_wrong_password_is_rejected() {
    let app = TestApp::spawn().await;
    app.seed_account("bob@example.com", "right-password", false)
        .await;

    let resp = app.login("bob@example.com", "wrong-password").await;
    assert_eq!(resp.status_code(), StatusCode::UNAUTHORIZED);

    // No session was established, so the protected page bounces to login.
    let me = app.server.get("/account/@me").await;
    assert!(
        me.status_code().is_redirection(),
        "expected redirect to login, got {}",
        me.status_code()
    );
    assert!(
        me.header(header::LOCATION)
            .to_str()
            .unwrap()
            .starts_with("/login"),
        "expected redirect to /login"
    );
}

#[tokio::test]
async fn login_with_unknown_account_is_rejected() {
    let app = TestApp::spawn().await;

    let resp = app.login("nobody@example.com", "whatever").await;
    assert_eq!(resp.status_code(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_session_cookie_is_secure_on_an_https_origin() {
    let builder = crate::testing::TestApp::builder().origin("https://idp.example.com");
    let app = TestApp::from_builder(builder).await;
    app.seed_account("erin@example.com", "correct-horse", false)
        .await;

    let resp = app.login("erin@example.com", "correct-horse").await;
    assert!(resp.status_code().is_redirection());
    assert_eq!(session_set_cookie(&resp).secure(), Some(true));
}

#[tokio::test]
async fn the_session_cookie_is_not_secure_on_a_plain_http_origin() {
    let builder = crate::testing::TestApp::builder().origin("http://localhost");
    let app = TestApp::from_builder(builder).await;
    app.seed_account("frank@example.com", "correct-horse", false)
        .await;

    let resp = app.login("frank@example.com", "correct-horse").await;
    assert!(resp.status_code().is_redirection());
    assert!(!session_set_cookie(&resp).secure().unwrap_or(false));
}

#[tokio::test]
async fn signing_out_removes_the_session_cookie_as_secure_on_an_https_origin() {
    let builder = crate::testing::TestApp::builder().origin("https://idp.example.com");
    let app = TestApp::from_builder(builder).await;
    app.seed_account("gina@example.com", "correct-horse", false)
        .await;
    app.login("gina@example.com", "correct-horse").await;

    let resp = app.server.get("/logout").await;
    let removal = session_set_cookie(&resp);
    assert!(removal.value().is_empty());
    assert_eq!(removal.secure(), Some(true));
}

#[tokio::test]
async fn account_page_requires_authentication() {
    let app = TestApp::spawn().await;

    // An unauthenticated browser navigation is redirected to the login page
    // (carrying a `return_to`) rather than receiving a bare 401.
    let resp = app.server.get("/account/@me").await;
    assert!(
        resp.status_code().is_redirection(),
        "expected redirect to login, got {}",
        resp.status_code()
    );
    let location = resp.header(header::LOCATION);
    let location = location.to_str().unwrap();
    assert!(
        location.starts_with("/login"),
        "expected redirect to /login, got {location}"
    );
    assert!(
        location.contains("return_to="),
        "expected a return_to parameter, got {location}"
    );
}

#[tokio::test]
async fn password_registration_via_link_creates_account() {
    let app = TestApp::spawn().await;

    // An admin would normally create this link; with insecure registration enabled it
    // does not require an emailed code.
    let link = app
        .state
        .registration_manager
        .new_account(&app.state.db, "carol@example.com")
        .await
        .expect("create registration link");

    #[derive(Serialize)]
    #[serde(rename_all = "kebab-case")]
    struct RegisterBody<'a> {
        email: &'a str,
        password: &'a str,
        password_confirm: &'a str,
        token: String,
        via: &'a str,
        csrf: &'a str,
    }

    let csrf = app.csrf();
    let resp = app
        .server
        .post(&format!("/register/{}", link.token.reveal()))
        .form(&RegisterBody {
            email: "carol@example.com",
            password: "a-good-password",
            password_confirm: "a-good-password",
            token: link.token.reveal().to_string(),
            via: "password",
            csrf: &csrf,
        })
        .await;
    assert!(
        resp.status_code().is_redirection(),
        "expected a redirect after registration, got {} ({})",
        resp.status_code(),
        resp.text()
    );

    // Registration logs the new user in, so the protected page is reachable.
    let me = app.server.get("/account/@me").await;
    assert_eq!(me.status_code(), StatusCode::OK);
}

#[tokio::test]
async fn password_forgot_reset_via_link() {
    let builder = crate::testing::TestApp::builder()
        .configure(|config| config.registration.allow_insecure = false);
    let app = TestApp::from_builder(builder).await;

    app.seed_account("dan@example.com", "a-forgotten-password", false)
        .await;

    let csrf = app.csrf();

    #[derive(Serialize)]
    #[serde(rename_all = "kebab-case")]
    struct ForgotBody<'a> {
        email: &'a str,
        password: &'a str,
        via: &'a str,
        csrf: &'a str,
    }

    let resp = app
        .server
        .post("/forgot")
        .form(&ForgotBody {
            email: "dan@example.com",
            password: "",
            via: "forgot-password",
            csrf: &csrf,
        })
        .await;
    assert!(resp.status_code().is_success());
    app.state.background.wait().await;

    let mut messages = app
        .state
        .db
        .outbox()
        .list(Some("dan@example.com"))
        .await
        .unwrap();
    assert_eq!(messages.len(), 1);
    let message = messages.pop().unwrap();
    assert_eq!(message.recipient, "dan@example.com");

    let link = message
        .text
        .split_whitespace()
        .find(|word| word.starts_with("http://"))
        .unwrap();
    let endpoint = link.parse::<Uri>().unwrap().path().to_owned();
    let token = endpoint.split('/').next_back().unwrap();

    let code = message
        .text
        .split('\n')
        .find(|line| line.contains("code:"))
        .and_then(|line| line.split(':').nth(1))
        .map(str::trim)
        .expect("the reset mail has a code");

    #[derive(Serialize)]
    #[serde(rename_all = "kebab-case")]
    struct RegisterBody<'a> {
        email: &'a str,
        password: &'a str,
        password_confirm: &'a str,
        registration_code: Option<&'a str>,
        token: String,
        via: &'a str,
        csrf: &'a str,
    }

    let resp = app
        .server
        .post(&endpoint)
        .form(&RegisterBody {
            email: "dan@example.com",
            password: "a-new-password",
            password_confirm: "a-new-password",
            registration_code: Some(code),
            token: token.into(),
            via: "password",
            csrf: &app.csrf(),
        })
        .await;
    assert!(resp.status_code().is_redirection());
}

/// With recovery off, `/forgot` refuses every request alike, so the answer does not say
/// which addresses have an account. No mail is sent, and no link is made with one.
#[tokio::test]
async fn recovery_off_refuses_every_forgot_request_alike() {
    let builder = crate::testing::TestApp::builder()
        .configure(|config| config.registration.recovery_enabled = false);
    let app = TestApp::from_builder(builder).await;
    app.seed_account("quinn@example.com", "a-forgotten-password", false)
        .await;

    let mut answers = Vec::new();
    for via in ["forgot-password", "forgot-passkey"] {
        for email in ["quinn@example.com", "nobody@example.com"] {
            let response = app
                .server
                .post("/forgot")
                .form(&[
                    ("email", email),
                    ("password", ""),
                    ("via", via),
                    ("csrf", &app.csrf()),
                ])
                .await;
            assert_eq!(
                response.status_code(),
                StatusCode::FORBIDDEN,
                "{via} {email}"
            );
            answers.push((response.status_code(), response.text()));
        }
    }
    assert!(answers.iter().all(|answer| answer == &answers[0]));

    assert!(app.state.db.outbox().list(None).await.unwrap().is_empty());
}

/// An administrator's reset is not a request to `/forgot`, so it still works with recovery off.
#[tokio::test]
async fn an_administrator_can_still_reset_an_account_with_recovery_off() {
    let builder = crate::testing::TestApp::builder()
        .configure(|config| config.registration.recovery_enabled = false);
    let app = TestApp::from_builder(builder).await;
    app.seed_account("root@example.com", "an-admin-password", true)
        .await;
    let account = app
        .seed_account("rae@example.com", "a-forgotten-password", false)
        .await;
    app.login("root@example.com", "an-admin-password").await;

    let response = app
        .server
        .post("/reset/password")
        .form(&[
            ("account", account.id.to_string().as_str()),
            ("csrf", &app.csrf()),
        ])
        .await;
    assert_eq!(response.status_code(), StatusCode::OK);
    assert_eq!(
        app.state
            .db
            .outbox()
            .list(Some("rae@example.com"))
            .await
            .unwrap()
            .len(),
        1
    );
}

/// With passwords off, the login page's recovery button asks for a passkey reset, and that
/// request gets the "check your email" page.
#[tokio::test]
async fn the_lost_passkey_button_asks_for_a_passkey_reset() {
    let builder = crate::testing::TestApp::builder().configure(|config| {
        config.registration.allow_password_accounts = false;
        config.registration.recovery_enabled = true;
    });
    let app = TestApp::from_builder(builder).await;
    app.seed_account("sam@example.com", "a-forgotten-password", false)
        .await;

    let page = app.server.get("/login").await.text();
    assert!(
        page.contains(r#"name="via" value="forgot-passkey""#),
        "the recovery button sends forgot-passkey"
    );
    let csrf = page
        .split(r#"name="csrf" value=""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("a CSRF token on the login page");

    let response = app
        .server
        .post("/forgot")
        .form(&[
            ("email", "sam@example.com"),
            ("via", "forgot-passkey"),
            ("csrf", csrf),
        ])
        .await;
    assert_eq!(response.status_code(), StatusCode::OK);
    assert!(response.text().contains("Check your email"));
    app.state.background.wait().await;
    assert_eq!(
        app.state
            .db
            .outbox()
            .list(Some("sam@example.com"))
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn login_ignores_email_case() {
    let app = TestApp::spawn().await;
    app.seed_account("Dave@Example.com", "correct-horse", false)
        .await;

    let resp = app.login("DAVE@example.COM", "correct-horse").await;
    assert!(
        resp.status_code().is_redirection(),
        "expected a redirect after login, got {}",
        resp.status_code()
    );

    let me = app.server.get("/account/@me").await;
    assert_eq!(me.status_code(), StatusCode::OK);
}

#[tokio::test]
async fn session_for_a_deleted_account_is_logged_out_not_an_error() {
    let app = TestApp::spawn().await;
    let erin = app
        .seed_account("erin@example.com", "correct-horse", false)
        .await;
    app.login("erin@example.com", "correct-horse").await;
    assert_eq!(
        app.server.get("/account/@me").await.status_code(),
        StatusCode::OK
    );

    app.state
        .account_manager
        .delete_account(&app.state.db, erin.id)
        .await
        .expect("delete account");

    // The still-valid cookie now belongs to nobody: protected pages bounce to
    // login instead of failing with a server error...
    let me = app.server.get("/account/@me").await;
    assert!(
        me.status_code().is_redirection(),
        "expected redirect to login, got {}",
        me.status_code()
    );
    assert!(
        me.header(header::LOCATION)
            .to_str()
            .unwrap()
            .starts_with("/login")
    );

    // ...and the login page itself shows the form rather than redirecting away.
    assert_eq!(app.server.get("/login").await.status_code(), StatusCode::OK);
}

#[tokio::test]
async fn disabling_an_account_ends_its_existing_sessions() {
    let mut app = TestApp::spawn().await;
    let frank = app
        .seed_account("frank@example.com", "correct-horse", false)
        .await;
    app.login("frank@example.com", "correct-horse").await;
    assert_eq!(
        app.server.get("/account/@me").await.status_code(),
        StatusCode::OK
    );

    app.state
        .account_manager
        .disable_account(&app.state.db, frank.id)
        .await
        .expect("disable account");

    let me = app.server.get("/account/@me").await;
    assert!(
        me.status_code().is_redirection(),
        "expected redirect to login, got {}",
        me.status_code()
    );

    // And a fresh password login (with no stale cookie) is refused too.
    app.server.clear_cookies();
    let retry = app.login("frank@example.com", "correct-horse").await;
    assert_eq!(retry.status_code(), StatusCode::FORBIDDEN);
    assert!(retry.maybe_header(header::SET_COOKIE).is_none());
}

/// Submit the password registration form for `token`.
async fn submit_registration(
    app: &TestApp,
    token: RegistrationToken,
    email: &str,
    password: &str,
) -> axum_test::TestResponse {
    #[derive(Serialize)]
    #[serde(rename_all = "kebab-case")]
    struct RegisterBody<'a> {
        email: &'a str,
        password: &'a str,
        password_confirm: &'a str,
        token: String,
        via: &'a str,
        csrf: &'a str,
    }

    let csrf = app.csrf();
    app.server
        .post(&format!("/register/{}", token.reveal()))
        .form(&RegisterBody {
            email,
            password,
            password_confirm: password,
            token: token.reveal().to_string(),
            via: "password",
            csrf: &csrf,
        })
        .await
}

#[tokio::test]
async fn a_short_password_is_refused_with_the_form_again() {
    let app = TestApp::spawn().await;
    let email = "lee@example.com";
    let link = app
        .state
        .registration_manager
        .new_account(&app.state.db, email)
        .await
        .expect("create registration link");

    let page = app
        .server
        .get(&format!("/register/{}", link.token.reveal()))
        .await;
    assert!(page.text().contains(r#"minlength="12""#));

    let short = submit_registration(&app, link.token, email, "elevenchars").await;
    assert_eq!(short.status_code(), StatusCode::BAD_REQUEST);
    assert!(short.text().contains("The password is too short"));

    let long = submit_registration(&app, link.token, email, "twelve-chars").await;
    assert!(long.status_code().is_redirection(), "{}", long.text());
}

#[tokio::test]
async fn a_short_password_from_before_the_rule_still_signs_in() {
    let app = TestApp::spawn().await;
    app.seed_account("max@example.com", "short", false).await;
    let resp = app.login("max@example.com", "short").await;
    assert!(resp.status_code().is_redirection());
}

#[tokio::test]
async fn a_registration_link_cannot_be_used_twice() {
    let mut app = TestApp::spawn().await;
    let link = app
        .state
        .registration_manager
        .new_account(&app.state.db, "gail@example.com")
        .await
        .expect("create registration link");
    let email = "gail@example.com";

    let first = submit_registration(&app, link.token, email, "the-first-password").await;
    assert!(first.status_code().is_redirection(), "{}", first.text());

    // A second submission, from anywhere, is refused...
    app.server.clear_cookies();
    let second = submit_registration(&app, link.token, email, "an-attackers-password").await;
    assert_eq!(second.status_code(), StatusCode::BAD_REQUEST);

    // ...and does not change the account the first one created.
    let login = app.login(email, "the-first-password").await;
    assert!(login.status_code().is_redirection());
    app.server.clear_cookies();
    let login = app.login(email, "an-attackers-password").await;
    assert!(!login.status_code().is_redirection());
}

/// Enter `count` wrong passwords for `email`.
async fn miss(app: &TestApp, email: &str, count: usize) {
    for _ in 0..count {
        let resp = app.login(email, "wrong-password").await;
        assert_eq!(resp.status_code(), StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn too_many_wrong_passwords_lock_the_account_to_an_unknown_browser() {
    let app = TestApp::spawn().await;
    for email in ["hal@example.com", "ivy@example.com"] {
        app.seed_account(email, "correct-horse", false).await;
    }
    miss(&app, "hal@example.com", 10).await;

    // Even the right password is refused, or a guesser could go on and see which one works.
    let right = app.login("hal@example.com", "correct-horse").await;
    assert_eq!(right.status_code(), StatusCode::TOO_MANY_REQUESTS);
    assert!(right.text().contains("Too many wrong passwords"));
    let wrong = app.login("hal@example.com", "wrong-password").await;
    assert_eq!(wrong.status_code(), StatusCode::TOO_MANY_REQUESTS);

    // Nobody else is locked out.
    let other = app.login("ivy@example.com", "correct-horse").await;
    assert!(other.status_code().is_redirection());
}

#[tokio::test]
async fn strangers_cannot_lock_out_a_browser_which_signed_in_before() {
    let mut app = TestApp::spawn().await;
    app.seed_account("jo@example.com", "correct-horse", false)
        .await;
    let known = app
        .login("jo@example.com", "correct-horse")
        .await
        .cookie("bastion-known-browser");

    // Someone else, without the cookie, uses up the guesses.
    app.become_stranger();
    miss(&app, "jo@example.com", 10).await;
    let stranger = app.login("jo@example.com", "correct-horse").await;
    assert_eq!(stranger.status_code(), StatusCode::TOO_MANY_REQUESTS);

    // The known browser has guesses of its own.
    app.server.add_cookie(known);
    miss(&app, "jo@example.com", 9).await;
    let owner = app.login("jo@example.com", "correct-horse").await;
    assert!(owner.status_code().is_redirection());
}

#[tokio::test]
async fn a_known_browser_is_limited_too() {
    let mut app = TestApp::spawn().await;
    app.seed_account("kim@example.com", "correct-horse", false)
        .await;
    let known = app
        .login("kim@example.com", "correct-horse")
        .await
        .cookie("bastion-known-browser");
    app.become_stranger();
    app.server.add_cookie(known);

    miss(&app, "kim@example.com", 10).await;
    let locked = app.login("kim@example.com", "correct-horse").await;
    assert_eq!(locked.status_code(), StatusCode::TOO_MANY_REQUESTS);
}

/// An app which needs the code from the mail, as in production, and a new account's link.
async fn app_with_a_coded_link() -> (TestApp, bastion_api::RegistrationLinkInfo) {
    let builder = crate::testing::TestApp::builder()
        .configure(|config| config.registration.allow_insecure = false);
    let app = TestApp::from_builder(builder).await;
    let link = app
        .state
        .registration_manager
        .new_account(&app.state.db, "nia@example.com")
        .await
        .expect("create registration link");
    (app, link)
}

/// Try `code` on a link, by the password form or by starting a passkey.
async fn try_code(
    app: &TestApp,
    token: RegistrationToken,
    code: &str,
    passkey: bool,
) -> StatusCode {
    let token = token.reveal().to_string();
    let response = if passkey {
        app.server
            .post("/api/register/begin")
            .json(&serde_json::json!({ "token": token, "code": code, "passkey": "laptop" }))
            .await
    } else {
        let csrf = app.csrf();
        app.server
            .post(&format!("/register/{token}"))
            .form(&[
                ("email", "nia@example.com"),
                ("password", "a-good-password"),
                ("password-confirm", "a-good-password"),
                ("registration-code", code),
                ("token", &token),
                ("via", "password"),
                ("csrf", &csrf),
            ])
            .await
    };
    response.status_code()
}

#[tokio::test]
async fn too_many_wrong_codes_lock_the_link_for_passwords_and_passkeys() {
    let (app, link) = app_with_a_coded_link().await;
    for attempt in 0..10 {
        let status = try_code(&app, link.token, "AAAA-AAAA", attempt % 2 == 0).await;
        assert!(
            [StatusCode::BAD_REQUEST, StatusCode::UNAUTHORIZED].contains(&status),
            "{attempt}: {status}"
        );
    }

    // The right code is refused too, so that a guesser does not learn it is right.
    let code = link.code.expect("a code").to_string();
    for passkey in [true, false] {
        let status = try_code(&app, link.token, &code, passkey).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "passkey: {passkey}");
    }

    // Another link is not locked.
    let other = app
        .state
        .registration_manager
        .new_account(&app.state.db, "nia@example.com")
        .await
        .unwrap();
    let code = other.code.expect("a code").to_string();
    let status = try_code(&app, other.token, &code, false).await;
    assert!(status.is_redirection(), "{status}");
}

#[tokio::test]
async fn an_account_is_sent_only_a_few_reset_mails() {
    let app = TestApp::spawn().await;
    for email in ["oz@example.com", "pat@example.com"] {
        app.seed_account(email, "a-forgotten-password", false).await;
    }
    let forgot = async |email: &str, via: &str| {
        let response = app
            .server
            .post("/forgot")
            .form(&[
                ("email", email),
                ("password", ""),
                ("via", via),
                ("csrf", &app.csrf()),
            ])
            .await;
        // Always the same answer, whether or not a mail was sent.
        assert_eq!(response.status_code(), StatusCode::OK);
        assert!(response.text().contains("Check your email"));
        app.state.background.wait().await;
    };
    let sent = async |email: &str| app.state.db.outbox().list(Some(email)).await.unwrap().len();

    for via in ["forgot-password", "forgot-passkey"] {
        for _ in 0..3 {
            forgot("oz@example.com", via).await;
        }
    }
    assert_eq!(sent("oz@example.com").await, 3);

    forgot("pat@example.com", "forgot-password").await;
    assert_eq!(sent("pat@example.com").await, 1);
}

/// A session for `account`, as signing in would have set it. For an account with no password,
/// which cannot sign in.
fn session_for(app: &TestApp, account: AccountId) -> Cookie<'static> {
    use axum::response::IntoResponse as _;

    let jar = PrivateCookieJar::new(app.state.cookie_key.clone()).add(cookie(
        account,
        Timestamp::now(),
        false,
    ));
    let response = jar.into_response();
    let set = response.headers()[header::SET_COOKIE]
        .to_str()
        .expect("ascii");
    Cookie::parse(set.to_owned()).expect("a cookie")
}

/// Submit the set-password form. `old` is left out of the form when it is `None`.
async fn submit_set_password(
    app: &TestApp,
    csrf: &str,
    old: Option<&str>,
    password: &str,
    confirm: &str,
) -> TestResponse {
    #[derive(Serialize)]
    #[serde(rename_all = "kebab-case")]
    struct SetPasswordBody<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        old_password: Option<&'a str>,
        password: &'a str,
        password_confirm: &'a str,
        csrf: &'a str,
    }

    app.server
        .post("/set-password")
        .form(&SetPasswordBody {
            old_password: old,
            password,
            password_confirm: confirm,
            csrf,
        })
        .await
}

#[tokio::test]
async fn a_signed_in_person_changes_their_password_with_the_current_one() {
    let mut app = TestApp::spawn().await;
    let email = "nina@example.com";
    app.seed_account(email, "correct-horse", false).await;
    app.login(email, "correct-horse").await;

    let page = app.server.get("/set-password").await;
    assert_eq!(page.status_code(), StatusCode::OK);
    assert!(page.text().contains(r#"name="old-password""#));
    assert!(page.text().contains(r#"autocomplete="current-password""#));

    let csrf = app.csrf();
    let changed = submit_set_password(
        &app,
        &csrf,
        Some("correct-horse"),
        "a-new-password",
        "a-new-password",
    )
    .await;
    assert!(changed.status_code().is_redirection(), "{}", changed.text());
    assert_eq!(
        changed.header(header::LOCATION).to_str().unwrap(),
        "/account/@me"
    );

    // The session is kept, so the person is still signed in.
    assert_eq!(
        app.server.get("/account/@me").await.status_code(),
        StatusCode::OK
    );

    app.server.clear_cookies();
    let old = app.login(email, "correct-horse").await;
    assert_eq!(old.status_code(), StatusCode::UNAUTHORIZED);
    let new = app.login(email, "a-new-password").await;
    assert!(new.status_code().is_redirection());
}

#[tokio::test]
async fn a_wrong_or_missing_current_password_is_refused_and_changes_nothing() {
    let mut app = TestApp::spawn().await;
    let email = "olga@example.com";
    app.seed_account(email, "correct-horse", false).await;
    app.login(email, "correct-horse").await;
    let csrf = app.csrf();

    let wrong = submit_set_password(
        &app,
        &csrf,
        Some("wrong-password"),
        "a-new-password",
        "a-new-password",
    )
    .await;
    assert_eq!(wrong.status_code(), StatusCode::UNAUTHORIZED);
    assert!(wrong.text().contains("Incorrect Password"));

    let missing = submit_set_password(&app, &csrf, None, "a-new-password", "a-new-password").await;
    assert_eq!(missing.status_code(), StatusCode::UNAUTHORIZED);

    app.server.clear_cookies();
    let right = app.login(email, "correct-horse").await;
    assert!(right.status_code().is_redirection());
    app.server.clear_cookies();
    let new = app.login(email, "a-new-password").await;
    assert_eq!(new.status_code(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_account_with_no_password_sets_one_without_being_asked_for_the_current_one() {
    let mut app = TestApp::spawn().await;
    let email = "pat@example.com";
    let account = Account::new(email.into());
    app.state
        .account_manager
        .save_account(&app.state.db, &account)
        .await
        .expect("save account");
    let session = session_for(&app, account.id);
    let csrf = app.csrf_for(&session);
    app.server.add_cookie(session);

    let page = app.server.get("/set-password").await;
    assert_eq!(page.status_code(), StatusCode::OK);
    assert!(!page.text().contains(r#"name="old-password""#));

    let set = submit_set_password(
        &app,
        &csrf,
        None,
        "the-first-password",
        "the-first-password",
    )
    .await;
    assert!(set.status_code().is_redirection(), "{}", set.text());

    app.server.clear_cookies();
    let login = app.login(email, "the-first-password").await;
    assert!(login.status_code().is_redirection());
}

#[tokio::test]
async fn too_many_wrong_current_passwords_refuse_the_right_one_too() {
    let app = TestApp::spawn().await;
    let email = "quinn@example.com";
    app.seed_account(email, "correct-horse", false).await;
    app.login(email, "correct-horse").await;
    let csrf = app.csrf();

    for _ in 0..10 {
        let wrong = submit_set_password(
            &app,
            &csrf,
            Some("wrong-password"),
            "a-new-password",
            "a-new-password",
        )
        .await;
        assert_eq!(wrong.status_code(), StatusCode::UNAUTHORIZED);
    }

    let right = submit_set_password(
        &app,
        &csrf,
        Some("correct-horse"),
        "a-new-password",
        "a-new-password",
    )
    .await;
    assert_eq!(right.status_code(), StatusCode::TOO_MANY_REQUESTS);
    assert!(right.text().contains("Too many wrong passwords"));

    // Nothing was changed: the old password still checks, the new one does not.
    let stored = app
        .state
        .db
        .accounts()
        .get_by_email(email)
        .await
        .unwrap()
        .unwrap();
    let old = crate::passwords::Password::from("correct-horse".to_string());
    let new = crate::passwords::Password::from("a-new-password".to_string());
    assert!(stored.verify_password(&old).await.is_ok());
    assert!(stored.verify_password(&new).await.is_err());
}

/// Anyone can use up the login page's guesses for an address they know.
#[tokio::test]
async fn guesses_on_the_login_page_do_not_stop_a_signed_in_change() {
    let app = TestApp::spawn().await;
    let email = "sam@example.com";
    let account = app.seed_account(email, "correct-horse", false).await;
    // A session and nothing else: a browser sends the known-browser cookie only to `/login`.
    let session = session_for(&app, account.id);
    let csrf = app.csrf_for(&session);

    for _ in 0..10 {
        app.login(email, "wrong-password").await;
    }
    let locked = app.login(email, "correct-horse").await;
    assert_eq!(locked.status_code(), StatusCode::TOO_MANY_REQUESTS);

    let changed = app
        .server
        .post("/set-password")
        .add_cookie(session)
        .form(&[
            ("old-password", "correct-horse"),
            ("password", "a-new-password"),
            ("password-confirm", "a-new-password"),
            ("csrf", csrf.as_str()),
        ])
        .await;
    assert!(changed.status_code().is_redirection(), "{}", changed.text());
}

#[tokio::test]
async fn a_set_password_link_from_before_does_not_change_a_password() {
    let mut app = TestApp::spawn().await;
    let email = "rae@example.com";
    app.seed_account(email, "correct-horse", false).await;
    app.login(email, "correct-horse").await;

    // The page has no registration token in it.
    let page = app.server.get("/set-password").await;
    assert_eq!(page.status_code(), StatusCode::OK);
    assert!(!page.text().contains(r#"name="token""#));

    // A link of the kind the page used to create, which may still be live, is refused.
    let account = app
        .state
        .db
        .accounts()
        .get_by_email(email)
        .await
        .unwrap()
        .unwrap();
    let link =
        RegistrationLink::set_password(account.id, Duration::from_secs(3600), Timestamp::now());
    app.state.db.registration_links().save(&link).await.unwrap();

    let posted = submit_registration(&app, link.token, email, "an-attackers-password").await;
    assert_eq!(posted.status_code(), StatusCode::BAD_REQUEST);

    app.server.clear_cookies();
    let right = app.login(email, "correct-horse").await;
    assert!(right.status_code().is_redirection());
    app.server.clear_cookies();
    let attacker = app.login(email, "an-attackers-password").await;
    assert_eq!(attacker.status_code(), StatusCode::UNAUTHORIZED);
}

/// The page of `response` without its CSRF token, which is new each time.
fn page_without_csrf(response: &TestResponse) -> String {
    let text = response.text();
    let (before, rest) = text
        .split_once(r#"name="csrf" value=""#)
        .unwrap_or((&text, ""));
    let after = rest.split_once('"').map_or("", |(_, after)| after);
    format!("{before}{after}")
}

/// Four addresses: with a password, with an account but no password, with a disabled account,
/// and with no account.
async fn app_with_every_kind_of_address() -> (TestApp, [&'static str; 4]) {
    let app = TestApp::spawn().await;
    app.seed_account("uma@example.com", "correct-horse", false)
        .await;
    let manager = &app.state.account_manager;
    let no_password = Account::new("vic@example.com".into());
    manager
        .save_account(&app.state.db, &no_password)
        .await
        .expect("save account");
    let disabled = app
        .seed_account("wes@example.com", "correct-horse", false)
        .await;
    app.state
        .db
        .accounts()
        .update(disabled.id, |account| {
            account.status = crate::models::AccountStatus::Disabled;
            Ok::<_, crate::error::Error>(())
        })
        .await
        .expect("disable account");
    let emails = [
        "uma@example.com",
        "vic@example.com",
        "wes@example.com",
        "nobody@example.com",
    ];
    (app, emails)
}

#[tokio::test]
async fn the_login_page_does_not_say_who_has_an_account() {
    let (app, emails) = app_with_every_kind_of_address().await;

    let mut answers = Vec::new();
    for email in emails {
        let mut answer = Vec::new();
        // The last is past the limit, so this covers the lock too.
        for _ in 0..11 {
            let response = app.login(email, "wrong-password").await;
            answer.push((response.status_code(), page_without_csrf(&response)));
        }
        assert_eq!(answer[0].0, StatusCode::UNAUTHORIZED, "{email}");
        assert!(answer[0].1.contains("Incorrect email or password"));
        assert_eq!(answer[10].0, StatusCode::TOO_MANY_REQUESTS, "{email}");
        answers.push(answer);
    }
    assert!(answers.iter().all(|answer| answer == &answers[0]));
}

#[tokio::test]
async fn only_the_right_password_says_that_an_account_is_disabled() {
    let (app, _) = app_with_every_kind_of_address().await;

    let right = app.login("wes@example.com", "correct-horse").await;
    assert_eq!(right.status_code(), StatusCode::FORBIDDEN);
    assert!(right.text().contains("This account is disabled"));
    assert!(right.maybe_header(header::SET_COOKIE).is_none());
    assert!(
        app.server
            .get("/account/@me")
            .await
            .status_code()
            .is_redirection()
    );
}

#[tokio::test]
async fn the_forgot_page_does_not_say_who_has_an_account() {
    let (app, emails) = app_with_every_kind_of_address().await;

    let mut answers = Vec::new();
    for email in emails {
        let response = app
            .server
            .post("/forgot")
            .form(&[
                ("email", email),
                ("via", "forgot-password"),
                ("csrf", &app.csrf()),
            ])
            .await;
        answers.push((response.status_code(), response.text()));
    }
    assert_eq!(answers[0].0, StatusCode::OK);
    assert!(answers.iter().all(|answer| answer == &answers[0]));

    app.state.background.wait().await;
    let sent = app.state.db.outbox().list(None).await.unwrap();
    let mut recipients: Vec<_> = sent.iter().map(|mail| mail.recipient.as_str()).collect();
    recipients.sort_unstable();
    assert_eq!(recipients, ["uma@example.com", "vic@example.com"]);
}

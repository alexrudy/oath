//! Passkey ceremonies in a real browser, against the application served on a
//! real port. This is the only coverage of the scripts which the pages run.
//!
//! These tests are ignored by default because they need Chromium or Chrome. Run
//! them with `just test-browser`. Set `CHROME` if the browser is not found.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use chromiumoxide::cdp::browser_protocol::emulation::SetTimezoneOverrideParams;
use chromiumoxide::cdp::browser_protocol::network::ClearBrowserCookiesParams;
use chromiumoxide::cdp::browser_protocol::page::{
    AddScriptToEvaluateOnNewDocumentParams, DialogType, EventJavascriptDialogOpening,
    HandleJavaScriptDialogParams,
};
use chromiumoxide::cdp::browser_protocol::web_authn::{
    AddVirtualAuthenticatorParams, AuthenticatorId, AuthenticatorProtocol, AuthenticatorTransport,
    EnableParams, RemoveVirtualAuthenticatorParams, VirtualAuthenticatorOptions,
};
use chromiumoxide::{Browser, BrowserConfig, Page};
use futures::StreamExt as _;
use tokio::task::JoinHandle;

use crate::models::{Account, AuditAction, NewAuditEvent};
use crate::testing::{Server, TestApp};

const EMAIL: &str = "alice@example.com";
const TIMEOUT: Duration = Duration::from_secs(30);
/// How long the browser may take to start. The first start on a fresh CI runner can take
/// more than 20 seconds, which is the default limit.
const LAUNCH_TIMEOUT: Duration = Duration::from_secs(60);
const PASSKEY_BUTTON: &str = "button[name=via][value=passkey]";
const RECOVERY_BUTTON: &str = "button[formaction='/forgot']";

/// Whether the login page may offer passkeys in the email field's autofill. It
/// starts that as soon as it loads, so a test of the button has to turn it off
/// to be sure which of the two signed in.
#[derive(Clone, Copy, PartialEq)]
enum Autofill {
    On,
    Off,
}

/// A headless browser with one tab, which holds a virtual passkey authenticator.
struct Tab {
    page: Page,
    authenticator: AuthenticatorId,
    /// What the page has said in `alert()`, which is how its scripts report failure.
    alerts: Arc<Mutex<Vec<String>>>,
    /// What the page has asked with `confirm()`. Each is answered with yes.
    confirms: Arc<Mutex<Vec<String>>>,
    tasks: [JoinHandle<()>; 2],
    _browser: Browser,
    _profile: tempfile::TempDir,
}

impl Tab {
    async fn open(autofill: Autofill) -> Self {
        let profile = tempfile::tempdir().expect("profile directory");
        let mut config = BrowserConfig::builder()
            .user_data_dir(profile.path())
            .launch_timeout(LAUNCH_TIMEOUT);
        // CI runners do not allow the unprivileged namespaces the sandbox needs.
        if std::env::var_os("CI").is_some() {
            config = config.no_sandbox();
        }
        let (browser, mut handler) = Browser::launch(config.build().expect("browser config"))
            .await
            .expect("launch Chromium (set CHROME to its path)");
        let events = tokio::spawn(async move { while handler.next().await.is_some() {} });

        let page = browser.new_page("about:blank").await.expect("open tab");
        page.execute(EnableParams::default())
            .await
            .expect("enable WebAuthn");
        let authenticator = add_authenticator(&page).await;
        if autofill == Autofill::Off {
            let script = "PublicKeyCredential.isConditionalMediationAvailable = async () => false";
            page.execute(AddScriptToEvaluateOnNewDocumentParams::new(script))
                .await
                .expect("turn off autofill");
        }

        // An open dialog blocks the page, so record and close each one.
        let mut dialogs = page
            .event_listener::<EventJavascriptDialogOpening>()
            .await
            .expect("listen for dialogs");
        let alerts = Arc::new(Mutex::new(Vec::new()));
        let confirms = Arc::new(Mutex::new(Vec::new()));
        let (failed, asked, dialog_page) = (alerts.clone(), confirms.clone(), page.clone());
        let dismiss = tokio::spawn(async move {
            while let Some(dialog) = dialogs.next().await {
                let seen = match dialog.r#type {
                    DialogType::Confirm => &asked,
                    _ => &failed,
                };
                seen.lock().unwrap().push(dialog.message.clone());
                let close = HandleJavaScriptDialogParams::new(true);
                let _ = dialog_page.execute(close).await;
            }
        });

        Self {
            page,
            authenticator,
            alerts,
            confirms,
            tasks: [events, dismiss],
            _browser: browser,
            _profile: profile,
        }
    }

    async fn goto(&self, url: String) {
        let path = url::Url::parse(&url).expect("valid URL").path().to_owned();
        if let Err(error) = self.page.goto(url).await {
            panic!("could not load {path}: {error}");
        }
        self.arrive_at(&path).await;
    }

    async fn fill(&self, selector: &str, text: &str) {
        let script = format!(
            "document.querySelector({}).value = {}",
            serde_json::json!(selector),
            serde_json::json!(text),
        );
        self.page.evaluate(script).await.expect(selector);
    }

    async fn click(&self, selector: &str) {
        let script = format!(
            "document.querySelector({}).click()",
            serde_json::json!(selector)
        );
        self.page.evaluate(script).await.expect(selector);
    }

    /// Swaps the authenticator for a new one, which holds no passkeys.
    async fn change_authenticator(&mut self) {
        let old = RemoveVirtualAuthenticatorParams::new(self.authenticator.clone());
        self.page.execute(old).await.expect("remove authenticator");
        self.authenticator = add_authenticator(&self.page).await;
    }

    async fn sign_out(&self) {
        self.page
            .execute(ClearBrowserCookiesParams::default())
            .await
            .expect("clear cookies");
    }

    /// Waits for the page to `alert()`, and takes what it said.
    async fn alert(&self) -> String {
        let said = tokio::time::timeout(TIMEOUT, async {
            loop {
                if let Some(message) = self.alerts.lock().unwrap().pop() {
                    return message;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        said.await.expect("the page to report something")
    }

    /// Waits until the JavaScript expression is true, failing on any alert.
    async fn wait_until(&self, condition: &str) {
        let met = tokio::time::timeout(TIMEOUT, async {
            loop {
                let alerts = self.alerts.lock().unwrap().clone();
                assert!(alerts.is_empty(), "the page reported: {alerts:?}");

                // This fails while the page is navigating.
                let value = self
                    .page
                    .evaluate(condition)
                    .await
                    .ok()
                    .and_then(|result| result.into_value::<bool>().ok());
                if value == Some(true) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        if met.await.is_err() {
            let url = self.page.url().await;
            panic!("timed out waiting for `{condition}` at {url:?}");
        }
    }

    /// Waits for the page at `path` to finish loading, scripts and all, failing
    /// on any alert.
    async fn arrive_at(&self, path: &str) {
        self.wait_until(&format!(
            "document.readyState === 'complete' && location.pathname === {}",
            serde_json::json!(path)
        ))
        .await;
    }
}

async fn add_authenticator(page: &Page) -> AuthenticatorId {
    let options = VirtualAuthenticatorOptions::builder()
        .protocol(AuthenticatorProtocol::Ctap2)
        .transport(AuthenticatorTransport::Internal)
        .has_resident_key(true)
        .has_user_verification(true)
        .is_user_verified(true)
        .automatic_presence_simulation(true)
        .build()
        .expect("authenticator options");
    page.execute(AddVirtualAuthenticatorParams::new(options))
        .await
        .expect("add authenticator")
        .result
        .authenticator_id
        .clone()
}

impl Drop for Tab {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// The application, and a browser in which [`EMAIL`] is about to register.
struct Fixture {
    app: TestApp,
    tab: Tab,
    _server: Server,
}

impl Fixture {
    /// Registers a new account with a passkey, through its emailed link and
    /// registration code. That signs nobody in, so the browser is left on the
    /// way to the account page: at the login page, unless autofill signs in.
    async fn registered(autofill: Autofill) -> Self {
        let (app, server) = TestApp::builder()
            .configure(|config| {
                // With password accounts allowed, the link asks for a password.
                config.registration.allow_password_accounts = false;
                config.registration.allow_insecure = false;
                // The login page shows its recovery button only when recovery is on.
                config.registration.recovery_enabled = true;
            })
            .serve_localhost()
            .await;
        let link = app
            .state
            .registration_manager
            .new_account(&app.state.db, EMAIL)
            .await
            .expect("create registration link");
        let code = serde_json::to_value(&link.code).expect("serialize code");
        let tab = Tab::open(autofill).await;

        tab.goto(app.url(&format!("/register/{}", link.token.reveal())))
            .await;
        tab.fill("#registration-code", code.as_str().expect("a code"))
            .await;
        tab.fill("#passkey", "first passkey").await;
        tab.click(PASSKEY_BUTTON).await;

        Self {
            app,
            tab,
            _server: server,
        }
    }

    /// Registers, then signs in from the login page with the button.
    async fn signed_in() -> Self {
        let fixture = Self::registered(Autofill::Off).await;
        fixture.tab.arrive_at("/login").await;
        fixture.sign_in(Some(EMAIL)).await;
        fixture
    }

    /// Presses the passkey button on the login page.
    async fn sign_in(&self, email: Option<&str>) {
        if let Some(email) = email {
            self.tab.fill("#email", email).await;
        }
        self.tab.click(PASSKEY_BUTTON).await;
        self.tab.arrive_at("/account/@me").await;
    }

    /// An account with a password, and no passkey, on a server which allows passwords. Its
    /// login page offers the forgot button.
    async fn with_password(autofill: Autofill) -> Self {
        let (app, server) = TestApp::builder()
            .configure(|config| config.registration.recovery_enabled = true)
            .serve_localhost()
            .await;
        app.seed_account(EMAIL, "a-forgotten-password", false).await;
        let tab = Tab::open(autofill).await;

        Self {
            app,
            tab,
            _server: server,
        }
    }

    /// Fills in the email, presses the recovery button, and waits for the "check your email"
    /// page. Returns how many reset mails were sent to [`EMAIL`] in the meantime.
    async fn request_reset(&self) -> usize {
        let before = self.mails().await;
        self.tab.fill("#email", EMAIL).await;
        self.tab.click(RECOVERY_BUTTON).await;
        self.tab.arrive_at("/forgot").await;
        self.tab
            .wait_until("document.body.innerText.includes('Check your email')")
            .await;
        self.app.state.background.wait().await;
        self.mails().await - before
    }

    async fn mails(&self) -> usize {
        let outbox = self.app.state.db.outbox();
        outbox.list(Some(EMAIL)).await.expect("read outbox").len()
    }

    async fn account(&self) -> Account {
        let accounts = self.app.state.db.accounts();
        accounts
            .get_by_email(EMAIL)
            .await
            .expect("read account")
            .expect("account created")
    }
}

#[tokio::test]
#[ignore = "needs Chromium: just test-browser"]
async fn autofill_signs_in_without_any_input() {
    let fixture = Fixture::registered(Autofill::On).await;

    fixture.tab.arrive_at("/account/@me").await;
}

#[tokio::test]
#[ignore = "needs Chromium: just test-browser"]
async fn the_button_signs_in_with_an_email() {
    let fixture = Fixture::signed_in().await;

    assert_eq!(fixture.account().await.passkeys.len(), 1);
}

#[tokio::test]
#[ignore = "needs Chromium: just test-browser"]
async fn the_button_signs_in_without_an_email() {
    let fixture = Fixture::registered(Autofill::Off).await;
    fixture.tab.arrive_at("/login").await;

    fixture.sign_in(None).await;
}

#[tokio::test]
#[ignore = "needs Chromium: just test-browser"]
async fn a_second_passkey_needs_a_second_authenticator() {
    let mut fixture = Fixture::signed_in().await;
    let new_passkey = fixture.app.url("/new-passkey");

    fixture.tab.goto(new_passkey).await;
    fixture.tab.fill("#passkey", "second passkey").await;
    fixture.tab.click(PASSKEY_BUTTON).await;
    // The authenticator already holds a passkey for this account.
    let refusal = fixture.tab.alert().await;
    assert!(refusal.starts_with("Registration failed"), "{refusal}");
    assert_eq!(fixture.account().await.passkeys.len(), 1);

    // Another authenticator, as when adding a phone or a security key.
    fixture.tab.change_authenticator().await;
    fixture.tab.click(PASSKEY_BUTTON).await;
    fixture.tab.arrive_at("/account/@me").await;
    assert_eq!(fixture.account().await.passkeys.len(), 2);

    // This authenticator holds only the second passkey.
    fixture.tab.sign_out().await;
    fixture.tab.goto(fixture.app.url("/login")).await;
    fixture.sign_in(Some(EMAIL)).await;
}

#[tokio::test]
#[ignore = "needs Chromium: just test-browser"]
async fn a_revoked_passkey_no_longer_signs_in() {
    let fixture = Fixture::signed_in().await;

    fixture.tab.click("button[hx-delete*='/passkeys/']").await;
    fixture
        .tab
        .wait_until("!document.querySelector(\"button[hx-delete*='/passkeys/']\")")
        .await;
    assert_eq!(
        *fixture.tab.confirms.lock().unwrap(),
        ["Revoke this passkey? It can no longer be used to sign in."]
    );
    assert!(fixture.account().await.passkeys.is_empty());

    fixture.tab.sign_out().await;
    fixture.tab.goto(fixture.app.url("/login")).await;
    fixture.tab.click(PASSKEY_BUTTON).await;
    assert_eq!(
        fixture.tab.alert().await,
        "Authentication failed: Authentication failed"
    );
}

#[tokio::test]
#[ignore = "needs Chromium: just test-browser"]
async fn recovery_with_passwords_sends_a_reset_with_the_password_empty() {
    let fixture = Fixture::with_password(Autofill::On).await;
    fixture.tab.goto(fixture.app.url("/login")).await;

    assert_eq!(fixture.request_reset().await, 1);
}

#[tokio::test]
#[ignore = "needs Chromium: just test-browser"]
async fn lost_passkey_recovery_sends_a_reset_without_passwords() {
    let fixture = Fixture::registered(Autofill::Off).await;
    fixture.tab.arrive_at("/login").await;

    assert_eq!(fixture.request_reset().await, 1);
}

#[tokio::test]
#[ignore = "needs Chromium: just test-browser"]
async fn the_audit_log_is_in_local_time_with_details_folded() {
    let (app, _server) = TestApp::builder().serve_localhost().await;
    app.seed_account(EMAIL, "a-long-password", true).await;
    app.state
        .db
        .audit()
        .record(&NewAuditEvent {
            actor_account: None,
            actor: "someone".into(),
            action: AuditAction::ClientUpdate,
            target: "client app".into(),
            detail: Some(format!("first\n{}", "and much more ".repeat(40))),
        })
        .await
        .expect("record");
    let tab = Tab::open(Autofill::Off).await;
    // Fourteen hours ahead of UTC, so that the day often differs too.
    tab.page
        .execute(SetTimezoneOverrideParams::new("Pacific/Kiritimati"))
        .await
        .expect("set time zone");
    tab.goto(app.url("/login")).await;
    tab.fill("#email", EMAIL).await;
    tab.fill("#password", "a-long-password").await;
    tab.click("button[value=password]").await;
    tab.arrive_at("/account/@me").await;
    tab.goto(app.url("/audit")).await;

    tab.wait_until("document.querySelector('#audit-zone').textContent === 'Pacific/Kiritimati'")
        .await;
    tab.wait_until(
        "(() => { const time = document.querySelector('.audit-entry > time'); \
         const local = new Date(Date.parse(time.dateTime) + 14 * 3600e3); \
         return time.textContent === local.toISOString().slice(11, 16) \
             && document.querySelector('#audit-log h3').textContent \
                 .includes(`${local.getUTCDate()} `); })()",
    )
    .await;

    // The filter's dates are days in the same zone.
    tab.wait_until("document.querySelector('#audit-tz').value === 'Pacific/Kiritimati'")
        .await;

    let height = "document.querySelector('.audit-details').offsetHeight";
    tab.wait_until(&format!("{height} < 30")).await;
    tab.click(".audit-details > summary").await;
    tab.wait_until(&format!("{height} > 30")).await;
}

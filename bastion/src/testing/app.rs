use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::LazyLock;

use axum::Router;
use axum_extra::extract::cookie::{Cookie, Key};
use jaws::key::{JwkSet, PublicWebKey};
use oath_testing::jwt::{KeySet, LazyKeySet};
use serde::Serialize;
use tokio::task::JoinHandle;
use tower::ServiceExt;

use crate::auth::middleware::{COOKIE_NAME, cookie_key_to_pem};
use crate::config::Config;
use crate::db::Database;
use crate::db::repos::SigningKeyEntry;
use crate::db::{COOKIE_KEY, JWT_PRIVATE_KEY};
use crate::listen::Peer;
use crate::models::Account;
use crate::models::keys::PEMKey;
use crate::passwords::Password;
use crate::server::{AppState, create_router};

/// Cookie key generated once, since it is cheap to share and never inspected.
static TEST_COOKIE_KEY: LazyLock<Key> = LazyLock::new(Key::generate);

/// The keys published around the signing key. Without them, Bastion would generate
/// two new keys for every application it starts.
static PREVIOUS_KEY: LazyKeySet = LazyKeySet::new("previous");
static NEXT_KEY: LazyKeySet = LazyKeySet::new("next");

/// A test application instance, for making requests and seeding data.
///
/// Build one with [`TestApp::builder`], or use [`TestApp::spawn`] for the defaults.
#[derive(Debug, Clone)]
pub struct TestApp {
    /// The application router, for making requests.
    pub router: Router,

    /// The application state, for seeding data directly through the managers.
    pub state: AppState,

    secrets: HashMap<String, String>,
}

impl TestApp {
    /// Start configuring a test application.
    pub fn builder() -> TestAppBuilder {
        TestAppBuilder::default()
    }

    /// A test application with the default configuration.
    pub async fn spawn() -> Self {
        Self::builder().build().await
    }

    /// The secret generated for a confidential client registered through the builder.
    pub fn client_secret(&self, client_id: &str) -> Option<&str> {
        self.secrets.get(client_id).map(String::as_str)
    }

    /// The CSRF token of the session in `cookie`, as the server's own forms carry it.
    pub fn csrf_for(&self, session: &Cookie<'_>) -> String {
        self.state.csrf_manager.token_for(session)
    }

    /// Create an active account with a password set, bypassing the HTTP registration flow.
    pub async fn seed_account(&self, email: &str, password: &str, admin: bool) -> Account {
        let mut account = Account::new(email.to_string());
        account
            .set_password(&Password::from(password.to_string()))
            .await
            .expect("hash password");
        account.admin = admin;
        self.state
            .account_manager
            .save_account(&self.state.db, &account)
            .await
            .expect("save account");
        account
    }

    /// Register an OAuth client. Returns the generated secret for confidential clients.
    pub async fn register_client(
        &self,
        client_id: &str,
        domain: &str,
        name: &str,
        confidential: bool,
    ) -> Option<String> {
        self.state
            .clients
            .register_client(client_id, domain, name, confidential)
            .await
            .expect("register client")
            .map(|secret| secret.as_ref().to_string())
    }

    /// Let a registered client ask for tokens for `resources` (RFC 8707), as an administrator
    /// does. Replaces what it had.
    pub async fn allow_resources(&self, client_id: &str, resources: &[&str]) {
        let resources: Vec<String> = resources.iter().map(|r| r.to_string()).collect();
        let existed = self
            .state
            .clients
            .patch_client(
                client_id,
                None,
                None,
                None,
                None,
                None,
                Some(&resources),
                false,
            )
            .await
            .expect("set the resources");
        assert!(existed, "no client {client_id}");
    }

    /// Let a registered client issue device codes (RFC 8628), as an administrator does.
    pub async fn allow_device_flow(&self, client_id: &str) {
        let existed = self
            .state
            .clients
            .set_device_flow(client_id, true)
            .await
            .expect("allow the device flow");
        assert!(existed, "no client {client_id}");
    }

    /// Perform a password login and return the session cookie.
    ///
    /// Panics if the login is not accepted.
    pub async fn login(&self, email: &str, password: &str) -> Cookie<'static> {
        #[derive(Serialize)]
        struct LoginBody<'a> {
            email: &'a str,
            password: &'a str,
            via: &'a str,
            csrf: &'a str,
        }

        let body = serde_urlencoded::to_string(LoginBody {
            email,
            password,
            via: "password",
            csrf: "",
        })
        .expect("valid login body");

        let request = http::Request::post("/login")
            .header(http::header::ORIGIN, &self.state.config.server.origin)
            .header(
                http::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body)
            .expect("valid /login request");

        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("request error");

        assert!(
            response.status().is_redirection(),
            "login for {email} was not accepted: {}",
            response.status()
        );

        // Signing in sets more than one cookie, in no fixed order.
        response
            .headers()
            .get_all(http::header::SET_COOKIE)
            .iter()
            .filter_map(|value| Cookie::parse(value.to_str().ok()?.to_owned()).ok())
            .find(|cookie| cookie.name() == COOKIE_NAME)
            .expect("login set no session cookie")
    }

    /// The application's router, with every request arriving from the TCP peer `peer`, such
    /// as `100.64.0.9:5000`. Without a peer, a router that is called directly does not know
    /// where its requests come from, and a check on that is refused.
    pub fn router_from(&self, peer: SocketAddr) -> Router {
        self.router.clone().layer(axum::middleware::from_fn(
            move |mut request: axum::extract::Request, next: axum::middleware::Next| async move {
                request
                    .extensions_mut()
                    .insert(axum::extract::ConnectInfo(Peer::Tcp(peer)));
                next.run(request).await
            },
        ))
    }

    /// Converts the application into a service, for use with `axum::serve`.
    pub fn into_service(self) -> Router {
        self.router
    }

    /// Returns the URL for the given path, using the application's origin.
    pub fn url(&self, path: &str) -> String {
        format!("{}{}", self.state.config.server.origin, path)
    }
}

/// A test server instance, for serving the application.
#[derive(Debug)]
pub struct Server {
    guard: JoinHandle<()>,

    /// The address the server is listening on.
    pub addr: SocketAddr,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.guard.abort();
    }
}

#[derive(Debug, Clone)]
struct AccountSpec {
    email: String,
    password: String,
    admin: bool,
}

#[derive(Debug, Clone)]
struct ClientSpec {
    client_id: String,
    domain: String,
    name: String,
    confidential: bool,
}

/// Configures and builds a [`TestApp`].
///
/// The defaults are an in-memory database, shared signing and cookie keys, the
/// issuer `http://localhost`, password logins enabled with insecure
/// registration (so links don't require an emailed code), and recovery enabled.
///
/// ```ignore
/// let app = TestApp::builder()
///     .issuer("https://idp.test")
///     .account("alice@example.com", "correct-horse", false)
///     .client("web-app", "app.example.com", "Web App", true)
///     .build()
///     .await;
/// let secret = app.client_secret("web-app");
/// ```
#[derive(Debug, Clone)]
pub struct TestAppBuilder {
    config: Config,
    signing_key: Option<KeySet>,
    trusted: Option<JwkSet<PublicWebKey>>,
    accounts: Vec<AccountSpec>,
    clients: Vec<ClientSpec>,
}

impl Default for TestAppBuilder {
    fn default() -> Self {
        let mut config = Config::default();
        config.registration.allow_password_accounts = true;
        config.registration.allow_insecure = true;
        config.registration.recovery_enabled = true;
        config.oauth.issuer = "http://localhost".to_string();

        Self {
            config,
            signing_key: None,
            trusted: None,
            accounts: Vec::new(),
            clients: Vec::new(),
        }
    }
}

impl TestAppBuilder {
    /// Set the OAuth issuer URL, which appears in discovery and in token `iss` claims.
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.config.oauth.issuer = issuer.into();
        self
    }

    /// Set the server's public origin, used in emailed and CLI links.
    pub fn origin(mut self, origin: impl Into<String>) -> Self {
        self.config.server.origin = origin.into();
        self
    }

    /// Adjust any other configuration.
    pub fn configure(mut self, f: impl FnOnce(&mut Config)) -> Self {
        f(&mut self.config);
        self
    }

    /// Sign Bastion's own tokens with `key` instead of the shared default.
    pub fn signing_key(mut self, key: KeySet) -> Self {
        self.signing_key = Some(key);
        self
    }

    /// Trust an external issuer (GitHub) whose signing keys are `keys`, for trusted publishing.
    pub fn trust(mut self, keys: JwkSet<PublicWebKey>) -> Self {
        self.trusted = Some(keys);
        self
    }

    /// Seed an active account with a password.
    pub fn account(mut self, email: &str, password: &str, admin: bool) -> Self {
        self.accounts.push(AccountSpec {
            email: email.into(),
            password: password.into(),
            admin,
        });
        self
    }

    /// Seed an OAuth client. A confidential client's secret is available from
    /// [`TestApp::client_secret`].
    pub fn client(mut self, client_id: &str, domain: &str, name: &str, confidential: bool) -> Self {
        self.clients.push(ClientSpec {
            client_id: client_id.into(),
            domain: domain.into(),
            name: name.into(),
            confidential,
        });
        self
    }

    /// Build the application: migrate a fresh database, store keys, then seed accounts and clients.
    pub async fn build(self) -> TestApp {
        let Self {
            mut config,
            signing_key,
            trusted,
            accounts,
            clients,
        } = self;

        let database = Database::in_memory().await.expect("open database");
        database.migrate().await.expect("migrate database");

        let signing_key = signing_key.as_ref().unwrap_or_else(|| KeySet::keys());
        seed_keys(&database, signing_key).await;
        if let Some(keys) = trusted {
            bastion_publishing::testing::trust_keys(&mut config.trusted, &database, keys).await;
        }

        let state = AppState::new(config, database)
            .await
            .expect("failed to build AppState");
        let router = create_router(state.clone());

        let mut app = TestApp {
            router,
            state,
            secrets: HashMap::new(),
        };

        for account in accounts {
            app.seed_account(&account.email, &account.password, account.admin)
                .await;
        }
        for client in clients {
            let secret = app
                .register_client(
                    &client.client_id,
                    &client.domain,
                    &client.name,
                    client.confidential,
                )
                .await;
            if let Some(secret) = secret {
                app.secrets.insert(client.client_id, secret);
            }
        }

        app
    }

    /// Serves the application on a random port, returning the address and server handle.
    ///
    /// The application's issuer is whatever it was built with: build with
    /// [`TestAppBuilder::issuer`] if it needs to match a mounted hostname.
    pub async fn serve(self) -> (TestApp, Server) {
        let bind = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = bind.local_addr().unwrap();

        self.issuer(format!("http://{addr}")).serve_on(bind).await
    }

    /// Like [`Self::serve`], but with `http://localhost:<port>` as the issuer,
    /// the public origin and the WebAuthn origin. A browser only allows passkeys
    /// for a domain name, not for an IP address.
    pub async fn serve_localhost(mut self) -> (TestApp, Server) {
        let bind = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://localhost:{}", bind.local_addr().unwrap().port());

        self.config.webauthn.rp_id = "localhost".to_string();
        self.config.webauthn.origin = origin.clone();
        self.issuer(origin.clone())
            .origin(origin)
            .serve_on(bind)
            .await
    }

    async fn serve_on(self, bind: tokio::net::TcpListener) -> (TestApp, Server) {
        let addr = bind.local_addr().unwrap();
        let app = self.build().await;
        let router = app.router.clone();
        let handle = tokio::task::spawn(async move {
            let service = router.into_make_service_with_connect_info::<Peer>();
            if let Err(error) = axum::serve(bind, service).await {
                eprintln!("server error: {}", error);
            }
        });
        (
            app,
            Server {
                guard: handle,
                addr,
            },
        )
    }
}

/// Seed the signing keys (RSA + cookie key) that [`AppState`] expects to find in the database.
async fn seed_keys(database: &Database, signing_key: &KeySet) {
    let cookie_pem = cookie_key_to_pem(&TEST_COOKIE_KEY).expect("encode cookie key");
    let signing_pem = signing_key.to_pem();

    database
        .keys()
        .put_all(&[
            (JWT_PRIVATE_KEY, PEMKey::new(signing_pem.into())),
            (COOKIE_KEY, PEMKey::new(cookie_pem)),
        ])
        .await
        .expect("store keys");

    // The signing key has to be the middle one by age to be the current key.
    let entries = database.keys().signing_keys().await.expect("read keys");
    let current = entries.first().expect("signing key stored").created_at;
    let neighbor = |keys: &LazyKeySet, created_at| {
        let pem = keys.get().to_pem();
        SigningKeyEntry::new(PEMKey::new(pem.into()), created_at)
    };
    database
        .keys()
        .put_signing_keys(&[
            neighbor(&PREVIOUS_KEY, current - 1),
            neighbor(&NEXT_KEY, current + 1),
        ])
        .await
        .expect("store neighboring keys");
}

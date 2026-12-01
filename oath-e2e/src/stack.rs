//! The two servers and everything needed to bring them up: configuration, seeded data, processes.

use std::fs::File;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use bastion_api::client::{Client, PutClient, TokenSource};
use bastion_api::{CreateAccountRequest, Password, PutClientRequest, RegistrationRequest};
use eyre::{Context as _, Result, bail, ensure, eyre};
use hyperdriver::Body;
use hyperdriver::client::SharedClientService;
use oath_testing::browser::TestBrowser;
use secret::Secret;
use tokio::process::{Child, Command};

use crate::tailscale;

/// The demo user, whose registration the tool completes so that the browser starts signed out.
pub(crate) const EMAIL: &str = "alice@example.com";
pub(crate) const PASSWORD: &str = "correct-horse-battery-staple";

pub(crate) const CLIENT_ID: &str = "ott";

/// The stand-in `tailscaled`'s socket, in the work dir.
const TAILSCALE_SOCKET: &str = "tailscaled.sock";

/// Where Bastion writes its local access token: its default, beside the database.
const TOKEN_FILE: &str = "bastion.token";

/// A client of Bastion's API, over real sockets.
pub(crate) type Api = Client<SharedClientService<Body, Body>>;

#[derive(Debug)]
pub(crate) struct Options {
    pub(crate) bastion_port: u16,
    pub(crate) ott_port: u16,
    pub(crate) bin_dir: PathBuf,
    pub(crate) work_dir: PathBuf,
    /// Overrides both servers' log filters, e.g. `debug` or `info,oath=trace`.
    pub(crate) log_filter: Option<String>,
    /// Turn on signing in with Tailscale, with a stand-in for `tailscaled` which this tool runs.
    pub(crate) tailscale: bool,
}

/// The static configuration files, copied to the work dir so what ran can be read afterwards.
const BASTION_TOML: &str = include_str!("../config/bastion.toml");
const OTT_TOML: &str = include_str!("../config/ott.toml");

type Env = Vec<(String, String)>;

/// A server, and the name a browser reaches it by.
#[derive(Debug, Clone)]
pub(crate) struct Site {
    authority: String,
    addr: SocketAddr,
}

impl Site {
    fn new(host: &str, port: u16) -> Self {
        Self {
            authority: format!("{host}:{port}"),
            addr: SocketAddr::from(([127, 0, 0, 1], port)),
        }
    }

    /// `host:port`, as a browser's address bar has it.
    pub(crate) fn authority(&self) -> &str {
        &self.authority
    }

    /// The origin, such as `http://localhost:3100`.
    pub(crate) fn origin(&self) -> String {
        format!("http://{}", self.authority)
    }

    /// `path` on this site, as an absolute URL.
    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.origin())
    }
}

#[derive(Debug)]
struct Daemon {
    name: &'static str,
    child: Child,
}

#[derive(Debug)]
pub(crate) struct Stack {
    options: Options,
    pub(crate) idp: Site,
    pub(crate) app: Site,
    daemons: Vec<Daemon>,
    /// The secret of ott's client, once Bastion has issued it.
    client_secret: Option<Secret>,
}

impl Stack {
    pub(crate) fn new(options: Options) -> Result<Self> {
        Ok(Self {
            idp: Site::new("localhost", options.bastion_port),
            app: Site::new("127.0.0.1", options.ott_port),
            options,
            daemons: Vec::new(),
            client_secret: None,
        })
    }

    /// A browser that can reach both servers.
    pub(crate) fn browser(&self) -> TestBrowser {
        let mut browser = TestBrowser::new();
        browser
            .mount_remote(self.idp.authority(), self.idp.addr)
            .mount_remote(self.app.authority(), self.app.addr);
        browser
    }

    fn work(&self, file: &str) -> PathBuf {
        self.options.work_dir.join(file)
    }

    fn binary(&self, name: &str) -> Result<PathBuf> {
        let path = self.options.bin_dir.join(name);
        ensure!(
            path.is_file(),
            "{} not found (build it with `cargo build -p {name}`)",
            path.display()
        );
        Ok(path)
    }

    /// Start both servers, seeding Bastion and signing the demo user up in between.
    pub(crate) async fn start(&mut self) -> Result<()> {
        self.binary("bastion")?;
        self.binary("ott")?;

        for site in [&self.idp, &self.app] {
            ensure!(
                std::net::TcpListener::bind(site.addr).is_ok(),
                "port {} is already in use",
                site.addr.port()
            );
        }

        if self.options.work_dir.exists() {
            std::fs::remove_dir_all(&self.options.work_dir).wrap_err("clearing the work dir")?;
        }
        std::fs::create_dir_all(&self.options.work_dir).wrap_err("creating the work dir")?;

        std::fs::write(self.work("bastion.toml"), BASTION_TOML)?;
        std::fs::write(self.work("ott.toml"), OTT_TOML)?;
        if self.options.tailscale {
            tailscale::serve(&self.work(TAILSCALE_SOCKET))?;
        }

        step(&format!("Starting Bastion on {}", self.idp.origin()));
        let config = self.work("bastion.toml").display().to_string();
        self.spawn(
            "bastion",
            &["--config", &config, "server"],
            self.bastion_env(),
        )?;
        self.wait_ready(self.idp.url("/health")).await?;
        self.wait_for_file(TOKEN_FILE).await?;

        let secret = self.seed().await?;
        sign_in(&mut self.browser(), &self.idp)
            .await
            .wrap_err("the new account can't sign in")?;

        step(&format!("Starting ott on {}", self.app.origin()));
        let config = self.work("ott.toml").display().to_string();
        self.spawn("ott", &["--config", &config], self.ott_env(&secret))?;
        self.client_secret = Some(secret);
        self.wait_ready(self.app.url("/healthz")).await
    }

    /// A client of Bastion's API which authenticates with `token`.
    pub(crate) fn api(&self, token: TokenSource) -> Result<Api> {
        // Bastion calls itself `localhost`, but listens on this address only.
        let base = format!("http://{}", self.idp.addr)
            .parse()
            .wrap_err("Bastion's address as a URL")?;
        let transport = hyperdriver::Client::build_tcp_http().build_service();
        Ok(Client::new(transport, base, token))
    }

    /// The secret of ott's client.
    pub(crate) fn client_secret(&self) -> Result<&Secret> {
        self.client_secret
            .as_ref()
            .ok_or_else(|| eyre!("the stack has not been started"))
    }

    /// Register ott's client and the demo user, and return the client's secret.
    async fn seed(&self) -> Result<Secret> {
        let api = self.api(TokenSource::file(self.work(TOKEN_FILE)))?;

        step("Registering the ott client");
        let client = PutClientRequest {
            client_id: None,
            // The client's domain is the host its redirect URIs must have.
            domain: "127.0.0.1".into(),
            name: "ott (e2e demo)".into(),
            confidential: true,
            service_scopes: Default::default(),
        };
        let registered = api
            .put_client(CLIENT_ID, &client)
            .await
            .wrap_err("registering the client")?;
        let PutClient::Created {
            secret: Some(secret),
        } = registered
        else {
            bail!("expected a new client with a secret, got {registered:?}");
        };

        step(&format!("Creating {EMAIL}'s account"));
        let link = api
            .create_account(&CreateAccountRequest {
                email: EMAIL.into(),
                admin: false,
                notify: false,
            })
            .await
            .wrap_err("creating the account")?;
        api.complete_registration(
            link.link.token,
            &RegistrationRequest {
                email: EMAIL.into(),
                code: link.link.code,
                password: Password::from(PASSWORD.to_owned()),
            },
        )
        .await
        .wrap_err("setting the password")?;

        Ok(secret)
    }

    /// What differs from `config/bastion.toml` on this run, as `BASTION_*` variables.
    ///
    /// The file describes the default ports; the origins are always set from the real ones so
    /// that `--bastion-port` can't leave them disagreeing.
    fn bastion_env(&self) -> Env {
        let origin = self.idp.origin();
        let mut env = vec![
            (
                "BASTION_SERVER__PORT".into(),
                self.idp.addr.port().to_string(),
            ),
            ("BASTION_SERVER__ORIGIN".into(), origin.clone()),
            ("BASTION_WEBAUTHN__ORIGIN".into(), origin.clone()),
            ("BASTION_OAUTH__ISSUER".into(), origin),
            (
                "BASTION_DATABASE__PATH".into(),
                self.work("bastion.db").to_string_lossy().into_owned(),
            ),
            (
                "BASTION_TRACING__FILE__DIRECTORY".into(),
                self.options.work_dir.to_string_lossy().into_owned(),
            ),
        ];
        if let Some(filter) = &self.options.log_filter {
            env.push(("BASTION_TRACING__FILE__FILTER".into(), filter.clone()));
        }
        if self.options.tailscale {
            env.push(("BASTION_TAILSCALE__ENABLED".into(), "true".into()));
            env.push((
                "BASTION_TAILSCALE__SOCKET".into(),
                self.work(TAILSCALE_SOCKET).to_string_lossy().into_owned(),
            ));
        }
        env
    }

    /// What differs from `config/ott.toml` on this run, as `OTT_*` variables.
    fn ott_env(&self, client_secret: &Secret) -> Env {
        let mut env = vec![
            (
                "OTT_PROVIDER__CLIENT_SECRET".into(),
                client_secret.revealed().to_owned(),
            ),
            ("OTT_PROVIDER__EXTERNAL_ORIGIN".into(), self.app.origin()),
            ("OTT_PROVIDER__ENDPOINTS__ISSUER".into(), self.idp.origin()),
            ("OTT_SERVER__BIND_ADDR".into(), self.app.addr.to_string()),
            (
                "OTT_TRACING__FILE__DIRECTORY".into(),
                self.options.work_dir.to_string_lossy().into_owned(),
            ),
        ];
        if let Some(filter) = &self.options.log_filter {
            env.push(("OTT_TRACING__FILE__FILTER".into(), filter.clone()));
        }
        env
    }

    /// Start a server. Its logs go to `{name}.log` through its own tracing configuration; what
    /// it writes to stderr outside tracing (a panic, a config error) goes to `{name}.stderr`.
    fn spawn(&mut self, name: &'static str, args: &[impl AsRef<str>], env: Env) -> Result<()> {
        let stderr = File::create(self.work(&format!("{name}.stderr")))?;
        let child = Command::new(self.binary(name)?)
            .args(args.iter().map(AsRef::as_ref))
            .envs(env)
            .stdout(Stdio::from(stderr.try_clone()?))
            .stderr(Stdio::from(stderr))
            .kill_on_drop(true)
            .spawn()
            .wrap_err_with(|| format!("starting {name}"))?;
        self.daemons.push(Daemon { name, child });
        Ok(())
    }

    /// Wait for a server to have written `file` in the work dir.
    async fn wait_for_file(&self, file: &str) -> Result<()> {
        let path = self.work(file);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !path.is_file() {
            ensure!(
                Instant::now() < deadline,
                "{} was not written in time",
                path.display()
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok(())
    }

    /// Wait for the newest server to answer `url` with a 200.
    async fn wait_ready(&mut self, url: String) -> Result<()> {
        let mut browser = self.browser();
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let daemon = self.daemons.last_mut().expect("a server was started");
            if let Some(status) = daemon.child.try_wait()? {
                bail!("{} exited during startup ({status})", daemon.name);
            }
            if let Ok(visit) = browser.get(url.as_str()).await
                && visit.response.status.is_success()
            {
                return Ok(());
            }
            ensure!(
                Instant::now() < deadline,
                "{} did not answer {url} in time",
                daemon.name
            );
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }

    pub(crate) fn print_banner(&self) {
        let (idp, app) = (self.idp.origin(), self.app.origin());
        println!(
            "
  Bastion (identity provider)   {idp}
  ott (relying party)           {app}

  Sign in with   {EMAIL}
  Password       {PASSWORD}

  Try it:
    1. Open {app}/ and click \"Sign in with Bastion\".
    2. Sign in to Bastion, and approve ott on the consent page.
    3. You land on ott's profile page. Approving again later skips the consent page.

  To see Bastion's own pages, sign in at {idp}/login.
  Logs: tail -f {work}/bastion.log {work}/ott.log

  Ctrl-C stops both.
",
            work = self.options.work_dir.display()
        );
    }

    /// Run until Ctrl-C, or until a server exits.
    pub(crate) async fn wait(&mut self) -> Result<()> {
        let [bastion, ott] = self.daemons.as_mut_slice() else {
            bail!("the servers are not running");
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("\nstopping");
                Ok(())
            }
            status = bastion.child.wait() => bail!("bastion exited ({status:?})"),
            status = ott.child.wait() => bail!("ott exited ({status:?})"),
        }
    }

    pub(crate) fn print_log_tails(&self) {
        for daemon in &self.daemons {
            for extension in ["stderr", "log"] {
                tail(
                    &format!("{}.{extension}", daemon.name),
                    &self.work(&format!("{}.{extension}", daemon.name)),
                );
            }
        }
    }

    pub(crate) async fn shutdown(&mut self) {
        for daemon in &mut self.daemons {
            let _ = daemon.child.start_kill();
            let _ = daemon.child.wait().await;
        }
    }
}

/// Sign in at Bastion's own login page, as its user would.
pub(crate) async fn sign_in(browser: &mut TestBrowser, idp: &Site) -> Result<()> {
    let page = browser.get(idp.url("/login")).await?;
    let csrf = form_value(page.response.body_as_str(), "csrf")
        .ok_or_else(|| eyre!("no csrf token on Bastion's login page"))?;
    let visit = browser
        .post_form(
            idp.url("/login"),
            &[
                ("email", EMAIL),
                ("password", PASSWORD),
                ("via", "password"),
                ("csrf", &csrf),
            ],
        )
        .await?;
    ensure!(
        visit.response.status.is_success() && visit.url.path() != "/login",
        "Bastion refused the login: {} at {}",
        visit.response.status,
        visit.url
    );
    Ok(())
}

/// The value of the hidden form input called `name`.
pub(crate) fn form_value(html: &str, name: &str) -> Option<String> {
    let marker = format!("name=\"{name}\" value=\"");
    let start = html.find(&marker)? + marker.len();
    let len = html[start..].find('"')?;
    Some(html[start..start + len].to_owned())
}

fn tail(name: &str, log: &Path) {
    let Ok(text) = std::fs::read_to_string(log) else {
        return;
    };
    if text.trim().is_empty() {
        return;
    }
    let lines: Vec<&str> = text.lines().collect();
    eprintln!("\n--- last of {name} ---");
    for line in &lines[lines.len().saturating_sub(15)..] {
        eprintln!("{line}");
    }
}

pub(crate) fn step(message: &str) {
    println!("\x1b[1m==> {message}\x1b[0m");
}

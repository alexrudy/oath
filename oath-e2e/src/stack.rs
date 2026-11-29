//! The two servers and everything needed to bring them up: configuration, seeded data, processes.

use std::fs::File;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use eyre::{Context as _, Result, bail, ensure, eyre};
use oath_testing::browser::TestBrowser;
use tokio::process::{Child, Command};

/// The demo user, whose registration the tool completes so that the browser starts signed out.
pub(crate) const EMAIL: &str = "alice@example.com";
pub(crate) const PASSWORD: &str = "correct-horse-battery-staple";

const CLIENT_ID: &str = "ott";

#[derive(Debug)]
pub(crate) struct Options {
    pub(crate) bastion_port: u16,
    pub(crate) ott_port: u16,
    pub(crate) bin_dir: PathBuf,
    pub(crate) work_dir: PathBuf,
}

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
    log: PathBuf,
}

#[derive(Debug)]
pub(crate) struct Stack {
    options: Options,
    pub(crate) idp: Site,
    pub(crate) app: Site,
    daemons: Vec<Daemon>,
}

impl Stack {
    pub(crate) fn new(options: Options) -> Result<Self> {
        Ok(Self {
            idp: Site::new("localhost", options.bastion_port),
            app: Site::new("127.0.0.1", options.ott_port),
            options,
            daemons: Vec::new(),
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

    /// Seed Bastion, start both servers, and sign the demo user up.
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

        std::fs::write(self.work("bastion.toml"), self.bastion_config()?)?;

        // Seed through the CLI before the server starts, so nothing else has the database open.
        step("Registering the ott client and a registration link");
        // The client's domain is the host its redirect URIs must have.
        let out = self
            .bastion(&[
                "clients",
                "register",
                CLIENT_ID,
                "ott (e2e demo)",
                "127.0.0.1",
                "--confidential",
            ])
            .await?;
        let secret = find_after(&out, "Client secret (shown once): ")
            .ok_or_else(|| eyre!("no client secret in:\n{out}"))?;

        let out = self.bastion(&["new-account", EMAIL]).await?;
        let register_url = find_after(&out, "Registration URL: ")
            .ok_or_else(|| eyre!("no registration URL in:\n{out}"))?;

        step(&format!("Starting Bastion on {}", self.idp.origin()));
        self.spawn(
            "bastion",
            &[
                "--config",
                &self.work("bastion.toml").to_string_lossy(),
                "server",
            ],
        )?;
        self.wait_ready(self.idp.url("/health")).await?;

        step(&format!("Setting {EMAIL}'s password"));
        self.register(&register_url).await?;
        sign_in(&mut self.browser(), &self.idp)
            .await
            .wrap_err("the new account can't sign in")?;

        std::fs::write(self.work("ott.toml"), self.ott_config(&secret)?)?;
        step(&format!("Starting ott on {}", self.app.origin()));
        self.spawn(
            "ott",
            &["--config", &self.work("ott.toml").to_string_lossy()],
        )?;
        self.wait_ready(self.app.url("/healthz")).await
    }

    fn bastion_config(&self) -> Result<String> {
        let origin = self.idp.origin();
        config(serde_json::json!({
            "server": {
                "host": "127.0.0.1",
                "port": self.options.bastion_port,
                "origin": origin,
            },
            "database": { "path": self.work("bastion.db").to_string_lossy() },
            "webauthn": { "rp_name": "Bastion (e2e demo)", "rp_id": "localhost", "origin": origin },
            "oauth": { "issuer": origin },
            // Password accounts, and registration links that need no emailed code: demo settings.
            "registration": { "allow_insecure": true, "allow_password_accounts": true },
            "site": { "name": "Bastion (e2e demo)" },
        }))
    }

    fn ott_config(&self, client_secret: &str) -> Result<String> {
        config(serde_json::json!({
            // http://127.0.0.1 is not https.
            "oath": { "secure_cookies": false },
            "provider": {
                "client_id": CLIENT_ID,
                "client_secret": client_secret,
                "provider_name": "Bastion",
                "external_origin": self.app.origin(),
                // ott finds the endpoints and signing keys through Bastion's discovery document.
                "endpoints": { "issuer": self.idp.origin() },
            },
            "server": { "bind_addr": self.app.addr.to_string() },
            "sessions": { "key": session_key() },
        }))
    }

    /// Run a `bastion` subcommand against this stack's configuration.
    async fn bastion(&self, args: &[&str]) -> Result<String> {
        let output = Command::new(self.binary("bastion")?)
            .arg("--config")
            .arg(self.work("bastion.toml"))
            .args(args)
            .output()
            .await
            .wrap_err("running bastion")?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        ensure!(output.status.success(), "bastion {args:?} failed:\n{text}");
        Ok(text)
    }

    fn spawn(&mut self, name: &'static str, args: &[&str]) -> Result<()> {
        let log = self.work(&format!("{name}.log"));
        let file = File::create(&log)?;
        let child = Command::new(self.binary(name)?)
            .args(args)
            .stdout(Stdio::from(file.try_clone()?))
            .stderr(Stdio::from(file))
            .kill_on_drop(true)
            .spawn()
            .wrap_err_with(|| format!("starting {name}"))?;
        self.daemons.push(Daemon { name, child, log });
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

    /// Complete the registration the way its page does. (Open the URL by hand instead to see
    /// that flow in a browser.)
    async fn register(&self, url: &str) -> Result<()> {
        let mut browser = self.browser();
        let page = browser.get(url).await?;
        ensure!(
            page.response.status.is_success(),
            "registration page: {}",
            page.response.status
        );
        let csrf = form_value(page.response.body_as_str(), "csrf")
            .ok_or_else(|| eyre!("no csrf token on the registration page"))?;
        let token = url.rsplit('/').next().unwrap_or_default();

        let visit = browser
            .post_form(
                url,
                &[
                    ("email", EMAIL),
                    ("password", PASSWORD),
                    ("password-confirm", PASSWORD),
                    ("token", token),
                    ("via", "password"),
                    ("csrf", &csrf),
                ],
            )
            .await?;
        ensure!(
            visit.response.status.is_success(),
            "registration was refused: {}",
            visit.response.status
        );
        Ok(())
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
  Logs: {}

  Ctrl-C stops both.
",
            self.options.work_dir.display()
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
            tail(daemon.name, &daemon.log);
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

fn config(value: serde_json::Value) -> Result<String> {
    toml::to_string(&value).wrap_err("writing configuration")
}

/// A fresh cookie-signing key, in the encoding ott's config reads. otool owns the format, and
/// makes the key the same way when a config leaves it out.
fn session_key() -> String {
    otool::config::SessionsConfig::default().key.encode()
}

/// The rest of the first line of `text` that starts with `prefix`.
fn find_after(text: &str, prefix: &str) -> Option<String> {
    text.lines()
        .find_map(|line| line.strip_prefix(prefix))
        .map(|rest| rest.trim().to_owned())
}

fn tail(name: &str, log: &Path) {
    let Ok(text) = std::fs::read_to_string(log) else {
        return;
    };
    if text.trim().is_empty() {
        return;
    }
    let lines: Vec<&str> = text.lines().collect();
    eprintln!("\n--- last of {name}.log ---");
    for line in &lines[lines.len().saturating_sub(15)..] {
        eprintln!("{line}");
    }
}

pub(crate) fn step(message: &str) {
    println!("\x1b[1m==> {message}\x1b[0m");
}

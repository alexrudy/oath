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
    /// Overrides both servers' log filters, e.g. `debug` or `info,oath=trace`.
    pub(crate) log_filter: Option<String>,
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

        std::fs::write(self.work("bastion.toml"), BASTION_TOML)?;
        std::fs::write(self.work("ott.toml"), OTT_TOML)?;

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
        let config = self.work("bastion.toml").display().to_string();
        self.spawn(
            "bastion",
            &["--config", &config, "server"],
            self.bastion_env(),
        )?;
        self.wait_ready(self.idp.url("/health")).await?;

        step(&format!("Setting {EMAIL}'s password"));
        self.register(&register_url).await?;
        sign_in(&mut self.browser(), &self.idp)
            .await
            .wrap_err("the new account can't sign in")?;

        step(&format!("Starting ott on {}", self.app.origin()));
        let config = self.work("ott.toml").display().to_string();
        self.spawn("ott", &["--config", &config], self.ott_env(&secret))?;
        self.wait_ready(self.app.url("/healthz")).await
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
        env
    }

    /// What differs from `config/ott.toml` on this run, as `OTT_*` variables.
    fn ott_env(&self, client_secret: &str) -> Env {
        let mut env = vec![
            (
                "OTT_PROVIDER__CLIENT_SECRET".into(),
                client_secret.to_owned(),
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

    /// Run a `bastion` subcommand against this stack's configuration.
    async fn bastion(&self, args: &[&str]) -> Result<String> {
        let output = Command::new(self.binary("bastion")?)
            .arg("--config")
            .arg(self.work("bastion.toml"))
            .args(args)
            .envs(self.bastion_env())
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
    eprintln!("\n--- last of {name} ---");
    for line in &lines[lines.len().saturating_sub(15)..] {
        eprintln!("{line}");
    }
}

pub(crate) fn step(message: &str) {
    println!("\x1b[1m==> {message}\x1b[0m");
}

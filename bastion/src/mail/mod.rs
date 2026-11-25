use std::{fmt, sync::Arc, vec};

use minijinja::context;
use serde::{Deserialize, Serialize};

use crate::{
    auth::registration::RegistrationLinkInfo,
    config::{Config, MailConfig, SiteConfig},
    error::Error,
    templates::Render,
};

mod database;

pub(crate) use database::DatabaseMailer;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub subject: String,
    pub text: String,
    pub html: String,
    pub to: Vec<String>,
    pub from: String,
}

#[async_trait::async_trait]
pub trait Mailer {
    async fn send(&self, message: &Message) -> Result<(), Error>;
}

#[derive(Clone)]
pub struct MailManager {
    mailer: Arc<dyn Mailer + Send + Sync>,
    config: MailConfig,
    site: SiteConfig,
    templates: Arc<Render>,
}

impl fmt::Debug for MailManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MailManager")
    }
}

impl MailManager {
    pub fn new(
        mailer: Arc<dyn Mailer + Send + Sync>,
        config: &Config,
        templates: Arc<Render>,
    ) -> Self {
        Self {
            mailer,
            config: config.mail.clone(),
            site: config.site.clone(),
            templates,
        }
    }

    fn render(
        &self,
        name: &str,
        to: &str,
        subject: String,
        context: minijinja::Value,
    ) -> Result<Message, Error> {
        let text_tmpl = format!("mail/{name}.mail.txt");
        let text = self
            .templates
            .render(&text_tmpl, context.clone())
            .map_err(|error| {
                tracing::error!(template=%text_tmpl, "mail template error: {error}");
                Error::mail("mail template error (text)")
            })?;

        let html_tmpl = format!("mail/{name}.mail.html");
        let html = self
            .templates
            .render(&html_tmpl, context)
            .map_err(|error| {
                tracing::error!(template=%html_tmpl, "mail template error: {error}");
                Error::mail("mail template error (text)")
            })?;
        Ok(Message {
            subject,
            text,
            html,
            to: vec![to.to_owned()],
            from: self.config.from.clone(),
        })
    }

    pub async fn registration(
        &self,
        to: &str,
        link: &RegistrationLinkInfo,
        origin: &str,
    ) -> Result<(), Error> {
        let msg = self.render(
            "register",
            to,
            format!("Register your account for {}", self.site.name),
            context! {
                email => to,
                origin => origin,
                link => link
            },
        )?;
        self.mailer.send(&msg).await
    }

    pub async fn reset_password(
        &self,
        to: &str,
        link: &RegistrationLinkInfo,
        origin: &str,
    ) -> Result<(), Error> {
        let msg = self.render(
            "reset",
            to,
            format!("Reset your password for {}", self.site.name),
            context! {
                email => to,
                origin => origin,
                link => link,
                method => "password"
            },
        )?;
        self.mailer.send(&msg).await
    }

    pub async fn reset_passkey(
        &self,
        to: &str,
        link: &RegistrationLinkInfo,
        origin: &str,
    ) -> Result<(), Error> {
        let msg = self.render(
            "reset",
            to,
            format!("Reset your passkey for {}", self.site.name),
            context! {
                email => to,
                origin => origin,
                link => link,
                method => "passkey"
            },
        )?;
        self.mailer.send(&msg).await
    }
}

//! HTML template rendering using MiniJinja

use std::fmt;

use minijinja::Environment;
#[cfg(feature = "autoreload")]
use minijinja_autoreload::AutoReloader;
#[cfg(not(feature = "autoreload"))]
use rust_embed::Embed;
// Templates are read from disk instead, so the dependency is only named.
#[cfg(feature = "autoreload")]
use rust_embed as _;

use crate::{
    config::SiteConfig,
    error::{Error, Result},
};

/// The page templates, embedded in the binary.
#[cfg(not(feature = "autoreload"))]
#[derive(Debug, Embed)]
#[folder = "./src/templates"]
pub struct Templates;

#[cfg(not(feature = "autoreload"))]
fn embed_loader(name: &str) -> Result<Option<String>, minijinja::Error> {
    Templates::get(name)
        .map(|embedfile| {
            std::str::from_utf8(&embedfile.data)
                .map(|s| s.to_owned())
                .map_err(|_| {
                    minijinja::Error::new(
                        minijinja::ErrorKind::TemplateNotFound,
                        format!("Can't find {name}"),
                    )
                })
        })
        .transpose()
}

/// A typed view: a [`serde::Serialize`] payload bound to a template name.
///
/// Implementing this trait makes a struct the single source of truth for a
/// template's rendering context — the field set is checked by the compiler and
/// rendered via [`Render::view`], so a page can no longer silently drop a
/// variable (e.g. a CSRF token) the way ad-hoc `context!` calls could.
pub trait View: serde::Serialize {
    /// The template file this view renders.
    const TEMPLATE: &'static str;
}

/// Renders pages from the templates.
pub struct Render {
    #[cfg(feature = "autoreload")]
    reloader: AutoReloader,
    #[cfg(not(feature = "autoreload"))]
    env: Environment<'static>,
}

impl fmt::Debug for Render {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Render").finish()
    }
}

impl Render {
    /// A renderer whose templates see `site` and `version` as globals of those names.
    pub fn new(site: &SiteConfig, version: &'static str) -> Self {
        #[cfg(feature = "autoreload")]
        let reloader = {
            let site = site.clone();
            AutoReloader::new(move |notifier| {
                use minijinja::{Value, path_loader};

                let template_path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/templates");
                let mut env = Environment::new();
                env.set_loader(path_loader(template_path));
                env.add_global("site", Value::from_serialize(&site));
                env.add_global("version", version);
                notifier.watch_path(template_path, true);
                Ok(env)
            })
        };

        #[cfg(not(feature = "autoreload"))]
        let env = {
            use minijinja::Value;

            let mut env = Environment::new();

            env.set_loader(embed_loader);
            env.add_global("site", Value::from_serialize(&site));
            env.add_global("version", version);
            env
        };

        Self {
            #[cfg(feature = "autoreload")]
            reloader,
            #[cfg(not(feature = "autoreload"))]
            env,
        }
    }

    /// Render the template named `template_name` with `ctx`.
    pub fn render(&self, template_name: &str, ctx: minijinja::Value) -> Result<String> {
        #[cfg(not(feature = "autoreload"))]
        {
            self.env
                .get_template(template_name)
                .map_err(|e| Error::internal(format!("Template not found: {}", e)))?
                .render(ctx)
                .map_err(|e| Error::internal(format!("Template render error: {}", e)))
        }
        #[cfg(feature = "autoreload")]
        {
            let env = self.reloader.acquire_env().map_err(|e| {
                Error::internal(format!("Unable to acquire reloader environment: {}", e))
            })?;

            env.get_template(template_name)
                .map_err(|e| Error::internal(format!("Template not found: {}", e)))?
                .render(ctx)
                .map_err(|e| Error::internal(format!("Template render error: {}", e)))
        }
    }

    /// Render a typed [`View`] into an HTML response body.
    pub fn view<V: View>(&self, view: &V) -> Result<axum::response::Html<String>> {
        let html = self.render(V::TEMPLATE, minijinja::Value::from_serialize(view))?;
        Ok(axum::response::Html(html))
    }
}

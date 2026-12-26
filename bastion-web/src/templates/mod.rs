//! HTML template rendering, through [`web_templates`].
//!
//! The templates are embedded in the binary. In debug builds they are read from
//! disk for each page, so an edit shows on the next request.

use std::fmt;

use axum::response::Html;
use minijinja::Value;
use rust_embed::Embed;
use web_templates::Renderer;

use crate::{
    config::SiteConfig,
    error::{Error, Result},
};

/// The page templates, embedded in the binary.
#[derive(Debug, Embed)]
#[folder = "./src/templates"]
pub struct Templates;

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
    renderer: Renderer,
}

impl fmt::Debug for Render {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Render").finish()
    }
}

impl Render {
    /// A renderer whose templates see `site` and `version` as globals of those names.
    ///
    /// Fails if an embedded template does not compile.
    pub fn new(site: &SiteConfig, version: &'static str) -> Result<Self> {
        let site = Value::from_serialize(site);
        let renderer = Renderer::new::<Templates>()
            .and_then(|renderer| {
                renderer.configure(move |env| {
                    env.add_global("site", site.clone());
                    env.add_global("version", version);
                })
            })
            .map_err(template_error)?;
        Ok(Self { renderer })
    }

    /// Render the template named `template_name` with `ctx`.
    pub fn render(&self, template_name: &str, ctx: Value) -> Result<String> {
        self.renderer
            .render(template_name, ctx)
            .map_err(template_error)
    }

    /// Render a typed [`View`] into an HTML response body.
    pub fn view<V: View>(&self, view: &V) -> Result<Html<String>> {
        self.render(V::TEMPLATE, Value::from_serialize(view))
            .map(Html)
    }
}

fn template_error(error: web_templates::Error) -> Error {
    Error::internal(format!("Template error: {error}"))
}

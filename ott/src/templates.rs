//! Template rendering for the pages `ott` serves.
//!
//! Templates live in `templates/*.html.j2` and are embedded into the binary
//! through [`web_templates`], which strips the `.j2` extension, so that
//! `{% extends "base.html" %}` resolves by the friendly name.

use rust_embed::Embed;
use web_templates::Renderer;

/// All `templates/*` files embedded at compile time.
#[derive(Embed)]
#[folder = "templates/"]
pub struct Templates;

/// The renderer for the embedded templates. Fails if any of them does not compile.
pub fn renderer() -> Result<Renderer, web_templates::Error> {
    Renderer::new::<Templates>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use minijinja::context;

    #[test]
    fn home_renders_a_button_per_provider() {
        let renderer = renderer().unwrap();
        let body = renderer
            .render(
                "home.html",
                context! {
                    providers => vec![
                        context! {
                            name => "Google",
                            login_path => "/auth/login",
                            callback_uri => "http://127.0.0.1:3000/auth/callback",
                        },
                        context! {
                            name => "Okta",
                            login_path => "/auth/okta/login",
                            callback_uri => "http://127.0.0.1:3000/auth/okta/callback",
                        },
                    ],
                },
            )
            .unwrap()
            // HTML auto-escaping encodes `/` in values; browsers decode it.
            .replace("&#x2f;", "/");
        assert!(body.contains("Sign in with Google"));
        assert!(body.contains(r#"href="/auth/login""#));
        assert!(body.contains("Sign in with Okta"));
        assert!(body.contains(r#"href="/auth/okta/login""#));
        assert!(body.contains("http://127.0.0.1:3000/auth/okta/callback"));
    }

    #[test]
    fn profile_renders_user_card() {
        let renderer = renderer().unwrap();
        let body = renderer
            .render(
                "profile.html",
                context! {
                    user => context! {
                        provider => "google",
                        sub => "abc123",
                        email => "alice@example.com",
                        email_verified => true,
                        display_name => "Alice",
                        created_at => "2026-05-18T00:00:00Z",
                        last_login_at => "2026-05-18T00:00:00Z",
                    },
                    user_json => "{\"sub\":\"abc123\"}",
                },
            )
            .unwrap();
        assert!(body.contains("Signed in as Alice"));
        assert!(body.contains("google"));
        assert!(body.contains("alice@example.com"));
        assert!(body.contains("verified"));
        assert!(body.contains("Sign out"));
    }
}

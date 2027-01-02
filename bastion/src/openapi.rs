//! The OpenAPI document for Bastion's machine-readable endpoints, and a Swagger UI for it.
//!
//! The UI is at [`UI_PATH`] and the document at [`SPEC_PATH`]. Both are always served.
//! They need a signed-in session unless `[docs] require_login` is turned off.
//!
//! The document is collected from the routers as they are built, so it lists the routes
//! registered with `routes!`. What it says of each one (statuses, who may call) is
//! written on the handler, and has to be kept true by hand.

use axum::Router;
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
pub(crate) use bastion_web::openapi::AccessErrors;
use utoipa::openapi::path::Operation;
use utoipa::openapi::security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};
use utoipa_axum::router::OpenApiRouter;
use utoipa_swagger_ui::{Config, SwaggerUi};

use crate::auth::middleware::{AuthenticatedUser, COOKIE_NAME};
use crate::server::AppState;

/// Where the Swagger UI is served.
pub(crate) const UI_PATH: &str = "/docs";

/// Where the OpenAPI document is served.
pub(crate) const SPEC_PATH: &str = "/api/openapi.json";

const DESCRIPTION: &str = "\
The OAuth 2.0 and OpenID Connect endpoints, and the JSON API.

Errors are JSON, in the OAuth error shape.

A request which changes something and is authenticated by the session cookie must be \
sent as `application/json`, even with no body, which is what stops another site from \
making it. Swagger UI does not send that header for an operation with no body, so \
\"Try it out\" is refused for those. Call them with a local access token instead.";

/// Document metadata. Paths are collected from the routers, not listed here.
#[derive(Debug, OpenApi)]
#[openapi(
    info(title = "Bastion", description = DESCRIPTION),
    modifiers(&SecuritySchemes),
)]
struct ApiDoc;

struct SecuritySchemes;

impl Modify for SecuritySchemes {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let http = |scheme, description: &str| {
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(scheme)
                    .description(Some(description))
                    .build(),
            )
        };
        let components = openapi.components.get_or_insert_default();
        components.add_security_scheme(
            "session",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::with_description(
                COOKIE_NAME,
                "The cookie set by signing in. Your browser sends it by itself.",
            ))),
        );
        components.add_security_scheme(
            "access_token",
            http(
                HttpAuthScheme::Bearer,
                "An access token for a person, issued to an OAuth client they authorized.",
            ),
        );
        components.add_security_scheme(
            "local_token",
            http(
                HttpAuthScheme::Bearer,
                "The local access token (`bastion token`), for scripts on the server. \
                 With `bootstrap.require_local`, only accepted from the server's own machine.",
            ),
        );
        components.add_security_scheme(
            "api_token",
            http(
                HttpAuthScheme::Bearer,
                "An API token (`bastion_api_...`) which an administrator created for a script. \
                 Needs `[api_tokens] enabled`.",
            ),
        );
        components.add_security_scheme(
            "client_token",
            http(
                HttpAuthScheme::Bearer,
                "A client token (`bastion_client_...`), which is for a client's own service. \
                 Bastion accepts one only to revoke itself. Needs `[client_tokens] enabled`.",
            ),
        );
        components.add_security_scheme(
            "registrar",
            http(
                HttpAuthScheme::Bearer,
                "A registrar's credential (`bastion_reg_...`), or a short-lived JWT signed with a \
                 registrar key, with the namespace it acts in in a `Bastion-Namespace` header.",
            ),
        );
        components.add_security_scheme(
            "client_basic",
            http(HttpAuthScheme::Basic, "An OAuth client's id and secret."),
        );
    }
}

/// An empty router which collects the documented routes merged into it.
pub(crate) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::with_openapi(ApiDoc::openapi())
}

/// Describe a second path which reaches the same handler as `from`. A handler can only
/// be annotated with one path.
fn alias(
    openapi: &mut utoipa::openapi::OpenApi,
    from: &str,
    to: &str,
    operation: fn(&mut utoipa::openapi::PathItem) -> &mut Option<Operation>,
    operation_id: &str,
) {
    let paths = &mut openapi.paths.paths;
    let Some(mut found) = paths.get(from).cloned() else {
        return;
    };
    let Some(mut copy) = operation(&mut found).take() else {
        return;
    };
    copy.operation_id = Some(operation_id.to_owned());
    // Keep whatever else is already described at `to`.
    let item = paths.entry(to.to_owned()).or_insert_with(|| {
        let mut empty = found;
        empty.get = None;
        empty.put = None;
        empty.post = None;
        empty.delete = None;
        empty
    });
    *operation(item) = Some(copy);
}

/// Turn the documented routes into a router which also serves their description.
pub(crate) fn serve(documented: OpenApiRouter<AppState>, state: &AppState) -> Router<AppState> {
    let (router, mut openapi) = documented.split_for_parts();
    // Routed beside the originals; see the OAuth routers.
    alias(
        &mut openapi,
        "/api/clients",
        "/api/client/register",
        |item| &mut item.post,
        "register_client_alias",
    );
    alias(
        &mut openapi,
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
        |item| &mut item.get,
        "oauth_authorization_server",
    );

    let docs = Router::<AppState>::from(
        SwaggerUi::new(UI_PATH)
            .url(SPEC_PATH, openapi)
            // Don't send the document to the hosted validator at swagger.io.
            .config(Config::from(SPEC_PATH).validator_url("none")),
    );
    let docs = if state.config.docs.require_login {
        docs.route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_login,
        ))
    } else {
        docs
    };

    router.merge(docs)
}

/// Refuse a request without a session. [`crate::server::render_errors`] sends a browser
/// on to sign in, and answers a request under `/api` with JSON.
async fn require_login(_: AuthenticatedUser, request: Request, next: Next) -> Response {
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use axum_test::TestServer;
    use http::{Method, StatusCode, header};
    use serde_json::Value;

    use super::{SPEC_PATH, UI_PATH};
    use crate::testing::TestApp;

    const EMAIL: &str = "someone@example.com";
    const PASSWORD: &str = "pw-12345678";

    /// What the document describes. A route added to the API belongs here.
    const OPERATIONS: &[&str] = &[
        "DELETE /api/account/{account}/tailscale/{link}",
        "DELETE /api/account/{account}/tailscale/{link}/machines/{machine}",
        "DELETE /api/accounts/{id}",
        "DELETE /api/accounts/{id}/grants/{client}",
        "DELETE /api/api-tokens/current",
        "DELETE /api/api-tokens/{id}",
        "DELETE /api/client-tokens/current",
        "DELETE /api/clients/{client_id}/trusted-publishers/{publisher_id}",
        "DELETE /api/clients/{id}",
        "DELETE /api/clients/{id}/client-grants/{subject}",
        "DELETE /api/clients/{id}/publisher-ceiling",
        "DELETE /api/clients/{id}/service-secret",
        "DELETE /api/clients/{id}/tokens/{token}",
        "GET /.well-known/jwks.json",
        "GET /.well-known/oauth-authorization-server",
        "GET /.well-known/openid-configuration",
        "GET /api/account/authorizations",
        "GET /api/account/grants",
        "GET /api/account/passkeys",
        "GET /api/account/{account}/info",
        "GET /api/account/{account}/tailscale",
        "GET /api/accounts",
        "GET /api/accounts/{id}",
        "GET /api/accounts/{id}/grants",
        "GET /api/api-tokens",
        "GET /api/clients",
        "GET /api/clients/{client_id}/trusted-publishers/{publisher_id}",
        "GET /api/clients/{client_id}/trusted-publishers/{publisher_id}/activity",
        "GET /api/clients/{client}/accounts/{id}/grants",
        "GET /api/clients/{client}/grants",
        "GET /api/clients/{id}",
        "GET /api/clients/{id}/client-grants",
        "GET /api/clients/{id}/clients/{subject}/grants",
        "GET /api/clients/{id}/grants-schema",
        "GET /api/clients/{id}/publisher-ceiling",
        "GET /api/clients/{id}/tokens",
        "GET /api/clients/{id}/trusted-publishers",
        "GET /api/oauth/userinfo",
        "GET /api/registrar",
        "GET /api/registrars",
        "GET /api/registrars/{id}",
        "GET /api/trusted-publishers/{publisher_id}/activity",
        "GET /api/trusted-publishing/audience",
        "GET /healthz",
        "PATCH /api/clients/{id}",
        "POST /api/account/{account}/authorizations/revoke",
        "POST /api/account/{account}/tailscale",
        "POST /api/accounts",
        "POST /api/accounts/{id}/demote",
        "POST /api/accounts/{id}/disable",
        "POST /api/accounts/{id}/enable",
        "POST /api/accounts/{id}/promote",
        "POST /api/accounts/{id}/reset",
        "POST /api/api-tokens",
        "POST /api/auth/begin",
        "POST /api/auth/finish",
        "POST /api/auth/tailscale",
        "POST /api/client/register",
        "POST /api/clients",
        "POST /api/clients/{id}/audit",
        "POST /api/clients/{id}/secret",
        "POST /api/clients/{id}/service-secret",
        "POST /api/clients/{id}/tokens",
        "POST /api/clients/{id}/tokens/check",
        "POST /api/clients/{id}/trusted-publishers",
        "POST /api/logout",
        "POST /api/oauth/device_authorization",
        "POST /api/oauth/introspect",
        "POST /api/oauth/register",
        "POST /api/oauth/revoke",
        "POST /api/oauth/token",
        "POST /api/oauth/userinfo",
        "POST /api/register/begin",
        "POST /api/register/finish",
        "POST /api/register/{token}",
        "PUT /api/accounts/{id}/grants/{client}",
        "PUT /api/clients/{client_id}/trusted-publishers/{publisher_id}",
        "PUT /api/clients/{id}",
        "PUT /api/clients/{id}/client-grants/{subject}",
        "PUT /api/clients/{id}/grants-schema",
        "PUT /api/clients/{id}/publisher-ceiling",
    ];

    fn server(app: &TestApp) -> TestServer {
        TestServer::new(app.router.clone()).expect("test server")
    }

    /// The document of an application which serves it to anyone.
    async fn open() -> (TestServer, Value) {
        let app = TestApp::builder()
            .configure(|config| config.docs.require_login = false)
            .build()
            .await;
        let server = server(&app);
        let spec = server.get(SPEC_PATH).await.json();
        (server, spec)
    }

    /// Each operation of the document, as `(method, path, operation)`.
    fn operations(spec: &Value) -> Vec<(Method, &str, &Value)> {
        let paths = spec["paths"].as_object().expect("paths");
        paths
            .iter()
            .flat_map(|(path, item)| {
                let item = item.as_object().expect("path item");
                item.iter().map(move |(method, operation)| {
                    let method = method.to_uppercase().parse().expect("method");
                    (method, path.as_str(), operation)
                })
            })
            .collect()
    }

    #[tokio::test]
    async fn the_document_describes_the_api() {
        let (_, spec) = open().await;

        let mut described: Vec<String> = operations(&spec)
            .iter()
            .map(|(method, path, _)| format!("{method} {path}"))
            .collect();
        described.sort();
        assert_eq!(described, OPERATIONS);

        let mut ids: Vec<&str> = operations(&spec)
            .iter()
            // One handler serves both methods of UserInfo.
            .filter(|(method, path, _)| !(*path == "/api/oauth/userinfo" && *method == Method::GET))
            .map(|(_, _, operation)| operation["operationId"].as_str().expect("id"))
            .collect();
        let count = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), count, "operation ids are unique");
    }

    /// Every `$ref` names a schema which the document has.
    #[tokio::test]
    async fn the_document_has_every_schema_it_refers_to() {
        fn references<'a>(value: &'a Value, found: &mut Vec<&'a str>) {
            match value {
                Value::Object(object) => {
                    found.extend(object.get("$ref").and_then(Value::as_str));
                    object.values().for_each(|v| references(v, found));
                }
                Value::Array(array) => array.iter().for_each(|v| references(v, found)),
                _ => {}
            }
        }
        let (_, spec) = open().await;

        let mut found = Vec::new();
        references(&spec, &mut found);

        assert!(!found.is_empty());
        for reference in found {
            let pointer = reference.strip_prefix('#').expect("local reference");
            assert!(spec.pointer(pointer).is_some(), "{reference} is missing");
        }
    }

    /// An operation which the document says needs a credential does, and one which it
    /// says needs none does not ask for one.
    #[tokio::test]
    async fn the_documented_security_is_what_the_routes_ask_for() {
        let (server, spec) = open().await;
        // These two refuse what they are sent, not who sent it.
        let credential_in_the_body = ["/api/register/begin", "/api/register/finish"];

        for (method, path, operation) in operations(&spec) {
            let required = operation["security"].as_array().is_some_and(|any_of| {
                !any_of
                    .iter()
                    .any(|requirement| requirement.as_object().is_some_and(|r| r.is_empty()))
            });
            let concrete = path
                .replace("{account}", "@me")
                .replace("{id}", "00000000-0000-7000-8000-000000000001")
                .replace("{client_id}", "app")
                .replace("{publisher_id}", "00000000-0000-7000-8000-000000000001")
                .replace("{token}", "00000000-0000-7000-8000-000000000001");

            let mut request = server.method(method.clone(), &concrete);
            // These look for the client's credentials in the form too, so they need one which
            // can be read before they can say that it has none.
            if ["/api/oauth/revoke", "/api/oauth/introspect"].contains(&path) {
                request = request.form(&[("token", "unknown")]);
            }
            let status = request.await.status_code();

            assert_ne!(status, StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
            if required {
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
            } else if !credential_in_the_body.contains(&path) && path != "/api/oauth/token" {
                assert_ne!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
            }
        }
    }

    #[tokio::test]
    async fn the_docs_need_a_session_by_default() {
        let app = TestApp::spawn().await;
        let server = server(&app);

        for path in [format!("{UI_PATH}/"), format!("{UI_PATH}/swagger-ui.css")] {
            let page = server.get(&path).await;
            assert_eq!(page.status_code(), StatusCode::SEE_OTHER, "{path}");
            let location = page.header(header::LOCATION);
            let location = location.to_str().expect("ascii");
            assert!(location.starts_with("/login?return_to="), "{location}");
        }
        server
            .get(SPEC_PATH)
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn any_session_may_read_the_docs() {
        let app = TestApp::spawn().await;
        app.seed_account(EMAIL, PASSWORD, false).await;
        let cookie = app.login(EMAIL, PASSWORD).await;
        let server = server(&app);

        for path in [format!("{UI_PATH}/"), SPEC_PATH.to_owned()] {
            server
                .get(&path)
                .add_cookie(cookie.clone())
                .await
                .assert_status_ok();
        }
    }

    #[tokio::test]
    async fn the_login_requirement_can_be_turned_off() {
        let (server, _) = open().await;

        server.get(&format!("{UI_PATH}/")).await.assert_status_ok();
        server.get(SPEC_PATH).await.assert_status_ok();
    }
}

//! Dynamic client registration (RFC 7591): `POST /api/oauth/register`.
//!
//! A client registers itself, with no administrator, if the request passes the gate (see
//! [`super::gate`]). What it can register is limited: a public client that uses PKCE, with
//! redirect URIs which are matched exactly. Metadata which Bastion cannot honour is refused,
//! not ignored, so a client never believes it has something it does not.

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, Uri, header};
use jiff::Timestamp;
use oath_types::ScopeSet;
use oath_types::registration::{
    ClientRegistrationRequest, ClientRegistrationResponse, RegistrationErrorCode,
    RegistrationErrorResponse,
};
use rand::RngExt as _;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;

use super::gate::RegistrationGate;
use crate::error::Result;
use crate::models::{AuditAction, NewAuditEvent, OAuthClient, RegisteredVia};
use crate::scope::BastionScope as _;
use crate::server::AppState;

/// The grant types a dynamic client may use.
const GRANT_TYPES: [&str; 2] = ["authorization_code", "refresh_token"];

/// The most redirect URIs a client may register, and the longest of them.
const MAX_REDIRECT_URIS: usize = 10;
const MAX_URI_LEN: usize = 2048;

/// The longest name a client may give itself.
const MAX_NAME_LEN: usize = 100;

/// Schemes which are never a place to send a person back to.
const REFUSED_SCHEMES: [&str; 8] = [
    "javascript",
    "data",
    "file",
    "vbscript",
    "about",
    "blob",
    "ftp",
    "ws",
];

type Refusal = Box<RegistrationErrorResponse>;

fn metadata(description: impl Into<String>) -> Refusal {
    Box::new(RegistrationErrorResponse::new(
        RegistrationErrorCode::InvalidClientMetadata,
        description,
    ))
}

fn redirect(description: impl Into<String>) -> Refusal {
    Box::new(RegistrationErrorResponse::new(
        RegistrationErrorCode::InvalidRedirectUri,
        description,
    ))
}

/// A request that has passed every rule: what to store, and what to say was stored.
#[derive(Debug)]
struct Accepted {
    name: String,
    redirect_uris: Vec<String>,
    scope: Option<ScopeSet>,
    grant_types: Vec<String>,
}

/// Check a redirect URI of a client that names itself.
pub(crate) fn check_redirect_uri(uri: &str) -> std::result::Result<Uri, Refusal> {
    if uri.len() > MAX_URI_LEN {
        return Err(redirect("a redirect URI is too long"));
    }
    if uri.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(redirect(
            "a redirect URI may not hold spaces or control characters",
        ));
    }
    if uri.contains('#') {
        return Err(redirect("a redirect URI may not have a fragment"));
    }
    let parsed: Uri = uri
        .parse()
        .map_err(|_| redirect(format!("{uri:?} is not a URI")))?;
    let scheme = parsed
        .scheme_str()
        .ok_or_else(|| redirect(format!("{uri:?} has no scheme")))?
        .to_ascii_lowercase();

    match scheme.as_str() {
        "https" => {
            if parsed.host().is_none() {
                return Err(redirect("an https redirect URI needs a host"));
            }
        }
        // RFC 8252 §7.3: a native client listens on a loopback address, on any port.
        "http" => {
            if !matches!(parsed.host(), Some("127.0.0.1" | "[::1]")) {
                return Err(redirect(
                    "an http redirect URI must be 127.0.0.1 or [::1]: anything else needs https",
                ));
            }
        }
        scheme if REFUSED_SCHEMES.contains(&scheme) => {
            return Err(redirect(format!("the scheme {scheme} is not allowed")));
        }
        // RFC 8252 §7.1: a private-use scheme, which the client's app handles.
        _ => {}
    }
    Ok(parsed)
}

/// Check what a client asked to register, and say what it gets.
fn validate(request: &ClientRegistrationRequest) -> std::result::Result<Accepted, Refusal> {
    if request.redirect_uris.is_empty() {
        return Err(redirect("at least one redirect URI is needed"));
    }
    if request.redirect_uris.len() > MAX_REDIRECT_URIS {
        return Err(redirect(format!(
            "at most {MAX_REDIRECT_URIS} redirect URIs may be registered"
        )));
    }
    let mut redirect_uris: Vec<String> = Vec::new();
    for uri in &request.redirect_uris {
        check_redirect_uri(uri)?;
        if !redirect_uris.contains(uri) {
            redirect_uris.push(uri.clone());
        }
    }

    if let Some(method) = &request.token_endpoint_auth_method
        && method != "none"
    {
        return Err(metadata(
            "token_endpoint_auth_method must be none: a client that registers itself is public and uses PKCE",
        ));
    }

    let grant_types = match &request.grant_types {
        None => vec!["authorization_code".to_string()],
        Some(grants) => {
            if let Some(grant) = grants.iter().find(|g| !GRANT_TYPES.contains(&g.as_str())) {
                return Err(metadata(format!("the grant type {grant} is not supported")));
            }
            if !grants.iter().any(|g| g == "authorization_code") {
                return Err(metadata("grant_types must include authorization_code"));
            }
            let mut unique: Vec<String> = Vec::new();
            for grant in grants {
                if !unique.contains(grant) {
                    unique.push(grant.clone());
                }
            }
            unique
        }
    };
    if let Some(types) = &request.response_types
        && types.iter().any(|t| t != "code")
    {
        return Err(metadata("response_types may only be code"));
    }

    for (present, name) in [
        (request.jwks.is_some(), "jwks"),
        (request.jwks_uri.is_some(), "jwks_uri"),
        (request.software_statement.is_some(), "software_statement"),
    ] {
        if present {
            return Err(metadata(format!("{name} is not supported")));
        }
    }

    let scope = match &request.scope {
        None => None,
        Some(scope) => {
            let scopes: ScopeSet = scope
                .parse()
                .map_err(|_| metadata("scope is not a list of scopes"))?;
            if scopes.iter().any(|scope| scope.is_reserved()) {
                return Err(metadata(
                    "scope names a scope that a client may not register for",
                ));
            }
            Some(scopes)
        }
    };

    let name = match request.client_name.as_deref().map(str::trim) {
        None | Some("") => "Unnamed client".to_string(),
        Some(name) if name.chars().count() > MAX_NAME_LEN => {
            return Err(metadata(format!(
                "client_name may be at most {MAX_NAME_LEN} characters"
            )));
        }
        Some(name) if name.chars().any(char::is_control) => {
            return Err(metadata("client_name may not hold control characters"));
        }
        Some(name) => name.to_string(),
    };

    Ok(Accepted {
        name,
        redirect_uris,
        scope,
        grant_types,
    })
}

/// A client id which nobody can guess and which is not a person's choice.
fn generate_client_id() -> String {
    let mut rng = UnwrapErr(SysRng);
    let bytes: [u8; 16] = rng.random();
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("dyn-{hex}")
}

fn refusal(status: StatusCode, body: &RegistrationErrorResponse) -> Response {
    (status, Json(body)).into_response()
}

/// Register a client (RFC 7591)
///
/// For a client which is allowed to register itself: see `oauth.registration` in the
/// configuration. It becomes a public client that uses PKCE. Its redirect URIs are matched
/// exactly, and its name is shown as unverified.
#[utoipa::path(
    post,
    path = "/oauth/register",
    tag = "clients",
    request_body = ClientRegistrationRequest,
    security((), ("local_token" = ["bastion:admin:clients"]), ("api_token" = ["bastion:admin:clients"])),
    responses(
        (status = 201, description = "Registered", body = ClientRegistrationResponse),
        (status = 400, description = "The metadata is not acceptable", body = RegistrationErrorResponse),
        (status = 403, description = "The request is from where registering is not allowed"),
        (status = 404, description = "Clients may not register themselves here"),
    ),
)]
#[tracing::instrument(skip_all)]
pub async fn register_oauth_client(
    State(state): State<AppState>,
    gate: RegistrationGate,
    body: std::result::Result<Json<ClientRegistrationRequest>, JsonRejection>,
) -> Result<Response> {
    let request = match body {
        Ok(Json(request)) => request,
        Err(rejection) => {
            return Ok(refusal(
                StatusCode::BAD_REQUEST,
                &metadata(rejection.body_text()),
            ));
        }
    };
    let accepted = match validate(&request) {
        Ok(accepted) => accepted,
        Err(body) => {
            tracing::info!(error = ?body.error, "Client registration refused");
            return Ok(refusal(StatusCode::BAD_REQUEST, &body));
        }
    };

    let mut domains: Vec<String> = Vec::new();
    for uri in &accepted.redirect_uris {
        if let Some(host) = uri
            .parse::<Uri>()
            .ok()
            .and_then(|u| u.host().map(str::to_string))
            && !domains.contains(&host)
        {
            domains.push(host);
        }
    }

    let now = Timestamp::now();
    let client = OAuthClient {
        client_id: generate_client_id(),
        domains,
        name: accepted.name.clone(),
        created_at: now,
        client_secret: None,
        service_scopes: ScopeSet::new(),
        resources: Vec::new(),
        capabilities: ScopeSet::new(),
        redirect_uris: accepted.redirect_uris.clone(),
        registered_via: RegisteredVia::Dynamic,
        namespace: String::new(),
        registrar: None,
        secret_set_at: None,
        service_secret: None,
        service_secret_set_at: None,
        disabled_at: None,
        publisher_ceiling: None,
        publisher_ceiling_by_registrar: false,
        disabled_reason: None,
    };
    if !state.db.clients().create(&client).await? {
        // 128 random bits do not collide: this is a fault, not a refusal.
        return Err(crate::error::Error::internal("a new client id was taken"));
    }
    tracing::info!(client_id = %client.client_id, via = gate.via(), "Client registered itself");

    let event = NewAuditEvent {
        actor_account: None,
        actor: gate.actor(),
        action: AuditAction::ClientRegister,
        target: format!("client {}", client.client_id),
        detail: Some(format!(
            "registered dynamically via {}: {:?}",
            gate.via(),
            client.name
        )),
    };
    if let Err(error) = state.db.audit().record(&event).await {
        tracing::error!(%error, "Failed to write the audit log");
    }

    let response = ClientRegistrationResponse {
        client_id: client.client_id,
        client_id_issued_at: Some(now.as_second()),
        metadata: ClientRegistrationRequest {
            redirect_uris: accepted.redirect_uris,
            token_endpoint_auth_method: Some("none".into()),
            grant_types: Some(accepted.grant_types),
            response_types: Some(vec!["code".into()]),
            client_name: Some(accepted.name),
            scope: accepted.scope.map(|scope| scope.to_string()),
            ..Default::default()
        },
    };
    let mut response = (StatusCode::CREATED, Json(response)).into_response();
    // RFC 7591 §3.2.1
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(uris: &[&str]) -> ClientRegistrationRequest {
        ClientRegistrationRequest {
            redirect_uris: uris.iter().map(ToString::to_string).collect(),
            ..Default::default()
        }
    }

    fn code(request: &ClientRegistrationRequest) -> Option<RegistrationErrorCode> {
        validate(request).err().map(|refusal| refusal.error)
    }

    #[test]
    fn good_redirect_uris_pass() {
        for uri in [
            "https://app.example.com/callback",
            "http://127.0.0.1:8080/cb",
            "http://[::1]/cb",
            "com.example.app://callback",
            "myapp://cb/path",
        ] {
            assert_eq!(code(&request(&[uri])), None, "{uri}");
        }
    }

    #[test]
    fn bad_redirect_uris_are_refused() {
        for uri in [
            "http://app.example.com/cb",
            "http://localhost/cb",
            "https://app.example.com/cb#frag",
            "javascript:alert(1)",
            "data:text/html,x",
            "file:///etc/passwd",
            "/relative",
            "https://a.example.com/a b",
            "",
        ] {
            assert_eq!(
                code(&request(&[uri])),
                Some(RegistrationErrorCode::InvalidRedirectUri),
                "{uri:?}"
            );
        }
        assert_eq!(
            code(&request(&[])),
            Some(RegistrationErrorCode::InvalidRedirectUri)
        );
    }

    #[test]
    fn metadata_which_cannot_be_honoured_is_refused() {
        let base = request(&["https://app.example.com/cb"]);
        let mut cases = Vec::new();
        for method in [
            "client_secret_basic",
            "client_secret_post",
            "private_key_jwt",
        ] {
            cases.push(ClientRegistrationRequest {
                token_endpoint_auth_method: Some(method.into()),
                ..base.clone()
            });
        }
        cases.push(ClientRegistrationRequest {
            grant_types: Some(vec!["client_credentials".into()]),
            ..base.clone()
        });
        cases.push(ClientRegistrationRequest {
            grant_types: Some(vec!["refresh_token".into()]),
            ..base.clone()
        });
        cases.push(ClientRegistrationRequest {
            response_types: Some(vec!["token".into()]),
            ..base.clone()
        });
        cases.push(ClientRegistrationRequest {
            jwks: Some(serde_json::json!({"keys": []})),
            ..base.clone()
        });
        cases.push(ClientRegistrationRequest {
            jwks_uri: Some("https://a/jwks".into()),
            ..base.clone()
        });
        cases.push(ClientRegistrationRequest {
            software_statement: Some("x.y.z".into()),
            ..base.clone()
        });
        cases.push(ClientRegistrationRequest {
            scope: Some("bastion:admin:clients".into()),
            ..base.clone()
        });
        for case in cases {
            assert_eq!(
                code(&case),
                Some(RegistrationErrorCode::InvalidClientMetadata),
                "{case:?}"
            );
        }
    }

    #[test]
    fn defaults_are_a_public_authorization_code_client() {
        let accepted = validate(&request(&["https://app.example.com/cb"])).unwrap();
        assert_eq!(accepted.grant_types, ["authorization_code"]);
        assert_eq!(accepted.name, "Unnamed client");
        assert!(accepted.scope.is_none());
    }

    #[test]
    fn a_name_is_bounded() {
        let long = ClientRegistrationRequest {
            client_name: Some("x".repeat(MAX_NAME_LEN + 1)),
            ..request(&["https://app.example.com/cb"])
        };
        assert!(code(&long).is_some());
    }

    #[test]
    fn client_ids_are_not_repeated() {
        assert_ne!(generate_client_id(), generate_client_id());
    }
}

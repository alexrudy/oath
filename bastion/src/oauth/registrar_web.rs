//! Administrator pages for registrars: set one up, read what it holds, add and revoke its
//! credentials, revoke it, and enable a client it left disabled. See `reference/REGISTRARS.md`.

use std::borrow::Cow;
use std::time::Duration;

use axum::Form;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use http::StatusCode;
use jiff::Timestamp;
use oath_types::ScopeSet;
use serde::Deserialize;
use uuid::Uuid;

use crate::auth::middleware::AdminUser;
use crate::auth::registrar::{self, NewRegistrar};
use crate::ceilings::CeilingFiles;
use crate::csrf::CsrfToken;
use crate::error::{Error, Result};
use crate::models::{
    AuditAction, Ceiling, Grant, Namespaces, OAuthClient, Operation, Operations, Registrar,
    RegistrarId,
};
use crate::scope::BastionScope as _;
use crate::server::AppState;
use crate::views::clients::ClientSecretView;
use crate::views::registrars::{
    CeilingRow, CredentialRow, EditRegistrarView, FileCeilingRow, KeyRow, NamespaceCeilingView,
    RegisterRegistrarView, RegistrarClientRow, RegistrarFields, RegistrarSecretView,
    RegistrarSummary, RegistrarView, RegistrarsView, RevokeRegistrarView, StoredCeilingRow,
};

const DAY: Duration = Duration::from_hours(24);

/// A path names something that is not there. The pages are the administrator's, so a
/// plain refusal serves.
fn not_found(what: &str) -> Error {
    Error::invalid_request(what.to_owned())
}

fn summary(registrar: &Registrar, clients: usize, now: Timestamp) -> RegistrarSummary {
    let (status, status_detail) = if let Some(at) = registrar.revoked_at {
        ("revoked", Some(format!("revoked {at}")))
    } else if !registrar.is_active(now) {
        (
            "expired",
            registrar.expires_at.map(|at| format!("ended {at}")),
        )
    } else {
        (
            "active",
            registrar.expires_at.map(|at| format!("ends {at}")),
        )
    };
    RegistrarSummary {
        id: registrar.id.to_string(),
        name: registrar.name.clone(),
        namespaces: registrar.namespaces.to_string(),
        operations: registrar.operations.to_string(),
        status,
        status_detail,
        created_at: registrar.created_at.to_string(),
        clients,
    }
}

async fn find(state: &AppState, id: &str) -> Result<Registrar> {
    let missing = || not_found("no such registrar");
    let id: RegistrarId = id.parse().map_err(|_| missing())?;
    state.db.registrars().get(id).await?.ok_or_else(missing)
}

/// What puts `client` over `ceiling` today, if anything. A ceiling is checked when a
/// registrar writes, so a ceiling lowered since leaves clients above it.
fn over_ceiling(ceiling: &Ceiling, client: &OAuthClient) -> Option<String> {
    ceiling
        .check(&Grant {
            confidential: client.is_confidential(),
            service_scopes: &client.service_scopes,
            capabilities: &client.capabilities,
            resources: &client.resources,
            domains: &client.domains,
            redirect_uris: &client.redirect_uris,
        })
        .err()
}

/// The registrars page.
pub async fn registrars_page(State(state): State<AppState>, user: AdminUser) -> Result<Response> {
    let now = state.db.clock().now();
    let mut rows = Vec::new();
    for registrar in state.db.registrars().list().await? {
        let clients = state.db.registrars().clients_of(&registrar).await?.len();
        rows.push(summary(&registrar, clients, now));
    }
    Ok(state
        .templates
        .view(&RegistrarsView {
            registrars: rows,
            user: &user,
            page: "registrars",
        })?
        .into_response())
}

/// The empty form for a new registrar.
pub async fn new_registrar_page(
    State(state): State<AppState>,
    csrf: CsrfToken,
    user: AdminUser,
) -> Result<Response> {
    render_form(&state, &user, &csrf, RegistrarFields::default(), None)
}

fn render_form(
    state: &AppState,
    user: &AdminUser,
    csrf: &CsrfToken,
    fields: RegistrarFields,
    error: Option<Cow<'static, str>>,
) -> Result<Response> {
    let status = if error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    let html = state.templates.view(&RegisterRegistrarView {
        error,
        fields,
        file_namespaces: state.access.ceiling_files.namespaces(),
        files_only: false,
        csrf: csrf.generate(),
        user,
        page: "registrars",
    })?;
    Ok((status, html).into_response())
}

/// The new registrar form. Read from the raw body because `redirect_host` repeats.
struct NewRegistrarForm {
    fields: RegistrarFields,
    csrf: String,
}

impl NewRegistrarForm {
    fn parse(source: &[u8]) -> Self {
        let mut fields = RegistrarFields {
            confidential: false,
            credential_days: String::new(),
            ..RegistrarFields::default()
        };
        let mut csrf = String::new();
        for (key, value) in form_urlencoded::parse(source).into_owned() {
            // A checkbox sends `on` when checked and nothing when not.
            let checked = matches!(value.as_str(), "on" | "true");
            match key.as_str() {
                "name" => fields.name = value,
                "namespace" if !value.trim().is_empty() => {
                    fields.namespaces.push(value.trim().to_owned());
                }
                "rotate_secret" => fields.rotate_secret = checked,
                "publishers" => fields.publishers = checked,
                "delete" => fields.delete = checked,
                "service_scope" if !value.trim().is_empty() => {
                    fields.service_scopes.push(value.trim().to_owned());
                }
                "device" => fields.device = checked,
                "audit" => fields.audit = checked,
                "resource" if !value.trim().is_empty() => {
                    fields.resources.push(value.trim().to_owned());
                }
                "redirect_host" if !value.trim().is_empty() => {
                    fields.redirect_hosts.push(value.trim().to_owned());
                }
                "confidential" => fields.confidential = checked,
                "public" => fields.public = checked,
                "service_secret" => fields.service_secret = checked,
                "expires_in_days" => fields.expires_in_days = value,
                "credential_days" => fields.credential_days = value,
                "csrf" => csrf = value,
                _ => {}
            }
        }
        Self { fields, csrf }
    }

    fn days(value: &str, what: &str) -> Result<Option<Duration>> {
        let value = value.trim();
        if value.is_empty() {
            return Ok(None);
        }
        match value.parse::<u32>() {
            Ok(days) if days > 0 => Ok(Some(DAY * days)),
            _ => Err(Error::invalid_request(format!(
                "{what} must be a whole number of days"
            ))),
        }
    }

    fn operations(&self) -> Vec<Operation> {
        let fields = &self.fields;
        [
            (fields.rotate_secret, Operation::RotateSecret),
            (fields.publishers, Operation::Publishers),
            (fields.delete, Operation::Delete),
        ]
        .into_iter()
        .filter_map(|(on, operation)| on.then_some(operation))
        .collect()
    }

    fn ceiling(&self) -> Result<Ceiling> {
        let fields = &self.fields;
        let mut service_scopes = ScopeSet::default();
        for scope in &fields.service_scopes {
            service_scopes.push(
                scope
                    .parse()
                    .map_err(|error| Error::invalid_request(format!("Invalid scope: {error}")))?,
            );
        }
        let mut capabilities = ScopeSet::default();
        if fields.device {
            capabilities.push(oath_types::Scope::BASTION_DEVICE);
        }
        if fields.audit {
            capabilities.push(oath_types::Scope::BASTION_AUDIT_APPEND);
        }
        Ok(Ceiling {
            service_scopes,
            capabilities,
            resources: fields.resources.clone(),
            redirect_hosts: fields.redirect_hosts.clone(),
            confidential: fields.confidential,
            public: fields.public,
            service_secret: fields.service_secret,
        })
    }

    fn build(&self) -> Result<NewRegistrar> {
        let fields = &self.fields;
        // Each input is one name: the registrar takes a list, so a space or comma in one would
        // quietly make it two.
        if let Some(namespace) = fields
            .namespaces
            .iter()
            .find(|namespace| namespace.contains(|c: char| c.is_whitespace() || c == ','))
        {
            return Err(Error::invalid_request(format!(
                "Namespace {namespace:?} must be one name: add a row for each"
            )));
        }
        Ok(NewRegistrar {
            name: fields.name.clone(),
            namespaces: fields.namespaces.join(" "),
            operations: self.operations(),
            ceiling: self.ceiling()?,
            expires_in: Self::days(&fields.expires_in_days, "the registrar's life")?,
            credential_ttl: Self::days(&fields.credential_days, "the credential's life")?,
        })
    }
}

/// Make the registrar, and show its first credential once.
pub async fn new_registrar_form(
    State(state): State<AppState>,
    csrf: CsrfToken,
    user: AdminUser,
    body: Bytes,
) -> Result<Response> {
    let form = NewRegistrarForm::parse(&body);
    csrf.verify(&form.csrf)?;

    let new = match form.build() {
        Ok(new) => new,
        Err(error) => return render_form(&state, &user, &csrf, form.fields, Some(message(error))),
    };
    let (registrar, credential, secret) =
        match registrar::create(&state.db, &state.access.ceiling_files, new).await {
            Ok(made) => made,
            Err(error) => {
                return render_form(&state, &user, &csrf, form.fields, Some(message(error)));
            }
        };

    tracing::info!(account_id = %user.id(), registrar = %registrar.name, "Created registrar");
    state
        .audit(
            &user.caller(),
            AuditAction::RegistrarCreate,
            format!("registrar {}", registrar.name),
            Some(format!(
                "namespaces {}, operations {}",
                registrar.namespaces, registrar.operations
            )),
        )
        .await;
    show_credential(
        &state,
        &user,
        &registrar,
        &credential.name,
        credential.expires_at,
        secret.revealed(),
    )
}

/// The text of a refusal, for the form. What was wrong with the request is said, as on the client
/// form; anything else is reduced to a general description.
fn message(error: Error) -> Cow<'static, str> {
    error.public_description()
}

fn show_credential(
    state: &AppState,
    user: &AdminUser,
    registrar: &Registrar,
    name: &str,
    expires_at: Option<Timestamp>,
    secret: &str,
) -> Result<Response> {
    let namespaces = match &registrar.namespaces {
        Namespaces::Any => "*".to_owned(),
        only => only.to_string(),
    };
    let html = state.templates.view(&RegistrarSecretView {
        registrar_id: registrar.id.to_string(),
        registrar_name: registrar.name.clone(),
        namespaces,
        credential_name: name.to_owned(),
        expires: expires_at.map_or_else(|| "never".to_owned(), |at| format!("until {at}")),
        credential: secret,
        user,
        page: "registrars",
    })?;
    Ok(html.into_response())
}

fn list(scopes: &ScopeSet) -> String {
    scopes
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The kinds of client a ceiling allows, in words.
fn kinds(ceiling: &Ceiling) -> String {
    let kinds = match (ceiling.confidential, ceiling.public) {
        (true, true) => "confidential and public",
        (true, false) => "confidential",
        (false, true) => "public",
        (false, false) => "none",
    };
    if ceiling.service_secret {
        format!("{kinds}, with service secrets")
    } else {
        kinds.to_owned()
    }
}

fn ceiling_row(namespace: String, ceiling: &Ceiling) -> CeilingRow {
    CeilingRow {
        namespace,
        redirect_hosts: ceiling.redirect_hosts.join(" "),
        kinds: kinds(ceiling),
        service_scopes: list(&ceiling.service_scopes),
        capabilities: list(&ceiling.capabilities),
        resources: ceiling.resources.join(" "),
    }
}

/// Which of a registrar's namespaces take their ceilings from files. For one with `*`, which
/// of all namespaces do.
fn file_namespaces(files: &CeilingFiles, registrar: &Registrar) -> String {
    match &registrar.namespaces {
        Namespaces::Any => files.namespaces(),
        Namespaces::Only(names) => names
            .iter()
            .filter(|name| files.manages(name))
            .cloned()
            .collect::<Vec<_>>()
            .join(" "),
    }
}

/// A registrar's page.
pub async fn registrar_page(
    State(state): State<AppState>,
    csrf: CsrfToken,
    user: AdminUser,
    Path(id): Path<String>,
) -> Result<Response> {
    let registrar = find(&state, &id).await?;
    let now = state.db.clock().now();

    let files = &state.access.ceiling_files;
    let (keys, key_errors) = files.keys_of(&registrar.name);
    let mut clients = Vec::new();
    for client_id in state.db.registrars().clients_of(&registrar).await? {
        let Some(client) = state.db.clients().get(&client_id).await? else {
            continue;
        };
        clients.push(RegistrarClientRow {
            over_ceiling: over_ceiling(&files.client_ceiling(&client, &registrar, &keys), &client),
            disabled: client.disabled_at.is_some(),
            disabled_reason: client.disabled_reason.clone(),
            confidential: client.is_confidential(),
            has_secret: client.is_confidential() || client.service_secret.is_some(),
            name: client.name,
            client_id: client.client_id,
        });
    }

    let credentials = state
        .db
        .registrars()
        .credentials(registrar.id)
        .await?
        .into_iter()
        .map(|credential| {
            let active = credential.is_active(now);
            let status = if let Some(at) = credential.revoked_at {
                format!("revoked {at}")
            } else if !active {
                "expired".to_owned()
            } else {
                credential
                    .expires_at
                    .map_or_else(|| "active".to_owned(), |at| format!("active until {at}"))
            };
            CredentialRow {
                id: credential.id.to_string(),
                name: credential.name,
                status,
                active,
                last_used: credential.last_used_at.map(|at| at.to_string()),
            }
        })
        .collect();

    let ceiling = &registrar.ceiling;
    let (entries, errors) = files.entries_for(&registrar.namespaces);
    let file_ceilings = entries
        .into_iter()
        .map(|entry| FileCeilingRow {
            file: entry.file.display().to_string(),
            row: ceiling_row(entry.namespace, &entry.ceiling),
        })
        .collect();
    let namespace_ceilings = registrar
        .namespace_ceilings
        .iter()
        .map(|(namespace, ceiling)| StoredCeilingRow {
            from_files: files.manages(namespace),
            row: ceiling_row(namespace.clone(), ceiling),
        })
        .collect();
    let file_errors = errors.iter().map(ToString::to_string).collect();
    let keys = keys
        .into_iter()
        .map(|key| KeyRow {
            thumbprint: key.key.thumbprint().to_owned(),
            namespace: key.namespace,
            operations: key.operations.to_string(),
            file: key.file.display().to_string(),
        })
        .collect();
    let key_errors = key_errors.iter().map(ToString::to_string).collect();
    let html = state.templates.view(&RegistrarView {
        registrar: summary(&registrar, clients.len(), now),
        ceiling_service_scopes: list(&ceiling.service_scopes),
        ceiling_capabilities: list(&ceiling.capabilities),
        ceiling_resources: ceiling.resources.join(" "),
        ceiling_redirect_hosts: ceiling.redirect_hosts.join(" "),
        ceiling_kinds: kinds(ceiling),
        files_only: files.manages_all(&registrar.namespaces),
        file_namespaces: file_namespaces(files, &registrar),
        namespace_ceilings,
        file_ceilings,
        file_errors,
        keys,
        key_errors,
        credentials,
        clients,
        csrf: csrf.generate(),
        user: &user,
        page: "registrar",
    })?;
    Ok(html.into_response())
}

/// A ceiling as the fields of a form.
fn ceiling_fields(ceiling: &Ceiling) -> RegistrarFields {
    RegistrarFields {
        name: String::new(),
        namespaces: Vec::new(),
        rotate_secret: false,
        publishers: false,
        delete: false,
        service_scopes: ceiling
            .service_scopes
            .iter()
            .map(ToString::to_string)
            .collect(),
        device: ceiling
            .capabilities
            .iter()
            .any(|c| *c == oath_types::Scope::BASTION_DEVICE),
        audit: ceiling
            .capabilities
            .iter()
            .any(|c| *c == oath_types::Scope::BASTION_AUDIT_APPEND),
        resources: ceiling.resources.clone(),
        redirect_hosts: ceiling.redirect_hosts.clone(),
        confidential: ceiling.confidential,
        public: ceiling.public,
        service_secret: ceiling.service_secret,
        expires_in_days: String::new(),
        credential_days: String::new(),
    }
}

/// What a registrar holds now, as the edit form's fields.
fn fields_of(registrar: &Registrar) -> RegistrarFields {
    let operations = &registrar.operations;
    RegistrarFields {
        name: registrar.name.clone(),
        rotate_secret: operations.allows(Operation::RotateSecret),
        publishers: operations.allows(Operation::Publishers),
        delete: operations.allows(Operation::Delete),
        ..ceiling_fields(&registrar.ceiling)
    }
}

fn render_edit(
    state: &AppState,
    user: &AdminUser,
    csrf: &CsrfToken,
    registrar: &Registrar,
    fields: RegistrarFields,
    error: Option<Cow<'static, str>>,
) -> Result<Response> {
    let status = if error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    let html = state.templates.view(&EditRegistrarView {
        error,
        registrar: summary(registrar, 0, state.db.clock().now()),
        fields,
        file_namespaces: file_namespaces(&state.access.ceiling_files, registrar),
        files_only: state
            .access
            .ceiling_files
            .manages_all(&registrar.namespaces),
        csrf: csrf.generate(),
        user,
        page: "registrar",
    })?;
    Ok((status, html).into_response())
}

/// The form which edits a registrar's operations and ceiling.
pub async fn edit_registrar_page(
    State(state): State<AppState>,
    csrf: CsrfToken,
    user: AdminUser,
    Path(id): Path<String>,
) -> Result<Response> {
    let registrar = find(&state, &id).await?;
    render_edit(
        &state,
        &user,
        &csrf,
        &registrar,
        fields_of(&registrar),
        None,
    )
}

/// Replace the registrar's operations and base ceiling with what the form says. An administrator may
/// raise either: the ceiling is checked against what the registrar writes from now on, and
/// clients it already made are left as they are.
pub async fn edit_registrar_form(
    State(state): State<AppState>,
    csrf: CsrfToken,
    user: AdminUser,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response> {
    let form = NewRegistrarForm::parse(&body);
    csrf.verify(&form.csrf)?;
    let registrar = find(&state, &id).await?;

    let refused = |error: Error, mut fields: RegistrarFields| {
        fields.name = registrar.name.clone();
        render_edit(
            &state,
            &user,
            &csrf,
            &registrar,
            fields,
            Some(message(error)),
        )
    };
    // A form with no ceiling on it leaves the stored one as it is.
    let ceiling = if state
        .access
        .ceiling_files
        .manages_all(&registrar.namespaces)
    {
        registrar.ceiling.clone()
    } else {
        match form.ceiling().and_then(|ceiling| {
            // With namespace ceilings to add to it, the base need not allow any client.
            if registrar.namespace_ceilings.is_empty() {
                registrar::check_ceiling(&ceiling)?;
            } else {
                ceiling.validate().map_err(Error::invalid_request)?;
            }
            Ok(ceiling)
        }) {
            Ok(ceiling) => ceiling,
            Err(error) => return refused(error, form.fields),
        }
    };
    let operations = Operations::new(form.operations());

    if !state
        .db
        .registrars()
        .set_policy(
            registrar.id,
            &operations,
            &ceiling,
            &registrar.namespace_ceilings,
        )
        .await?
    {
        return Err(not_found("no such registrar"));
    }
    tracing::info!(account_id = %user.id(), registrar = %registrar.name, "Edited registrar");
    state
        .audit(
            &user.caller(),
            AuditAction::RegistrarUpdate,
            format!("registrar {}", registrar.name),
            Some(format!(
                "operations {} -> {}; ceiling {} -> {}",
                registrar.operations,
                operations,
                describe(&registrar.ceiling),
                describe(&ceiling),
            )),
        )
        .await;
    Ok(Redirect::to(&format!("/registrars/{}", registrar.id)).into_response())
}

fn render_ceiling(
    state: &AppState,
    user: &AdminUser,
    csrf: &CsrfToken,
    registrar: &Registrar,
    // The namespace, and whether the form is adding it.
    (namespace, new): (String, bool),
    fields: RegistrarFields,
    error: Option<Cow<'static, str>>,
) -> Result<Response> {
    let status = if error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    let html = state.templates.view(&NamespaceCeilingView {
        error,
        registrar: summary(registrar, 0, state.db.clock().now()),
        namespace,
        new,
        fields,
        csrf: csrf.generate(),
        user,
        page: "registrar",
    })?;
    Ok((status, html).into_response())
}

/// Why a namespace cannot have the ceiling the form asks for, if it cannot.
fn check_namespace_ceiling(
    state: &AppState,
    registrar: &Registrar,
    namespace: &str,
    ceiling: &Ceiling,
) -> Result<()> {
    if !registrar.namespaces.allows(namespace) {
        return Err(Error::invalid_request(format!(
            "{namespace:?} is not a namespace this registrar holds"
        )));
    }
    if state.access.ceiling_files.manages(namespace) {
        return Err(Error::invalid_request(format!(
            "the ceiling for {namespace} comes from files on this server"
        )));
    }
    if *ceiling == Ceiling::default() {
        return Err(Error::invalid_request("this ceiling adds nothing"));
    }
    ceiling.validate().map_err(Error::invalid_request)
}

/// Store the registrar's namespace ceilings, and say in the audit log what changed.
async fn set_namespace_ceiling(
    state: &AppState,
    user: &AdminUser,
    registrar: &Registrar,
    namespace: &str,
    ceiling: Option<Ceiling>,
) -> Result<Response> {
    let mut ceilings = registrar.namespace_ceilings.clone();
    let after = ceiling.as_ref().map_or_else(|| "none".to_owned(), describe);
    let before = match ceiling {
        Some(ceiling) => ceilings.insert(namespace.to_owned(), ceiling),
        None => ceilings.remove(namespace),
    };
    if !state
        .db
        .registrars()
        .set_policy(
            registrar.id,
            &registrar.operations,
            &registrar.ceiling,
            &ceilings,
        )
        .await?
    {
        return Err(not_found("no such registrar"));
    }
    tracing::info!(account_id = %user.id(), registrar = %registrar.name, %namespace, "Edited registrar");
    state
        .audit(
            &user.caller(),
            AuditAction::RegistrarUpdate,
            format!("registrar {}", registrar.name),
            Some(format!(
                "ceiling for {namespace} {} -> {after}",
                before.as_ref().map_or_else(|| "none".to_owned(), describe),
            )),
        )
        .await;
    Ok(Redirect::to(&format!("/registrars/{}", registrar.id)).into_response())
}

/// The form which adds a ceiling for a namespace.
pub async fn add_ceiling_page(
    State(state): State<AppState>,
    csrf: CsrfToken,
    user: AdminUser,
    Path(id): Path<String>,
) -> Result<Response> {
    let registrar = find(&state, &id).await?;
    render_ceiling(
        &state,
        &user,
        &csrf,
        &registrar,
        (String::new(), true),
        ceiling_fields(&Ceiling::default()),
        None,
    )
}

pub async fn add_ceiling_form(
    State(state): State<AppState>,
    csrf: CsrfToken,
    user: AdminUser,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response> {
    let form = NewRegistrarForm::parse(&body);
    csrf.verify(&form.csrf)?;
    let registrar = find(&state, &id).await?;
    // The parser keeps each `namespace` input, and this form has one.
    let namespace = form.fields.namespaces.join(" ");

    let checked = form.ceiling().and_then(|ceiling| {
        if registrar.namespace_ceilings.contains_key(&namespace) {
            return Err(Error::invalid_request(format!(
                "{namespace} has a ceiling already: edit that one"
            )));
        }
        check_namespace_ceiling(&state, &registrar, &namespace, &ceiling)?;
        Ok(ceiling)
    });
    match checked {
        Ok(ceiling) => {
            set_namespace_ceiling(&state, &user, &registrar, &namespace, Some(ceiling)).await
        }
        Err(error) => render_ceiling(
            &state,
            &user,
            &csrf,
            &registrar,
            (namespace, true),
            form.fields,
            Some(message(error)),
        ),
    }
}

/// The form which edits the ceiling for a namespace.
pub async fn edit_ceiling_page(
    State(state): State<AppState>,
    csrf: CsrfToken,
    user: AdminUser,
    Path((id, namespace)): Path<(String, String)>,
) -> Result<Response> {
    let registrar = find(&state, &id).await?;
    let Some(ceiling) = registrar.namespace_ceilings.get(&namespace) else {
        return Err(not_found("no ceiling for that namespace"));
    };
    let fields = ceiling_fields(ceiling);
    render_ceiling(
        &state,
        &user,
        &csrf,
        &registrar,
        (namespace, false),
        fields,
        None,
    )
}

pub async fn edit_ceiling_form(
    State(state): State<AppState>,
    csrf: CsrfToken,
    user: AdminUser,
    Path((id, namespace)): Path<(String, String)>,
    body: Bytes,
) -> Result<Response> {
    let form = NewRegistrarForm::parse(&body);
    csrf.verify(&form.csrf)?;
    let registrar = find(&state, &id).await?;
    if !registrar.namespace_ceilings.contains_key(&namespace) {
        return Err(not_found("no ceiling for that namespace"));
    }

    let checked = form.ceiling().and_then(|ceiling| {
        check_namespace_ceiling(&state, &registrar, &namespace, &ceiling)?;
        Ok(ceiling)
    });
    match checked {
        Ok(ceiling) => {
            set_namespace_ceiling(&state, &user, &registrar, &namespace, Some(ceiling)).await
        }
        Err(error) => render_ceiling(
            &state,
            &user,
            &csrf,
            &registrar,
            (namespace, false),
            form.fields,
            Some(message(error)),
        ),
    }
}

pub async fn remove_ceiling_form(
    State(state): State<AppState>,
    csrf: CsrfToken,
    user: AdminUser,
    Path((id, namespace)): Path<(String, String)>,
    Form(form): Form<ConfirmForm>,
) -> Result<Response> {
    csrf.verify(&form.csrf)?;
    let registrar = find(&state, &id).await?;
    if !registrar.namespace_ceilings.contains_key(&namespace) {
        return Err(not_found("no ceiling for that namespace"));
    }
    set_namespace_ceiling(&state, &user, &registrar, &namespace, None).await
}

/// A ceiling in a line, for the audit log.
fn describe(ceiling: &Ceiling) -> String {
    format!(
        "[hosts: {}; confidential: {}; public: {}; service secrets: {}; service scopes: {}; capabilities: {}; resources: {}]",
        ceiling.redirect_hosts.join(" "),
        ceiling.confidential,
        ceiling.public,
        ceiling.service_secret,
        list(&ceiling.service_scopes),
        list(&ceiling.capabilities),
        ceiling.resources.join(" "),
    )
}

/// A form which carries nothing but its CSRF token.
#[derive(Debug, Deserialize)]
pub struct ConfirmForm {
    csrf: String,
}

#[derive(Debug, Deserialize)]
pub struct CredentialForm {
    csrf: String,
    name: String,
    #[serde(default)]
    days: String,
}

/// Add a credential, and show it once.
pub async fn add_credential_form(
    State(state): State<AppState>,
    csrf: CsrfToken,
    user: AdminUser,
    Path(id): Path<String>,
    Form(form): Form<CredentialForm>,
) -> Result<Response> {
    csrf.verify(&form.csrf)?;
    let registrar = find(&state, &id).await?;
    if !registrar.is_active(state.db.clock().now()) {
        return Err(Error::invalid_request("the registrar has ended"));
    }
    let ttl = NewRegistrarForm::days(&form.days, "the credential's life")?
        .unwrap_or(registrar::DEFAULT_CREDENTIAL_TTL);
    let (credential, secret) =
        registrar::issue(&state.db, &registrar, &form.name, Some(ttl)).await?;

    state
        .audit(
            &user.caller(),
            AuditAction::CredentialCreate,
            format!("registrar {}", registrar.name),
            Some(format!("credential {}", credential.name)),
        )
        .await;
    show_credential(
        &state,
        &user,
        &registrar,
        &credential.name,
        credential.expires_at,
        secret.revealed(),
    )
}

/// Revoke one credential.
pub async fn revoke_credential_form(
    State(state): State<AppState>,
    csrf: CsrfToken,
    user: AdminUser,
    Path((id, credential)): Path<(String, String)>,
    Form(form): Form<ConfirmForm>,
) -> Result<Response> {
    csrf.verify(&form.csrf)?;
    let registrar = find(&state, &id).await?;
    let credential: Uuid = credential
        .parse()
        .map_err(|_| not_found("no such credential"))?;
    // Only a credential of this registrar: the path names both.
    let held = state.db.registrars().credentials(registrar.id).await?;
    let Some(held) = held.into_iter().find(|c| c.id == credential) else {
        return Err(not_found("no such credential"));
    };
    if state.db.registrars().revoke_credential(credential).await? {
        state
            .audit(
                &user.caller(),
                AuditAction::CredentialRevoke,
                format!("registrar {}", registrar.name),
                Some(format!("credential {}", held.name)),
            )
            .await;
    }
    Ok(Redirect::to(&format!("/registrars/{}", registrar.id)).into_response())
}

/// What revoking would do, and the form to do it.
pub async fn revoke_registrar_page(
    State(state): State<AppState>,
    csrf: CsrfToken,
    user: AdminUser,
    Path(id): Path<String>,
) -> Result<Response> {
    let registrar = find(&state, &id).await?;
    let now = state.db.clock().now();
    let clients = state
        .db
        .registrars()
        .revoke(registrar.id, "", true)
        .await?
        .map(|revoked| revoked.clients)
        .unwrap_or_default();
    let html = state.templates.view(&RevokeRegistrarView {
        registrar: summary(&registrar, clients.len(), now),
        clients,
        csrf: csrf.generate(),
        user: &user,
        page: "registrar",
    })?;
    Ok(html.into_response())
}

#[derive(Debug, Deserialize)]
pub struct RevokeForm {
    csrf: String,
    #[serde(default)]
    reason: String,
}

/// Revoke the registrar and disable its clients.
pub async fn revoke_registrar_form(
    State(state): State<AppState>,
    csrf: CsrfToken,
    user: AdminUser,
    Path(id): Path<String>,
    Form(form): Form<RevokeForm>,
) -> Result<Response> {
    csrf.verify(&form.csrf)?;
    let registrar = find(&state, &id).await?;
    let reason = match form.reason.trim() {
        "" => "registrar revoked",
        reason => reason,
    };
    if reason.chars().count() > 200 || reason.chars().any(char::is_control) {
        return Err(Error::invalid_request("a reason of up to 200 characters"));
    }

    let Some(revoked) = state
        .db
        .registrars()
        .revoke(registrar.id, reason, false)
        .await?
    else {
        return Err(not_found("no such registrar"));
    };
    for client_id in &revoked.clients {
        state.clients.forget_client(client_id).await;
    }
    tracing::info!(account_id = %user.id(), registrar = %registrar.name,
        clients = revoked.clients.len(), "Revoked registrar");
    state
        .audit(
            &user.caller(),
            AuditAction::RegistrarRevoke,
            format!("registrar {}", registrar.name),
            Some(format!(
                "{reason}; disabled {} client(s): {}",
                revoked.clients.len(),
                revoked.clients.join(", ")
            )),
        )
        .await;
    Ok(Redirect::to(&format!("/registrars/{}", registrar.id)).into_response())
}

#[derive(Debug, Deserialize)]
pub struct EnableForm {
    csrf: String,
    #[serde(default)]
    keep_secret: Option<String>,
    #[serde(default)]
    back: Option<String>,
}

/// Enable a disabled client. A new secret, if it needed one, is shown once.
pub async fn enable_client_form(
    State(state): State<AppState>,
    csrf: CsrfToken,
    user: AdminUser,
    Path(client_id): Path<String>,
    Form(form): Form<EnableForm>,
) -> Result<Response> {
    csrf.verify(&form.csrf)?;
    let keep_secret = form.keep_secret.is_some();
    let Some(secret) = state.clients.enable_client(&client_id, keep_secret).await? else {
        return Err(not_found("no such client"));
    };
    tracing::info!(account_id = %user.id(), %client_id, keep_secret, "Enabled client");
    state
        .audit(
            &user.caller(),
            AuditAction::ClientEnable,
            format!("client {client_id}"),
            Some(
                if keep_secret {
                    "kept its secret"
                } else {
                    "replaced its secret"
                }
                .to_owned(),
            ),
        )
        .await;

    if let Some(secret) = secret {
        let confidential = state
            .db
            .clients()
            .get(&client_id)
            .await?
            .is_some_and(|client| client.is_confidential());
        let html = state.templates.view(&ClientSecretView {
            client_id: &client_id,
            client_secret: secret.as_ref(),
            label: if confidential {
                "Client Secret"
            } else {
                "Service Secret"
            },
            heading: "Client Enabled",
            user: &user,
        })?;
        return Ok(html.into_response());
    }
    // Only a path on this site: `back` is a form value.
    let back = form
        .back
        .filter(|back| back.starts_with('/') && !back.starts_with("//"))
        .unwrap_or_else(|| "/clients".to_owned());
    Ok(Redirect::to(&back).into_response())
}

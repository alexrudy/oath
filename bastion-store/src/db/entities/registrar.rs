use uuid::Uuid;

/// A registrar: an authority over the clients of some namespaces. See
/// `reference/REGISTRARS.md`.
#[derive(Debug, toasty::Model)]
#[table = "registrars"]
pub struct RegistrarRow {
    #[key]
    pub id: Uuid,

    #[unique]
    pub name: String,

    /// Space-separated namespaces, or `*` for any.
    pub namespaces: String,

    /// The ceiling, as JSON.
    pub ceiling: String,

    /// Space-separated operations.
    pub operations: String,

    pub created_at: i64,

    pub expires_at: Option<i64>,

    pub revoked_at: Option<i64>,
}

/// A credential of a registrar. The credential itself is not stored, only its hash.
#[derive(Debug, toasty::Model)]
#[table = "registrar_credentials"]
pub struct RegistrarCredentialRow {
    #[key]
    pub id: Uuid,

    /// Not a Toasty relation: the row is kept as a record.
    #[index]
    pub registrar_id: Uuid,

    /// The administrator's label.
    pub name: String,

    /// SHA-256 of the whole credential, in hex.
    #[unique]
    pub hash: String,

    pub created_at: i64,

    pub expires_at: Option<i64>,

    pub last_used_at: Option<i64>,

    pub revoked_at: Option<i64>,
}

use toasty::Json;
use uuid::Uuid;

use crate::models::registration::RegistrationMode;

/// A one-time link that lets someone register or recover an account.
#[derive(Debug, toasty::Model)]
#[table = "registration_links"]
pub struct RegistrationLinkRow {
    #[key]
    pub token: Uuid,

    /// What the link does, and for whom. Read and written whole.
    #[column(type = text)]
    pub registration: Json<RegistrationMode>,

    pub used: bool,

    pub created_at: i64,

    #[index]
    pub expires_at: i64,
}

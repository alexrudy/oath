//! The client administration endpoints, held to `reference/API.md`.

pub mod audit;
pub mod clients;
pub mod registrar;

#[cfg(test)]
mod tests;

pub(crate) use bastion_publishing::oauth::api::publishers;
pub(crate) use bastion_web::oauth::api::common;

//! The client administration endpoints, held to `reference/API.md`.

pub mod ceiling;
pub mod clients;
mod common;
pub mod grants_schema;
mod policy;
pub mod publishers;
pub mod publishing;
pub mod registrar;

#[cfg(test)]
mod tests;

pub(crate) use ceiling::check_publisher_ceiling;

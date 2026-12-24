//! HTTP request handlers

pub(crate) use bastion_web::handlers::api;
pub mod router;
pub mod web;

pub use router::*;

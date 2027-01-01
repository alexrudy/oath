//! The JSON API of trusted publishing.

pub mod audience;
pub mod ceiling;
pub mod client_grants;
pub mod client_tokens;
pub mod grants_schema;
mod policy;
pub mod publishers;

use bastion_web::oauth::api::common;
pub use ceiling::check_publisher_ceiling;

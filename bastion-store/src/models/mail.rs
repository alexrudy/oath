//! An email to be sent.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
/// A rendered email.
pub struct Message {
    pub subject: String,
    pub text: String,
    pub html: String,
    pub to: Vec<String>,
    pub from: String,
}

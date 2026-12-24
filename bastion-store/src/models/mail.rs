//! An email to be sent.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
/// A rendered email.
pub struct Message {
    /// The subject line.
    pub subject: String,
    /// The plain text body.
    pub text: String,
    /// The HTML body.
    pub html: String,
    /// The recipients' addresses.
    pub to: Vec<String>,
    /// The sender's address.
    pub from: String,
}

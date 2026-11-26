//! Helpers for working with URIs.

use std::{borrow::Cow, fmt};

use http::Uri;

/// Represents an invalid URI error.
#[derive(Debug, Clone)]
pub struct InvalidUri {
    raw: Cow<'static, str>,
    field: Option<&'static str>,
}

impl InvalidUri {
    /// Creates a new `InvalidUri` error.
    pub fn new(raw: impl Into<Cow<'static, str>>) -> Self {
        Self {
            raw: raw.into(),
            field: None,
        }
    }

    /// Add a field name to the error as context.
    pub fn field(mut self, field: &'static str) -> Self {
        self.field = Some(field);
        self
    }
}

impl fmt::Display for InvalidUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid uri: {}", self.raw)?;
        if let Some(field) = self.field {
            write!(f, " (field: {})", field)?;
        }
        Ok(())
    }
}

impl std::error::Error for InvalidUri {}

/// Parses a URI, returning an error if it is invalid.
pub fn parse_uri(raw: &str, field: &'static str) -> Result<Uri, InvalidUri> {
    raw.parse::<Uri>()
        .map_err(|_| InvalidUri::new(raw.to_owned()).field(field))
}

/// Parses an optional URI, returning `None` if the value is `None`.
pub fn opt_uri(raw: &Option<String>, field: &'static str) -> Result<Option<Uri>, InvalidUri> {
    raw.as_deref().map(|s| parse_uri(s, field)).transpose()
}

/// Serializes a form URL-encoded string from an iterator of key-value pairs.
pub fn serialize_form<I, K, V>(iter: I) -> String
where
    I: Iterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    let mut ser = form_urlencoded::Serializer::new(String::new());
    ser.extend_pairs(iter).finish()
}

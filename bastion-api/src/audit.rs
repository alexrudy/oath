//! What a service tells Bastion's audit log: `POST /api/clients/{client}/audit`.
//!
//! See `bastion/reference/AUDIT.md`.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

/// The most entries in one request.
pub const MAX_AUDIT_ENTRIES: usize = 100;

/// The largest entry, in bytes of JSON.
pub const MAX_AUDIT_ENTRY_BYTES: usize = 8 * 1024;

/// The longest action, in bytes.
const MAX_ACTION: usize = 64;

/// Something which was done in a service, or refused.
///
/// Never put a secret in any field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AuditEntry {
    /// Names this entry. Sending it again records nothing more.
    pub id: Uuid,

    /// When it happened, by the service's clock.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub at: Timestamp,

    /// Who did it.
    pub actor: AuditActor,

    /// How they had authenticated to the service.
    pub via: AuditVia,

    /// What was done: lower-case words with dots between them, such as `host.promote`.
    pub action: String,

    /// What it was done to, in words which make sense after it is gone.
    ///
    /// [`PeopleClient::record_audit`](crate::client::PeopleClient::record_audit) writes this to
    /// the service's own log too, so name a person by their account id and not their email
    /// address.
    pub target: String,

    /// Anything more worth knowing about it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,

    /// The value before, if it was a change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<Object>))]
    pub before: Option<Value>,

    /// The value after, if it was a change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<Object>))]
    pub after: Option<Value>,
}

/// Who did what an [`AuditEntry`] records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum AuditActor {
    /// The `sub` which Bastion gave them: an account id, `client:<id>`, `token:<id>` or
    /// `workload:<issuer>:<id>`. Bastion looks up who it is.
    Subject(String),

    /// Words, for something which Bastion did not identify, such as a command run on the
    /// server.
    Name(String),
}

impl AuditActor {
    fn text(&self) -> &str {
        match self {
            Self::Subject(text) | Self::Name(text) => text,
        }
    }
}

/// How whoever acted had authenticated to the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum AuditVia {
    /// A browser session.
    Session,
    /// A bearer token.
    Bearer,
    /// A command on the server.
    Local,
    /// Nobody: the service did it by itself.
    System,
}

impl AuditVia {
    /// The name on the wire and in the log.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Bearer => "bearer",
            Self::Local => "local",
            Self::System => "system",
        }
    }
}

/// Why an [`AuditEntry`] can never be recorded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InvalidAuditEntry {
    /// The action does not have the form of one.
    #[error(
        "an action is lower-case words with dots between them, such as `host.promote`, of at \
         most {MAX_ACTION} bytes"
    )]
    Action,

    /// The field is empty.
    #[error("the {0} is empty")]
    Empty(&'static str),

    /// The entry is over [`MAX_AUDIT_ENTRY_BYTES`].
    #[error("an entry is at most {MAX_AUDIT_ENTRY_BYTES} bytes")]
    TooLarge,
}

impl AuditEntry {
    /// An entry with a new id, for something which happens now.
    pub fn new(
        actor: AuditActor,
        via: AuditVia,
        action: impl Into<String>,
        target: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::now_v7(),
            at: Timestamp::now(),
            actor,
            via,
            action: action.into(),
            target: target.into(),
            detail: None,
            before: None,
            after: None,
        }
    }

    /// Say more about it.
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// Say what changed. `None` is for what did not exist before, or does not after.
    pub fn with_change(mut self, before: Option<Value>, after: Option<Value>) -> Self {
        self.before = before;
        self.after = after;
        self
    }

    /// Whether Bastion would accept this entry. It makes the same check.
    pub fn check(&self) -> Result<(), InvalidAuditEntry> {
        let word = |word: &str| {
            word.starts_with(|c: char| c.is_ascii_lowercase())
                && word
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        };
        if self.action.len() > MAX_ACTION
            || !self.action.contains('.')
            || !self.action.split('.').all(word)
        {
            return Err(InvalidAuditEntry::Action);
        }
        if self.actor.text().trim().is_empty() {
            return Err(InvalidAuditEntry::Empty("actor"));
        }
        if self.target.trim().is_empty() {
            return Err(InvalidAuditEntry::Empty("target"));
        }
        // An entry always serializes: it has no maps but JSON's own.
        if serde_json::to_vec(self).map_or(true, |json| json.len() > MAX_AUDIT_ENTRY_BYTES) {
            return Err(InvalidAuditEntry::TooLarge);
        }
        Ok(())
    }
}

/// The body of `POST /api/clients/{client}/audit`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RecordAuditRequest {
    /// The entries, at most [`MAX_AUDIT_ENTRIES`].
    pub entries: Vec<AuditEntry>,
}

/// The answer to a [`RecordAuditRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RecordAuditResponse {
    /// What became of each entry, in the order they were sent.
    pub results: Vec<AuditResult>,
}

/// What became of one entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum AuditResult {
    /// It is in the log, from now or from when it was sent before.
    Recorded,
    /// It can never be recorded, so there is no use in sending it again.
    Refused {
        /// What is wrong with it.
        reason: String,
    },
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn entry() -> AuditEntry {
        AuditEntry::new(
            AuditActor::Subject("client:web-app".into()),
            AuditVia::Bearer,
            "host.promote",
            "web-1",
        )
    }

    #[test]
    fn the_json_is_as_documented() {
        let entry = AuditEntry {
            id: Uuid::nil(),
            at: "2027-01-01T12:00:00Z".parse().unwrap(),
            ..entry().with_change(None, Some(json!({ "version": 1 })))
        };
        let json = json!({
            "id": "00000000-0000-0000-0000-000000000000",
            "at": "2027-01-01T12:00:00Z",
            "actor": { "subject": "client:web-app" },
            "via": "bearer",
            "action": "host.promote",
            "target": "web-1",
            "after": { "version": 1 },
        });
        assert_eq!(serde_json::to_value(&entry).unwrap(), json);
        assert_eq!(serde_json::from_value::<AuditEntry>(json).unwrap(), entry);
        assert_eq!(
            serde_json::to_value(AuditVia::System).unwrap(),
            AuditVia::System.as_str()
        );
    }

    #[test]
    fn an_action_is_dotted_lower_case_words() {
        for action in ["host.promote", "a.b2.c_d"] {
            let entry = AuditEntry {
                action: action.into(),
                ..entry()
            };
            assert_eq!(entry.check(), Ok(()), "{action}");
        }
        let long = format!("host.{}", "a".repeat(MAX_ACTION));
        for action in [
            "",
            "host",
            "host.",
            ".host",
            "a..b",
            "Host.edit",
            "a.2b",
            "a. b",
            &long,
        ] {
            let entry = AuditEntry {
                action: action.into(),
                ..entry()
            };
            assert_eq!(entry.check(), Err(InvalidAuditEntry::Action), "{action}");
        }
    }

    #[test]
    fn what_is_empty_or_too_large_is_refused() {
        let mut blank = entry();
        blank.target = " ".into();
        assert_eq!(blank.check(), Err(InvalidAuditEntry::Empty("target")));
        let mut blank = entry();
        blank.actor = AuditActor::Name(String::new());
        assert_eq!(blank.check(), Err(InvalidAuditEntry::Empty("actor")));

        let large = entry().with_detail("x".repeat(MAX_AUDIT_ENTRY_BYTES));
        assert_eq!(large.check(), Err(InvalidAuditEntry::TooLarge));
    }
}

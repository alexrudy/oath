use thiserror::Error;

/// Why something is not a grant.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GrantError {
    /// The text is not `<pattern>=<actions>`.
    #[error("{0:?} is not `<pattern>=<actions>`")]
    Syntax(String),

    /// The schema has no such kind of thing.
    #[error("unknown kind {0:?}")]
    UnknownKind(String),

    /// The kind does not have that action. Roles which are not grantable (such as an
    /// administrator) are simply not listed, so they land here.
    #[error("{kind:?} has no action {action:?}")]
    UnknownAction {
        /// The kind.
        kind: String,
        /// The action which it does not have.
        action: String,
    },

    /// The text is not a pattern of that kind.
    #[error("{pattern:?} is not a {kind} pattern")]
    InvalidPattern {
        /// The kind.
        kind: String,
        /// The text which was given.
        pattern: String,
    },

    /// A grant of no actions grants nothing, which is almost certainly a mistake.
    #[error("a grant must name at least one action")]
    Empty,
}

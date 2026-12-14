use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::pattern::PatternKind;

/// What one kind of thing is: how its names are matched, and what may be done to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct KindSchema {
    /// The matcher for the patterns of this kind.
    pub pattern: PatternKind,

    /// The actions, in the order they are written. Only these can be granted: a role which
    /// grants cannot confer (an administrator) is left out.
    pub actions: Vec<String>,
}

/// The kinds of thing a service has, and the actions on each.
///
/// A service describes itself once, and the same schema is used to check a grant wherever it is
/// made, stored or read. A grant which does not fit its schema is refused.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Schema {
    kinds: BTreeMap<String, KindSchema>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_kind: Option<String>,
    /// Names of roles a person's record may hold. A role is never part of a grant, and a
    /// workload never has one: this service alone says what a role allows.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    roles: BTreeSet<String>,
}

impl Schema {
    /// A schema with no kinds.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a kind, with its actions in the order they are written.
    pub fn kind<A: Into<String>>(
        mut self,
        name: impl Into<String>,
        pattern: PatternKind,
        actions: impl IntoIterator<Item = A>,
    ) -> Self {
        let actions = actions.into_iter().map(Into::into).collect();
        self.kinds
            .insert(name.into(), KindSchema { pattern, actions });
        self
    }

    /// The kind which a written grant means when it names none: `org/repo=read` is on
    /// repositories, while `host:name=deploy` names its kind. It needs no prefix, so a kind
    /// which is the only one never has one.
    pub fn default_kind(mut self, name: impl Into<String>) -> Self {
        self.default_kind = Some(name.into());
        self
    }

    /// Add a role which a person's record may hold, such as `admin`. A schema stores only the
    /// name: what a role allows is for the service to decide.
    pub fn role(mut self, name: impl Into<String>) -> Self {
        self.roles.insert(name.into());
        self
    }

    /// Whether `name` is one of the roles.
    pub fn has_role(&self, name: &str) -> bool {
        self.roles.contains(name)
    }

    /// The roles, in name order.
    pub fn roles(&self) -> impl Iterator<Item = &str> {
        self.roles.iter().map(String::as_str)
    }

    /// The kind called `name`.
    pub fn get(&self, name: &str) -> Option<&KindSchema> {
        self.kinds.get(name)
    }

    /// The kinds, by name.
    pub fn kinds(&self) -> impl Iterator<Item = (&str, &KindSchema)> {
        self.kinds.iter().map(|(name, kind)| (name.as_str(), kind))
    }

    /// The name of the default kind, if the schema has one.
    pub fn default_name(&self) -> Option<&str> {
        self.default_kind.as_deref()
    }
}

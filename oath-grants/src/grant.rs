use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::GrantError;
use crate::pattern::Pattern;
use crate::schema::Schema;

/// Some actions on the things of one kind which a pattern covers.
///
/// A grant is made against a [`Schema`], which is what makes the kind, the actions and the
/// pattern mean something. Written as `<pattern>=<actions>` for the schema's default kind, or
/// `<kind>:<pattern>=<actions>` for another: `acme/*=read,publish`, `host:*.example.com=deploy`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Grant {
    kind: String,
    pattern: Pattern,
    actions: BTreeSet<String>,
}

/// A grant as it is carried in a token: the shape of an RFC 9396 `authorization_details` entry,
/// with the kind as its `type` and the pattern as its `identifier`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Detail {
    /// The kind of thing.
    #[serde(rename = "type")]
    pub kind: String,

    /// The pattern, as text.
    pub identifier: String,

    /// The actions.
    pub actions: Vec<String>,
}

impl Grant {
    /// A grant of `actions` on the things of `kind` which `pattern` covers.
    ///
    /// Refuses a kind or an action which `schema` does not have, a pattern which is not one of the
    /// kind's, and an empty set of actions.
    pub fn new<A: Into<String>>(
        schema: &Schema,
        kind: &str,
        pattern: &str,
        actions: impl IntoIterator<Item = A>,
    ) -> Result<Self, GrantError> {
        let known = schema
            .get(kind)
            .ok_or_else(|| GrantError::UnknownKind(kind.to_owned()))?;
        let pattern = known
            .pattern
            .parse(pattern)
            .ok_or_else(|| GrantError::InvalidPattern {
                kind: kind.to_owned(),
                pattern: pattern.to_owned(),
            })?;

        let actions: BTreeSet<String> = actions.into_iter().map(Into::into).collect();
        if let Some(action) = actions.iter().find(|a| !known.actions.contains(*a)) {
            return Err(GrantError::UnknownAction {
                kind: kind.to_owned(),
                action: action.clone(),
            });
        }
        if actions.is_empty() {
            return Err(GrantError::Empty);
        }

        Ok(Grant {
            kind: kind.to_owned(),
            pattern,
            actions,
        })
    }

    /// Read a grant from its written form.
    pub fn parse(schema: &Schema, text: &str) -> Result<Self, GrantError> {
        let (target, actions) = text
            .rsplit_once('=')
            .ok_or_else(|| GrantError::Syntax(text.to_owned()))?;
        let target = target.trim();

        // Only a name which the schema has as a kind, and which is not the default, is a prefix:
        // anything else belongs to the pattern, which may itself have a `:`.
        let (kind, pattern) = target
            .split_once(':')
            .filter(|(kind, _)| schema.get(kind).is_some() && Some(*kind) != schema.default_name())
            .unwrap_or_else(|| (schema.default_name().unwrap_or(""), target));

        Grant::new(schema, kind, pattern, actions.split(',').map(str::trim))
    }

    /// Read a grant from its form in a token.
    pub fn from_detail(schema: &Schema, detail: &Detail) -> Result<Self, GrantError> {
        Grant::new(
            schema,
            &detail.kind,
            &detail.identifier,
            detail.actions.iter().map(String::as_str),
        )
    }

    /// The grant as it is carried in a token.
    pub fn to_detail(&self, schema: &Schema) -> Detail {
        Detail {
            kind: self.kind.clone(),
            identifier: self.pattern.to_string(),
            actions: self.ordered_actions(schema),
        }
    }

    /// The grant in its written form, with the actions in the order the schema lists them.
    pub fn to_text(&self, schema: &Schema) -> String {
        let prefix = if Some(self.kind.as_str()) == schema.default_name() {
            String::new()
        } else {
            format!("{}:", self.kind)
        };
        format!(
            "{prefix}{}={}",
            self.pattern,
            self.ordered_actions(schema).join(",")
        )
    }

    fn ordered_actions(&self, schema: &Schema) -> Vec<String> {
        // Held actions are all in the schema when the grant was made against it. If it is
        // written against another, those it does not know come last, in their own order.
        let order = schema
            .get(&self.kind)
            .map(|k| k.actions.as_slice())
            .unwrap_or(&[]);
        let rank = |action: &String| {
            order
                .iter()
                .position(|a| a == action)
                .unwrap_or(order.len())
        };
        let mut actions: Vec<_> = self.actions.iter().cloned().collect();
        actions.sort_by_key(|a| (rank(a), a.clone()));
        actions
    }

    /// The kind of thing the grant is on.
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// Which things of that kind it covers.
    pub fn pattern(&self) -> &Pattern {
        &self.pattern
    }

    /// What it allows.
    pub fn actions(&self) -> &BTreeSet<String> {
        &self.actions
    }

    /// Whether the grant gives `action` on the `kind` called `target`.
    pub fn allows(&self, kind: &str, target: &str, action: &str) -> bool {
        self.actions.contains(action) && self.covers(kind, target)
    }

    /// Whether the grant gives anything on the `kind` called `target`.
    pub fn covers(&self, kind: &str, target: &str) -> bool {
        self.kind == kind && self.pattern.matches(target)
    }
}

/// A set of grants: what a caller may do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Grants(Vec<Grant>);

impl Grants {
    /// No grants, which allows nothing.
    pub fn none() -> Self {
        Self::default()
    }

    /// Read grants from their written form.
    pub fn parse<'a>(
        schema: &Schema,
        texts: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, GrantError> {
        texts
            .into_iter()
            .map(|text| Grant::parse(schema, text))
            .collect::<Result<_, _>>()
            .map(Grants)
    }

    /// Read grants from their form in a token. One that is not valid refuses them all: a token
    /// which asks for something unknown is not given the rest.
    pub fn from_details(schema: &Schema, details: &[Detail]) -> Result<Self, GrantError> {
        details
            .iter()
            .map(|detail| Grant::from_detail(schema, detail))
            .collect::<Result<_, _>>()
            .map(Grants)
    }

    /// The grants as they are carried in a token.
    pub fn to_details(&self, schema: &Schema) -> Vec<Detail> {
        self.0.iter().map(|grant| grant.to_detail(schema)).collect()
    }

    /// The grants.
    pub fn iter(&self) -> impl Iterator<Item = &Grant> {
        self.0.iter()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether any grant gives `action` on the `kind` called `target`.
    pub fn allows(&self, kind: &str, target: &str, action: &str) -> bool {
        self.0.iter().any(|g| g.allows(kind, target, action))
    }

    /// Whether any grant gives anything on the `kind` called `target`.
    pub fn covers(&self, kind: &str, target: &str) -> bool {
        self.0.iter().any(|g| g.covers(kind, target))
    }

    /// What of `requested` these grants cover: the subset a caller holding these may ask a token
    /// to carry. An action on a pattern is kept only if the grants give it on everything the
    /// pattern covers, so asking for more than is held gets less, never more.
    pub fn narrow(&self, requested: &Grants) -> Grants {
        let mut narrowed = Vec::new();
        for want in &requested.0 {
            let actions: BTreeSet<String> = want
                .actions
                .iter()
                .filter(|action| {
                    self.0.iter().any(|held| {
                        held.kind == want.kind
                            && held.actions.contains(*action)
                            && held.pattern.covers(&want.pattern)
                    })
                })
                .cloned()
                .collect();
            if !actions.is_empty() {
                narrowed.push(Grant {
                    kind: want.kind.clone(),
                    pattern: want.pattern.clone(),
                    actions,
                });
            }
        }
        Grants(narrowed)
    }
}

impl FromIterator<Grant> for Grants {
    fn from_iter<I: IntoIterator<Item = Grant>>(grants: I) -> Self {
        Grants(grants.into_iter().collect())
    }
}

impl<'a> IntoIterator for &'a Grants {
    type Item = &'a Grant;
    type IntoIter = std::slice::Iter<'a, Grant>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PatternKind;

    /// Bintainer's: repositories and hosts, and `admin` is a role, so it is in neither.
    fn bintainer() -> Schema {
        Schema::new()
            .kind(
                "repository",
                PatternKind::Repository,
                ["read", "publish", "register", "manage"],
            )
            .kind("host", PatternKind::DnsHost, ["deploy"])
            .default_kind("repository")
    }

    /// Sysdmon's: one kind, with no prefix.
    fn sysdmon() -> Schema {
        Schema::new()
            .kind(
                "host",
                PatternKind::NamePrefix,
                ["read", "logs", "operate", "enable", "host"],
            )
            .default_kind("host")
    }

    #[test]
    fn a_grant_cannot_confer_a_role_or_nothing() {
        let schema = bintainer();
        assert_eq!(
            Grant::parse(&schema, "*=admin"),
            Err(GrantError::UnknownAction {
                kind: "repository".into(),
                action: "admin".into()
            })
        );
        assert_eq!(
            Grant::new(&schema, "repository", "*", Vec::<String>::new()),
            Err(GrantError::Empty)
        );
    }

    #[test]
    fn a_grant_only_has_its_kinds_actions() {
        let schema = bintainer();
        for bad in ["*=deploy", "a/*=read,deploy", "a/b=deploy"] {
            assert!(
                matches!(
                    Grant::parse(&schema, bad),
                    Err(GrantError::UnknownAction { .. })
                ),
                "{bad}"
            );
        }
        assert_eq!(
            Grant::parse(&schema, "host:stg=deploy,read"),
            Err(GrantError::UnknownAction {
                kind: "host".into(),
                action: "read".into()
            })
        );
    }

    #[test]
    fn a_host_grant_names_its_kind() {
        let schema = bintainer();
        let grant = Grant::parse(&schema, "host:*.Example.com=deploy").unwrap();
        assert_eq!(grant.to_text(&schema), "host:*.example.com=deploy");
        assert!(grant.allows("host", "stg.example.com", "deploy"));
        assert!(!grant.allows("host", "example.com", "deploy"));
        assert!(
            !grant.allows("repository", "stg/example.com", "deploy"),
            "nothing on any repository"
        );

        assert!(matches!(
            Grant::parse(&schema, "host:example-*.com=deploy"),
            Err(GrantError::InvalidPattern { .. })
        ));
        assert!(Grant::parse(&schema, "host:=deploy").is_err());
    }

    #[test]
    fn a_repository_grant_opens_no_host() {
        let grant = Grant::parse(&bintainer(), "*=read").unwrap();
        assert!(!grant.covers("host", "stg"));
        assert!(!grant.allows("host", "stg", "deploy"));
    }

    #[test]
    fn a_grant_parses_from_the_command_line_form() {
        let schema = bintainer();
        let grant = Grant::parse(&schema, "alexrudy/*=read, publish").unwrap();
        assert!(grant.allows("repository", "alexrudy/x", "publish"));
        assert!(!grant.allows("repository", "alexrudy/x", "manage"));
        assert!(!grant.allows("repository", "other/x", "read"));
        assert_eq!(grant.to_text(&schema), "alexrudy/*=read,publish");

        assert!(Grant::parse(&schema, "alexrudy/*").is_err());
        assert!(Grant::parse(&schema, "alexrudy/*=nope").is_err());
        assert_eq!(
            Grant::parse(&schema, "nokind:x=read"),
            Err(GrantError::InvalidPattern {
                kind: "repository".into(),
                pattern: "nokind:x".into()
            })
        );
    }

    #[test]
    fn a_schema_with_no_default_needs_the_kind() {
        let schema = Schema::new().kind("host", PatternKind::DnsHost, ["deploy"]);
        assert!(matches!(
            Grant::parse(&schema, "*=deploy"),
            Err(GrantError::UnknownKind(_))
        ));
        assert!(Grant::parse(&schema, "host:*=deploy").is_ok());
    }

    #[test]
    fn grants_are_written_in_the_schemas_order() {
        let schema = sysdmon();
        for (text, written) in [
            ("*=read", "*=read"),
            ("web-*=operate,read", "web-*=read,operate"),
            (" db-1 = logs , enable ", "db-1=logs,enable"),
            ("db-1=host,read", "db-1=read,host"),
        ] {
            assert_eq!(
                Grant::parse(&schema, text).unwrap().to_text(&schema),
                written
            );
        }
    }

    #[test]
    fn a_name_may_have_a_colon_where_there_is_no_other_kind() {
        let schema = sysdmon();
        let grant = Grant::parse(&schema, "host:x=read").unwrap();
        assert!(grant.allows("host", "host:x", "read"));
        assert_eq!(grant.to_text(&schema), "host:x=read");
    }

    #[test]
    fn malformed_grants_are_refused() {
        let schema = sysdmon();
        let parse = |text: &str| Grant::parse(&schema, text).unwrap_err();

        assert!(matches!(parse("db-1"), GrantError::Syntax(_)));
        assert!(matches!(parse("=read"), GrantError::InvalidPattern { .. }));
        assert!(matches!(parse("db-1="), GrantError::UnknownAction { .. }));
        assert!(matches!(
            parse("db-1=write"),
            GrantError::UnknownAction { .. }
        ));
        // As grants were once written, with a unit. Reading one as a host's would give more than
        // was meant.
        assert!(matches!(
            parse("db-1/nginx=read"),
            GrantError::InvalidPattern { .. }
        ));
        assert!(matches!(
            parse("*/*=read"),
            GrantError::InvalidPattern { .. }
        ));
    }

    #[test]
    fn a_grant_round_trips_through_its_token_form() {
        let schema = bintainer();
        let grants =
            Grants::parse(&schema, ["a/*=publish,read", "host:stg.example.com=deploy"]).unwrap();
        let json = serde_json::to_string(&grants.to_details(&schema)).unwrap();
        assert_eq!(
            json,
            r#"[{"type":"repository","identifier":"a/*","actions":["read","publish"]},{"type":"host","identifier":"stg.example.com","actions":["deploy"]}]"#
        );

        let details: Vec<Detail> = serde_json::from_str(&json).unwrap();
        assert_eq!(Grants::from_details(&schema, &details).unwrap(), grants);
    }

    #[test]
    fn a_token_which_asks_for_what_is_unknown_is_refused_whole() {
        let schema = bintainer();
        let json = r#"[{"type":"repository","identifier":"*","actions":["read","admin"]}]"#;
        let details: Vec<Detail> = serde_json::from_str(json).unwrap();
        assert!(Grants::from_details(&schema, &details).is_err());

        let json = r#"[{"type":"repository","identifier":"*","actions":["read"]},
                       {"type":"volume","identifier":"*","actions":["read"]}]"#;
        let details: Vec<Detail> = serde_json::from_str(json).unwrap();
        assert!(Grants::from_details(&schema, &details).is_err());
    }

    #[test]
    fn grants_allow_what_any_of_them_gives() {
        let grants = Grants::parse(&bintainer(), ["a/*=read", "a/app=publish"]).unwrap();
        assert!(grants.allows("repository", "a/app", "read"));
        assert!(grants.allows("repository", "a/app", "publish"));
        assert!(!grants.allows("repository", "a/other", "publish"));
        assert!(grants.covers("repository", "a/other"));
        assert!(!grants.covers("repository", "b/app"));
        assert!(!Grants::none().allows("repository", "a/app", "read"));
    }

    #[test]
    fn narrowing_keeps_only_what_is_held() {
        let schema = bintainer();
        let held = Grants::parse(
            &schema,
            ["a/*=read", "a/app=publish", "host:*.example.com=deploy"],
        )
        .unwrap();
        let narrow = |asked: &[&str]| {
            let asked = Grants::parse(&schema, asked.iter().copied()).unwrap();
            held.narrow(&asked).to_details(&schema)
        };
        let text = |asked: &[&str]| -> Vec<String> {
            let asked = Grants::parse(&schema, asked.iter().copied()).unwrap();
            held.narrow(&asked)
                .iter()
                .map(|g| g.to_text(&schema))
                .collect()
        };

        assert_eq!(text(&["a/app=read"]), ["a/app=read"]);
        assert_eq!(text(&["a/app=read,publish"]), ["a/app=read,publish"]);
        assert_eq!(text(&["a/other=read,publish"]), ["a/other=read"]);
        assert_eq!(
            text(&["a/*=publish"]),
            Vec::<String>::new(),
            "only one repo may publish"
        );
        assert_eq!(
            text(&["*=read"]),
            Vec::<String>::new(),
            "asked for more than is held"
        );
        assert_eq!(text(&["b/x=read"]), Vec::<String>::new());
        assert_eq!(
            text(&["host:stg.example.com=deploy"]),
            ["host:stg.example.com=deploy"]
        );
        assert_eq!(text(&["host:a.b.example.com=deploy"]), Vec::<String>::new());
        assert!(narrow(&[]).is_empty());
    }

    #[test]
    fn a_schema_round_trips_through_json() {
        let schema = bintainer();
        let json = serde_json::to_string(&schema).unwrap();
        assert_eq!(serde_json::from_str::<Schema>(&json).unwrap(), schema);
    }
}

use std::fmt;

use serde::{Deserialize, Serialize};

/// The audience of the token, either a single string or a list of strings.
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    /// A single audience string.
    One(String),

    /// A list of audience strings.
    Many(Vec<String>),
}

impl fmt::Display for Audience {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Audience::One(one) => write!(f, "{}", one),
            Audience::Many(many) => write!(f, "{}", many.join(" ")),
        }
    }
}

impl Audience {
    /// Whether `audience` is the audience, or one of them.
    pub fn contains(&self, audience: &str) -> bool {
        match self {
            Audience::One(one) => one == audience,
            Audience::Many(many) => many.iter().any(|one| one == audience),
        }
    }

    /// The audience made of `audiences`: a lone one is a string, as it is in most tokens, and
    /// more than one is a list. `None` if there are none.
    pub fn of(mut audiences: Vec<String>) -> Option<Self> {
        match audiences.len() {
            0 => None,
            1 => audiences.pop().map(Audience::One),
            _ => Some(Audience::Many(audiences)),
        }
    }

    /// Whether `audience` is the only audience.
    pub fn is_only(&self, audience: &str) -> bool {
        match self {
            Audience::One(one) => one == audience,
            Audience::Many(many) => matches!(many.as_slice(), [one] if one == audience),
        }
    }

    /// The audiences, in order.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        let (one, many) = match self {
            Audience::One(one) => (Some(one), &[][..]),
            Audience::Many(many) => (None, many.as_slice()),
        };
        one.into_iter().chain(many).map(String::as_str)
    }

    /// Converts the audience to a vector of strings.
    pub fn into_vec(self) -> Vec<String> {
        match self {
            Audience::One(s) => vec![s],
            Audience::Many(v) => v,
        }
    }
}

impl From<String> for Audience {
    fn from(s: String) -> Self {
        Audience::One(s)
    }
}

impl From<&'static str> for Audience {
    fn from(s: &str) -> Self {
        Audience::One(s.to_string())
    }
}

impl From<Vec<&'static str>> for Audience {
    fn from(v: Vec<&'static str>) -> Self {
        Audience::Many(v.into_iter().map(|s| s.to_string()).collect())
    }
}

impl From<Vec<String>> for Audience {
    fn from(v: Vec<String>) -> Self {
        Audience::Many(v)
    }
}

impl PartialEq for Audience {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Audience::One(s), Audience::One(o)) => s == o,
            (Audience::Many(v), Audience::Many(o)) => v == o,
            (Audience::One(s), Audience::Many(o)) if o.len() == 1 => o[0] == *s,
            (Audience::Many(s), Audience::One(o)) if s.len() == 1 => s[0] == *o,
            _ => false,
        }
    }
}

impl Eq for Audience {}

impl PartialEq<&str> for Audience {
    fn eq(&self, other: &&str) -> bool {
        match self {
            Audience::One(s) => s == other,
            Audience::Many(v) if v.len() == 1 => v[0] == *other,
            Audience::Many(_) => false,
        }
    }
}

impl Default for Audience {
    fn default() -> Self {
        Audience::One(String::new())
    }
}

/// OpenID Connect ID token claims
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct IdentityClaims {
    /// Subject (stable account identifier — the account UUID)
    pub sub: String,

    /// Audience (client_id)
    pub aud: Audience,

    /// Authorizing Party
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub azp: Option<String>,

    /// Time of end-user authentication (Unix timestamp), when known
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>,

    /// Value from the authentication request, echoed back to mitigate replay
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,

    /// End-user's email address (when the `email` scope was granted)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,

    /// Whether the email address has been verified
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,

    /// User's display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,

    /// Provider's notion of a shorter username (e.g., GitHub login).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,

    /// URL to a profile picture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
}

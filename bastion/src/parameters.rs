//! JWT parameters which are scalar-only, but for `aud`, which may also be a list.

use std::{collections::BTreeMap, fmt};

use jiff::Timestamp;
use oath_types::token::Audience;
use serde::{Deserialize, Serialize};

/// A scalar value that can be serialized as a JSON value.
#[derive(Debug, Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum ScalarValue {
    /// A string value.
    String(String),

    /// A numeric value.
    Number(serde_json::Number),

    /// A boolean value.
    Bool(bool),

    /// A null value.
    Null,
}

impl fmt::Display for ScalarValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScalarValue::String(s) => write!(f, "{}", s),
            ScalarValue::Number(n) => write!(f, "{}", n),
            ScalarValue::Bool(b) => write!(f, "{}", b),
            ScalarValue::Null => write!(f, "null"),
        }
    }
}

impl ScalarValue {
    /// Returns the value as a string, if it is a string value.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            ScalarValue::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_timestamp(&self) -> Option<Timestamp> {
        match self {
            ScalarValue::Number(n) => n.as_i64().and_then(|s| Timestamp::from_second(s).ok()),
            _ => None,
        }
    }
}

impl From<String> for ScalarValue {
    fn from(s: String) -> Self {
        ScalarValue::String(s)
    }
}

impl From<&str> for ScalarValue {
    fn from(s: &str) -> Self {
        ScalarValue::String(s.to_owned())
    }
}

impl From<bool> for ScalarValue {
    fn from(b: bool) -> Self {
        ScalarValue::Bool(b)
    }
}

impl From<ScalarValue> for serde_json::Value {
    fn from(value: ScalarValue) -> Self {
        match value {
            ScalarValue::String(s) => serde_json::Value::String(s),
            ScalarValue::Number(n) => serde_json::Value::Number(n),
            ScalarValue::Bool(b) => serde_json::Value::Bool(b),
            ScalarValue::Null => serde_json::Value::Null,
        }
    }
}

/// An error indicating a non-scalar value was encountered trying to construct a [`ScalarValue`].
#[derive(Debug, Clone, thiserror::Error)]
#[error("non-scalar value")]
pub struct NonScalarValue;

impl TryFrom<serde_json::Value> for ScalarValue {
    type Error = NonScalarValue;

    fn try_from(value: serde_json::Value) -> Result<Self, Self::Error> {
        match value {
            serde_json::Value::String(s) => Ok(ScalarValue::String(s)),
            serde_json::Value::Number(n) => Ok(ScalarValue::Number(n)),
            serde_json::Value::Bool(b) => Ok(ScalarValue::Bool(b)),
            serde_json::Value::Null => Ok(ScalarValue::Null),
            _ => Err(NonScalarValue),
        }
    }
}

/// The claim that may be a list (RFC 7519 section 4.1.3).
const AUDIENCE: &str = "aud";

/// A map of actual parameters for a token.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(
    try_from = "BTreeMap<String, serde_json::Value>",
    into = "BTreeMap<String, serde_json::Value>"
)]
pub struct Parameters {
    claims: BTreeMap<String, ScalarValue>,
    audience: Option<Audience>,
}

impl Parameters {
    /// Returns the value of the parameter with the given name, if it exists and is a scalar.
    /// An `aud` which is a list is not: see [`Parameters::audience`].
    pub fn get(&self, name: &str) -> Option<&ScalarValue> {
        self.claims.get(name)
    }

    /// The token's `aud`, if it names any.
    pub fn audience(&self) -> Option<&Audience> {
        self.audience.as_ref()
    }
}

/// A claim that is neither scalar nor an `aud` list.
#[derive(Debug, Clone, thiserror::Error)]
#[error("claim {0:?} has an unsupported value")]
pub struct UnsupportedClaim(String);

impl TryFrom<BTreeMap<String, serde_json::Value>> for Parameters {
    type Error = UnsupportedClaim;

    fn try_from(values: BTreeMap<String, serde_json::Value>) -> Result<Self, Self::Error> {
        let mut claims = BTreeMap::new();
        let mut audience = None;
        for (name, value) in values {
            if name == AUDIENCE && !value.is_null() {
                let parsed: Audience = serde_json::from_value(value.clone())
                    .map_err(|_| UnsupportedClaim(name.clone()))?;
                let is_list = matches!(parsed, Audience::Many(_));
                audience = Some(parsed);
                if is_list {
                    continue;
                }
            }
            let value = ScalarValue::try_from(value).map_err(|_| UnsupportedClaim(name.clone()))?;
            claims.insert(name, value);
        }
        Ok(Self { claims, audience })
    }
}

impl From<Parameters> for BTreeMap<String, serde_json::Value> {
    fn from(parameters: Parameters) -> Self {
        let mut values: Self = parameters
            .claims
            .into_iter()
            .map(|(name, value)| (name, value.into()))
            .collect();
        if let Some(Audience::Many(many)) = parameters.audience {
            values.insert(AUDIENCE.into(), many.into());
        }
        values
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn parameters(value: serde_json::Value) -> Result<Parameters, serde_json::Error> {
        serde_json::from_value(value)
    }

    #[test]
    fn parses_an_object_of_scalars() {
        let params = parameters(json!({
            "sub": "repo:me/repo",
            "exp": 1_700_000_000,
            "fork": false,
            "environment": null,
        }))
        .unwrap();

        assert_eq!(params.get("sub"), Some(&"repo:me/repo".into()));
        assert_eq!(params.get("fork"), Some(&ScalarValue::Bool(false)));
        assert_eq!(params.get("environment"), Some(&ScalarValue::Null));
        assert_eq!(params.get("missing"), None);
    }

    #[test]
    fn a_non_scalar_claim_is_refused() {
        assert!(parameters(json!({ "groups": ["a", "b"] })).is_err());
        assert!(parameters(json!({ "nested": { "a": 1 } })).is_err());
        assert!(parameters(json!(["not", "an", "object"])).is_err());
    }

    #[test]
    fn only_the_audience_may_be_a_list() {
        for aud in [json!("one"), json!(["one", "two"])] {
            let original = json!({ "aud": aud, "sub": "me" });
            let params = parameters(original.clone()).unwrap();
            assert!(params.audience().unwrap().contains("one"));
            assert_eq!(serde_json::to_value(&params).unwrap(), original);
        }

        // A single audience is still a claim like any other.
        let one = parameters(json!({ "aud": "one" })).unwrap();
        assert_eq!(one.get("aud"), Some(&"one".into()));
        let many = parameters(json!({ "aud": ["one"] })).unwrap();
        assert_eq!(many.get("aud"), None);

        assert!(
            parameters(json!({ "aud": null }))
                .unwrap()
                .audience()
                .is_none()
        );
        for bad in [json!(1), json!(["one", 2]), json!({ "a": 1 })] {
            assert!(parameters(json!({ "aud": bad })).is_err(), "{bad}");
        }
    }

    #[test]
    fn strings_stay_strings_and_numbers_stay_numbers() {
        let params = parameters(json!({ "string": "1", "number": 1 })).unwrap();

        assert_eq!(params.get("string").unwrap().as_str(), Some("1"));
        assert_eq!(params.get("number").unwrap().as_str(), None);
        assert_ne!(params.get("string"), params.get("number"));
    }

    #[test]
    fn scalars_display_as_their_json_text() {
        assert_eq!(ScalarValue::from("text").to_string(), "text");
        assert_eq!(ScalarValue::try_from(json!(42)).unwrap().to_string(), "42");
        assert_eq!(ScalarValue::from(true).to_string(), "true");
        assert_eq!(ScalarValue::Null.to_string(), "null");
    }

    #[test]
    fn only_strings_have_a_str_value() {
        assert_eq!(ScalarValue::from("a").as_str(), Some("a"));
        assert_eq!(ScalarValue::from(true).as_str(), None);
        assert_eq!(ScalarValue::Null.as_str(), None);
        assert_eq!(ScalarValue::try_from(json!(1)).unwrap().as_str(), None);
    }

    #[test]
    fn integers_are_timestamps_and_nothing_else_is() {
        let at = |value: serde_json::Value| ScalarValue::try_from(value).unwrap().as_timestamp();

        assert_eq!(at(json!(1_700_000_000)).unwrap().as_second(), 1_700_000_000);
        assert_eq!(at(json!(0)).unwrap().as_second(), 0);
        assert_eq!(at(json!(-1)).unwrap().as_second(), -1);

        assert_eq!(at(json!(1.5)), None, "fractional seconds are not accepted");
        assert_eq!(at(json!("1700000000")), None, "a string is not a time");
        assert_eq!(at(json!(true)), None);
        assert_eq!(at(json!(null)), None);
        assert_eq!(at(json!(i64::MAX)), None, "out of the representable range");
    }

    #[test]
    fn converts_to_and_from_json_values() {
        for value in [json!("s"), json!(7), json!(true), json!(null)] {
            let scalar = ScalarValue::try_from(value.clone()).unwrap();
            assert_eq!(serde_json::Value::from(scalar), value);
        }

        assert!(ScalarValue::try_from(json!([1])).is_err());
        assert!(ScalarValue::try_from(json!({ "a": 1 })).is_err());
        assert_eq!(NonScalarValue.to_string(), "non-scalar value");
    }

    #[test]
    fn builds_from_native_values() {
        assert_eq!(
            ScalarValue::from("a".to_string()),
            ScalarValue::String("a".into())
        );
        assert_eq!(ScalarValue::from("a"), ScalarValue::String("a".into()));
        assert_eq!(ScalarValue::from(false), ScalarValue::Bool(false));
    }

    #[test]
    fn parameters_round_trip_through_json() {
        let original = json!({ "a": "x", "b": 2, "c": true, "d": null });
        let params = parameters(original.clone()).unwrap();
        assert_eq!(serde_json::to_value(&params).unwrap(), original);
    }
}

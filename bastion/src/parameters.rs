//! The claims of a JWT, and the scalar values that rules about them are written in.

use std::{collections::BTreeMap, fmt};

use jiff::Timestamp;
use oath_types::token::Audience;
use serde::{Deserialize, Serialize};
use serde_json::Value;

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

/// The claims of a token, as it has them. A claim may be of any JSON shape: what a rule may
/// require of one is for whoever matches it to say.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Parameters(BTreeMap<String, Value>);

impl Parameters {
    /// The claim with the given name, if there is one.
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.0.get(name)
    }

    /// The claim with the given name, if it is a string.
    pub fn string(&self, name: &str) -> Option<&str> {
        self.get(name)?.as_str()
    }

    /// The claim with the given name, if it is a time: whole seconds since the Unix epoch.
    pub fn timestamp(&self, name: &str) -> Option<Timestamp> {
        Timestamp::from_second(self.get(name)?.as_i64()?).ok()
    }

    /// The `aud` claim, if there is one and it is a string or a list of strings.
    pub fn audience(&self) -> Option<Audience> {
        Audience::deserialize(self.get("aud")?).ok()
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
    fn parses_an_object_of_any_claims() {
        let original = json!({
            "sub": "repo:me/repo",
            "fork": false,
            "environment": null,
            "groups": ["a", "b"],
            "nested": { "a": 1 },
        });
        let params = parameters(original.clone()).unwrap();

        assert_eq!(params.string("sub"), Some("repo:me/repo"));
        assert_eq!(params.get("environment"), Some(&Value::Null));
        assert_eq!(params.get("groups"), Some(&json!(["a", "b"])));
        assert_eq!(params.get("missing"), None);
        assert_eq!(serde_json::to_value(&params).unwrap(), original);

        assert!(parameters(json!(["not", "an", "object"])).is_err());
    }

    #[test]
    fn an_audience_is_a_string_or_strings() {
        let audience = |aud: Value| parameters(json!({ "aud": aud })).unwrap().audience();

        assert!(audience(json!("one")).unwrap().contains("one"));
        assert!(audience(json!(["one", "two"])).unwrap().contains("two"));
        for bad in [json!(null), json!(1), json!(["one", 2]), json!({ "a": 1 })] {
            assert!(audience(bad.clone()).is_none(), "{bad}");
        }
    }

    #[test]
    fn strings_stay_strings_and_numbers_stay_numbers() {
        let params = parameters(json!({ "string": "1", "number": 1 })).unwrap();

        assert_eq!(params.string("string"), Some("1"));
        assert_eq!(params.string("number"), None);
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
        let at = |value: Value| parameters(json!({ "at": value })).unwrap().timestamp("at");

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
}

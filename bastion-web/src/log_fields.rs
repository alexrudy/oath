use std::fmt;

/// Write `name="value"` pairs for a log line, leaving out the empty ones. Writes `none` if
/// they are all empty, so that the line never has a bare `key=`.
pub(crate) fn write(f: &mut fmt::Formatter<'_>, fields: &[(&str, String)]) -> fmt::Result {
    let mut separator = "";
    for (name, value) in fields.iter().filter(|(_, value)| !value.is_empty()) {
        write!(f, "{separator}{name}=\"{value}\"")?;
        separator = " ";
    }
    if separator.is_empty() {
        f.write_str("none")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fmt;

    struct Fields(Vec<(&'static str, String)>);

    impl fmt::Display for Fields {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            super::write(f, &self.0)
        }
    }

    #[test]
    fn empty_fields_are_left_out() {
        let fields = Fields(vec![("a", String::new()), ("b", "1 2".into())]);
        assert_eq!(fields.to_string(), "b=\"1 2\"");
        assert_eq!(Fields(vec![("a", String::new())]).to_string(), "none");
    }
}

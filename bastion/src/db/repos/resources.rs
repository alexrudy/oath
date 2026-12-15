//! How a list of resources (RFC 8707) is stored in a grant's one text column.
//!
//! A resource is a URI with no space in it (see `oauth::resource::check_syntax`), so a space
//! can separate them. A grant for no resource stores `NULL`.

/// The column for `resources`.
pub(super) fn join(resources: &[String]) -> Option<String> {
    (!resources.is_empty()).then(|| resources.join(" "))
}

/// The resources in a column.
pub(super) fn split(column: Option<&str>) -> Vec<String> {
    column
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_column_holds_the_resources_in_order() {
        assert_eq!(join(&[]), None);
        assert!(split(None).is_empty());
        for resources in [
            vec!["https://a.example".to_owned()],
            vec![
                "https://b.example/x".to_owned(),
                "https://a.example".to_owned(),
            ],
        ] {
            assert_eq!(split(join(&resources).as_deref()), resources);
        }
    }
}

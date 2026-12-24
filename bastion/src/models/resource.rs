//! What a resource indicator (RFC 8707) may be. See `oauth::resource` for how one is used.

/// Whether `resource` is an absolute URI with no fragment (RFC 8707 section 2).
///
/// Only the shape is checked: whether anything lives there is not Bastion's to know.
pub fn check_syntax(resource: &str) -> Result<(), &'static str> {
    let Some((scheme, rest)) = resource.split_once(':') else {
        return Err("resource is not an absolute URI");
    };
    let mut scheme_chars = scheme.chars();
    let scheme_ok = scheme_chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && scheme_chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    if !scheme_ok || rest.is_empty() {
        return Err("resource is not an absolute URI");
    }
    if resource.contains('#') {
        return Err("resource must not have a fragment");
    }
    if resource
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("resource must not have spaces or control characters");
    }
    Ok(())
}

/// Check the resources an administrator lists for a client: each is well formed, and none is
/// listed twice.
pub fn check_list(resources: &[String]) -> Result<(), String> {
    for (index, resource) in resources.iter().enumerate() {
        check_syntax(resource).map_err(|problem| format!("{resource:?}: {problem}"))?;
        if resources[..index].contains(resource) {
            return Err(format!("{resource:?} is listed twice"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_has_no_repeats() {
        assert!(check_list(&["https://a.example".into(), "https://b.example".into()]).is_ok());
        assert!(check_list(&["https://a.example".into(), "https://a.example".into()]).is_err());
        assert!(check_list(&["nope".into()]).is_err());
    }
}

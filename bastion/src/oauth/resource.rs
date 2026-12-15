//! Resource indicators (RFC 8707).
//!
//! A client may say which resource server a token is for, with the `resource` parameter. The
//! token's `aud` is then that resource, and the token is no good anywhere else.
//!
//! * A resource is an absolute URI with no fragment.
//! * A request may name several resources, by repeating the parameter. The token's `aud` is
//!   then a list, and the token is good at each of them. A resource named twice counts once.
//!   Token exchange (RFC 8693) takes one `resource`, which names a client.
//! * A client may only ask for the resources an administrator listed for it.
//! * A client with a list must name at least one. Without a resource the `aud` is the client id, and a
//!   client that has resources of its own should not also hold tokens that say it is the
//!   audience. A client with no list has no resource to name, and its `aud` is its client id.
//!   The token exchange grant (RFC 8693) is not held to this: its `resource` names a client,
//!   not a resource server, and it never goes through [`permit`].
//!
//! A form with a repeated `resource` cannot be read into a struct (`serde_urlencoded` refuses
//! a repeated key), so [`read_form`] and [`read_query`] take the parameter out first.

use oath_types::token::OAuthErrorCode;
use serde::de::DeserializeOwned;

use crate::error::{Error, OAuthError, Result};
use crate::models::OAuthClient;

/// Read a form without its `resource` parameters, which are returned apart: there may be
/// any number of them.
pub fn read_form<T: DeserializeOwned>(
    form: &[u8],
) -> Result<(T, Vec<String>), serde_urlencoded::de::Error> {
    let mut resources = Vec::new();
    let mut rest = form_urlencoded::Serializer::new(String::new());
    for (key, value) in form_urlencoded::parse(form) {
        if key == "resource" {
            resources.push(value.into_owned());
        } else {
            rest.append_pair(&key, &value);
        }
    }
    let form = serde_urlencoded::from_str(&rest.finish())?;
    Ok((form, resources))
}

/// [`read_form`] for the query of a URI.
pub fn read_query<T: DeserializeOwned>(
    query: Option<&str>,
) -> Result<(T, Vec<String>), serde_urlencoded::de::Error> {
    read_form(query.unwrap_or_default().as_bytes())
}

/// The resources a request names, each as [`indicator`] allows. A resource named twice is
/// kept once, in the place it was first named.
pub fn many(resources: Vec<String>) -> Result<Vec<String>> {
    let mut named: Vec<String> = Vec::with_capacity(resources.len());
    for resource in resources {
        let resource = indicator(resource)?;
        if !named.contains(&resource) {
            named.push(resource);
        }
    }
    Ok(named)
}

/// The one resource a request names, if it names any. More than one is `invalid_target`.
///
/// This does not say the resource is well formed: the token exchange grant (RFC 8693) uses
/// `resource` for a client, which is not a URI.
pub fn single(resources: Vec<String>) -> Result<Option<String>> {
    let mut resources = resources.into_iter();
    let resource = resources.next();
    if resources.next().is_some() {
        return Err(invalid_target(
            "more than one resource: this grant is for a single resource",
        ));
    }
    Ok(resource)
}

/// A resource which must be an absolute URI with no fragment, or `invalid_target`.
pub fn indicator(resource: String) -> Result<String> {
    match check_syntax(&resource) {
        Ok(()) => Ok(resource),
        Err(problem) => Err(invalid_target(problem)),
    }
}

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

/// Refuse a resource the client may not ask for, and a request with none from a client that
/// has a list of resources: it must say which it wants.
pub fn permit(client: &OAuthClient, resources: &[String]) -> Result<()> {
    if let Some(resource) = resources
        .iter()
        .find(|resource| !client.may_request(resource))
    {
        tracing::warn!(
            client_id = %client.client_id,
            resource,
            "Client asked for a resource it is not registered for"
        );
        return Err(OAuthError::builder(OAuthErrorCode::InvalidTarget)
            .client_id(&client.client_id)
            .context("the client may not ask for this resource")
            .build()
            .into());
    }
    if resources.is_empty() && !client.resources.is_empty() {
        tracing::warn!(
            client_id = %client.client_id,
            "Client with registered resources asked for none"
        );
        return Err(OAuthError::builder(OAuthErrorCode::InvalidTarget)
            .client_id(&client.client_id)
            .context("the client must name the resources the token is for")
            .build()
            .into());
    }
    Ok(())
}

/// The resources a token is for, when a grant was given for `granted` and the token request
/// names `requested`. A request may repeat what was granted, and may name some if the grant
/// named none, but may not change them: it may name fewer than were granted, which narrows
/// the token, and none for all of them.
pub fn agree(
    client: &OAuthClient,
    granted: &[String],
    requested: &[String],
) -> Result<Vec<String>> {
    let resources = if granted.is_empty() {
        requested
    } else if requested.is_empty() {
        granted
    } else if requested.iter().all(|resource| granted.contains(resource)) {
        requested
    } else {
        return Err(OAuthError::builder(OAuthErrorCode::InvalidTarget)
            .client_id(&client.client_id)
            .context("the resource is not one that was authorized")
            .build()
            .into());
    };
    // The list may have changed since the grant was made.
    permit(client, resources)?;
    Ok(resources.to_vec())
}

fn invalid_target(context: &str) -> Error {
    OAuthError::builder(OAuthErrorCode::InvalidTarget)
        .context(context)
        .build()
        .into()
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Debug, Deserialize)]
    struct Form {
        scope: Option<String>,
    }

    fn client(resources: &[&str]) -> OAuthClient {
        let mut client = OAuthClient::new("app".into(), "app.example".into(), "App".into());
        client.resources = resources.iter().map(|r| r.to_string()).collect();
        client
    }

    #[test]
    fn a_form_may_repeat_the_resource() {
        let (form, resources): (Form, _) = read_form(
            b"scope=read&resource=https%3A%2F%2Fa.example&resource=https%3A%2F%2Fb.example",
        )
        .unwrap();
        assert_eq!(form.scope.as_deref(), Some("read"));
        assert_eq!(resources, ["https://a.example", "https://b.example"]);
    }

    #[test]
    fn a_request_may_name_several_resources() {
        assert_eq!(many(vec![]).unwrap(), Vec::<String>::new());
        assert_eq!(
            many(vec!["https://a.example".into(), "https://b.example".into()]).unwrap(),
            ["https://a.example", "https://b.example"]
        );
        // Naming one twice is naming it once.
        assert_eq!(
            many(vec![
                "https://b.example".into(),
                "https://a.example".into(),
                "https://b.example".into()
            ])
            .unwrap(),
            ["https://b.example", "https://a.example"]
        );
        assert!(many(vec!["https://a.example".into(), "nope".into()]).is_err());
    }

    #[test]
    fn a_grant_for_one_resource_takes_one() {
        assert_eq!(single(vec![]).unwrap(), None);
        assert_eq!(single(vec!["a".into()]).unwrap().as_deref(), Some("a"));
        let error = single(vec!["a".into(), "b".into()]).unwrap_err();
        assert_eq!(error.oauth_error_code(), OAuthErrorCode::InvalidTarget);
    }

    #[test]
    fn a_resource_is_an_absolute_uri_without_a_fragment() {
        for good in [
            "https://a.example",
            "https://a.example/api?x=1",
            "urn:example:thing",
        ] {
            assert_eq!(check_syntax(good), Ok(()), "{good}");
        }
        for bad in [
            "",
            "a.example",
            "/api",
            "https://a.example/#top",
            "https://a b",
            "1http://x",
            "https:",
        ] {
            assert!(check_syntax(bad).is_err(), "{bad:?}");
            assert!(many(vec![bad.into()]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_list_has_no_repeats() {
        assert!(check_list(&["https://a.example".into(), "https://b.example".into()]).is_ok());
        assert!(check_list(&["https://a.example".into(), "https://a.example".into()]).is_err());
        assert!(check_list(&["nope".into()]).is_err());
    }

    fn strings(resources: &[&str]) -> Vec<String> {
        resources.iter().map(|r| r.to_string()).collect()
    }

    #[test]
    fn a_client_asks_only_for_its_resources() {
        let client = client(&["https://a.example", "https://b.example"]);
        assert!(permit(&client, &strings(&["https://a.example"])).is_ok());
        assert!(
            permit(
                &client,
                &strings(&["https://a.example", "https://b.example"])
            )
            .is_ok()
        );
        // One it may not have spoils the request, among those it may.
        for asked in [
            &["https://c.example"][..],
            &["https://a.example", "https://c.example"][..],
        ] {
            let error = permit(&client, &strings(asked)).unwrap_err();
            assert_eq!(error.oauth_error_code(), OAuthErrorCode::InvalidTarget);
        }
    }

    #[test]
    fn a_client_with_resources_must_name_one() {
        let error = permit(&client(&["https://a.example"]), &[]).unwrap_err();
        assert_eq!(error.oauth_error_code(), OAuthErrorCode::InvalidTarget);
        assert!(permit(&client(&[]), &[]).is_ok());
    }

    #[test]
    fn a_token_request_may_not_widen_the_resources_of_a_grant() {
        let client = client(&[
            "https://a.example",
            "https://b.example",
            "https://c.example",
        ]);
        let agreed = |granted: &[&str], requested: &[&str]| {
            agree(&client, &strings(granted), &strings(requested))
        };
        let refused = |result: Result<Vec<String>>| {
            assert_eq!(
                result.unwrap_err().oauth_error_code(),
                OAuthErrorCode::InvalidTarget
            );
        };

        refused(agreed(&[], &[]));
        assert_eq!(
            agreed(&["https://a.example"], &[]).unwrap(),
            ["https://a.example"]
        );
        assert_eq!(
            agreed(&["https://a.example"], &["https://a.example"]).unwrap(),
            ["https://a.example"]
        );
        assert_eq!(
            agreed(&[], &["https://b.example"]).unwrap(),
            ["https://b.example"]
        );
        // All of them, or a part of them, but nothing more.
        let granted = ["https://a.example", "https://b.example"];
        assert_eq!(agreed(&granted, &[]).unwrap(), granted);
        assert_eq!(agreed(&granted, &granted).unwrap(), granted);
        assert_eq!(
            agreed(&granted, &["https://b.example"]).unwrap(),
            ["https://b.example"]
        );
        refused(agreed(&["https://a.example"], &["https://b.example"]));
        refused(agreed(
            &granted,
            &["https://a.example", "https://c.example"],
        ));

        // Taken off the list since the grant.
        let narrowed = self::client(&["https://a.example"]);
        refused(agree(&narrowed, &strings(&granted), &[]));
        assert_eq!(
            agree(
                &narrowed,
                &strings(&granted),
                &strings(&["https://a.example"])
            )
            .unwrap(),
            ["https://a.example"]
        );
    }
}

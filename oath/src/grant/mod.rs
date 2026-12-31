//! OAuth2 grants supported by [`crate::endpoint::TokenEndpoint`].
//!
//! Each grant has its own builder type that the endpoint accepts via
//! [`GrantRequest`]. Use [`Into::into`] (or the impls below) to
//! convert a grant builder into the enum variant the endpoint expects.
//!
//! - [`ClientCredentialsRequest`] — service-to-service.
//! - [`AuthorizationCodeRequest`] — pair with
//!   [`AuthorizationUrl`] and [`PendingAuthorization`] for the
//!   user-agent redirect flow.
//! - [`RefreshRequest`] — trade a refresh token for a new access token.
//! - [`DeviceCodeRequest`] — feed the `device_code` returned by
//!   [`crate::endpoint::TokenEndpoint::start_device_flow`] to
//!   [`crate::endpoint::TokenEndpoint::poll_device_token`].
//! - [`TokenExchangeGrantRequest`] — trade a token from another issuer for an access token.

mod authorization_url;
mod pending;

pub use self::authorization_url::AuthorizationUrl;
pub use self::pending::{CallbackError, PendingAuthorization};
pub use oath_types::grant::AuthorizationCodeRequest;
pub use oath_types::grant::ClientCredentialsRequest;
pub use oath_types::grant::GrantRequest;
pub use oath_types::grant::RefreshRequest;
pub use oath_types::grant::TokenExchangeGrantRequest;
pub use oath_types::grant::{DeviceAuthorizationResponse, DeviceCodeRequest};

#[cfg(test)]
mod tests {
    use super::*;
    use http::Uri;
    use oath_pkce::PkceVerifier;
    use oath_types::ScopeSet;
    use secret::Secret;

    fn fields_for(request: impl Into<GrantRequest>, redirect: Option<&Uri>) -> String {
        let fields = request.into().build_fields(redirect);
        oath_types::uri::serialize_form(fields.into_iter())
    }

    #[test]
    fn client_credentials_minimal() {
        let body = fields_for(ClientCredentialsRequest::new(), None);
        assert_eq!(body, "grant_type=client_credentials");
    }

    #[test]
    fn client_credentials_with_scope() {
        let scope: ScopeSet = "read write".parse().unwrap();
        let body = fields_for(ClientCredentialsRequest::new().scope(scope), None);
        assert_eq!(body, "grant_type=client_credentials&scope=read+write");
    }

    #[test]
    fn resources_are_sent_on_each_grant() {
        let uri = "https%3A%2F%2Fapi.example.com%2F";
        let resource = "https://api.example.com/";
        assert_eq!(
            fields_for(ClientCredentialsRequest::new().resource(resource), None),
            format!("grant_type=client_credentials&resource={uri}")
        );
        assert_eq!(
            fields_for(AuthorizationCodeRequest::new("c").resource(resource), None),
            format!("grant_type=authorization_code&code=c&resource={uri}")
        );
        let refresh_token = Secret::from("rtok");
        assert_eq!(
            fields_for(RefreshRequest::new(refresh_token).resource(resource), None),
            format!("grant_type=refresh_token&refresh_token=rtok&resource={uri}")
        );
    }

    #[test]
    fn authorization_code_minimal() {
        let body = fields_for(AuthorizationCodeRequest::new("the-code"), None);
        assert_eq!(body, "grant_type=authorization_code&code=the-code");
    }

    #[test]
    fn authorization_code_with_pkce_and_redirect() {
        let verifier =
            PkceVerifier::new("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".to_owned()).unwrap();
        let redirect: Uri = "https://app.example.com/cb".parse().unwrap();
        let body = fields_for(
            AuthorizationCodeRequest::new("the-code").pkce(verifier),
            Some(&redirect),
        );
        assert_eq!(
            body,
            "grant_type=authorization_code\
             &code=the-code\
             &code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk\
             &redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb"
        );
    }

    #[test]
    fn authorization_code_redirect_override_wins() {
        let endpoint_redirect: Uri = "https://endpoint.example.com/cb".parse().unwrap();
        let body = fields_for(
            AuthorizationCodeRequest::new("c")
                .redirect_uri("https://app1.example.com/auth/cb".parse().unwrap()),
            Some(&endpoint_redirect),
        );
        assert_eq!(
            body,
            "grant_type=authorization_code&code=c\
             &redirect_uri=https%3A%2F%2Fapp1.example.com%2Fauth%2Fcb"
        );
    }

    #[test]
    fn refresh_minimal() {
        let refresh_token = Secret::from("rtok");
        let body = fields_for(RefreshRequest::new(refresh_token), None);
        assert_eq!(body, "grant_type=refresh_token&refresh_token=rtok");
    }

    #[test]
    fn refresh_with_scope() {
        let refresh_token = Secret::from("rtok");
        let scope: ScopeSet = "read".parse().unwrap();
        let body = fields_for(RefreshRequest::new(refresh_token).scope(scope), None);
        assert_eq!(
            body,
            "grant_type=refresh_token&refresh_token=rtok&scope=read"
        );
    }
}

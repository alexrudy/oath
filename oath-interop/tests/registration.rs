//! A client registers itself with Bastion through `oath`, then logs a person in.

use std::time::Duration;

use bastion::testing::TestApp;
use oath::registration::{endpoint_builder, register_with_transport};
use oath::{Error, TokenEndpoint};
use oath_interop::Idp;
use oath_testing::service::AxumService;
use oath_types::registration::{
    ClientRegistrationRequest, ClientRegistrationResponse, RegistrationErrorCode,
};

const TAILNET: &str = "100.64.0.9:5000";
const INTERNET: &str = "203.0.113.5:5000";
const REDIRECT: &str = "https://registered.test/callback";

fn idp_builder() -> bastion::testing::TestAppBuilder {
    TestApp::builder().configure(|config| {
        let registration = &mut config.oauth.registration;
        registration.network = true;
        registration.allowed_cidrs = vec!["100.64.0.0/10".into()];
    })
}

fn request(redirect: &str) -> ClientRegistrationRequest {
    ClientRegistrationRequest {
        redirect_uris: vec![redirect.into()],
        client_name: Some("A registered tool".into()),
        token_endpoint_auth_method: Some("none".into()),
        ..Default::default()
    }
}

async fn register_from(
    idp: &Idp,
    peer: &str,
    request: &ClientRegistrationRequest,
) -> Result<ClientRegistrationResponse, Error> {
    let metadata = idp.metadata().await;
    let transport = AxumService::new(idp.app.router_from(peer.parse().unwrap()));
    register_with_transport(&metadata, request, None, transport).await
}

async fn endpoint(idp: &Idp, registered: &ClientRegistrationResponse) -> TokenEndpoint {
    let metadata = idp.metadata().await;
    let keys = oath_jwks::fetch_keys(
        &mut idp.transport(),
        metadata.endpoints.jwks_uri.as_deref().unwrap(),
    )
    .await
    .unwrap();
    endpoint_builder(&metadata, registered)
        .unwrap()
        .keys(keys)
        .transport(idp.transport())
        .build()
        .unwrap()
}

#[tokio::test]
async fn a_client_registers_and_runs_the_authorization_code_flow() {
    let mut idp = Idp::new(idp_builder()).await;

    let registered = register_from(&idp, TAILNET, &request(REDIRECT))
        .await
        .unwrap();
    assert!(registered.metadata.client_name.as_deref() == Some("A registered tool"));

    let provider = Idp::provider_from(endpoint(&idp, &registered).await);
    let (tokens, nonce) = idp.authorize(&provider, "openid email").await;

    let claims = provider
        .validate_id_token(
            tokens.id_token.as_deref().expect("an id token"),
            nonce.as_ref(),
            Duration::from_mins(1),
        )
        .await
        .unwrap();
    assert_eq!(claims.email.as_deref(), Some(Idp::EMAIL));
}

#[tokio::test]
async fn a_registered_client_is_not_sent_to_another_path_on_its_host() {
    let mut idp = Idp::new(idp_builder()).await;
    let registered = register_from(&idp, TAILNET, &request(REDIRECT))
        .await
        .unwrap();

    let other = endpoint_builder(&idp.metadata().await, &registered)
        .unwrap()
        .redirect_uri("https://registered.test/elsewhere".parse().unwrap())
        .transport(idp.transport())
        .build()
        .unwrap();
    let provider = Idp::provider_from(other);
    let (url, _) = idp.begin(&provider, "openid");

    let visit = idp.consent(&url, "allow").await;
    assert!(visit.redirect.is_none(), "redirected: {:?}", visit.redirect);
    assert!(visit.response.status.is_client_error());
}

#[tokio::test]
async fn a_client_off_the_network_cannot_register() {
    let idp = Idp::new(idp_builder()).await;

    let error = register_from(&idp, INTERNET, &request(REDIRECT))
        .await
        .unwrap_err();
    assert!(
        matches!(error, Error::BadResponse { status, .. } if status == http::StatusCode::FORBIDDEN),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_refusal_names_what_was_wrong() {
    let idp = Idp::new(idp_builder()).await;

    let error = register_from(&idp, TAILNET, &request("http://app.example.com/cb"))
        .await
        .unwrap_err();
    let Error::RegistrationRefused { refusal, .. } = error else {
        panic!("{error:?}");
    };
    assert_eq!(refusal.error, RegistrationErrorCode::InvalidRedirectUri);
}

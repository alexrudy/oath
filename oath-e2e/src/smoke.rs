//! A login walked from outside: the same steps a browser takes, over real sockets.

use bastion_api::PutClientRequest;
use bastion_api::client::TokenSource;
use eyre::{Context as _, Result, bail, ensure, eyre};
use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use oath_pkce::PkceVerifier;
use oath_testing::browser::TestBrowser;
use oath_testing::http::{Form, query_param};
use secret::Secret;

use crate::stack::{CLIENT_ID, EMAIL, Stack, form_value, sign_in, step};

/// A client id which the smoke test tries, and fails, to register.
const REFUSED_CLIENT: &str = "refused";

pub(crate) async fn run(stack: &Stack) -> Result<()> {
    step("Smoke test: signing in to ott with Bastion");
    let (idp, app) = (&stack.idp, &stack.app);
    let leaves_ott = |next: &Uri| next.authority().map(|a| a.as_str()) != Some(app.authority());
    let leaves_idp = |next: &Uri| next.authority().map(|a| a.as_str()) != Some(idp.authority());

    // The user is signed in to the identity provider first, then visits the app.
    let mut browser = stack.browser();
    sign_in(&mut browser, idp).await?;

    // ott sends the browser to Bastion's authorization endpoint...
    let start = browser
        .get_until(app.url("/auth/login"), leaves_ott)
        .await?;
    let authorize = start
        .redirect
        .ok_or_else(|| {
            eyre!(
                "ott did not send the browser anywhere ({})",
                start.response.status
            )
        })?
        .to_string();
    ensure!(
        authorize.starts_with(&idp.url("/authorize?")),
        "ott did not redirect to Bastion: {authorize}"
    );
    for param in ["state", "nonce", "code_challenge", "code_challenge_method"] {
        ensure!(
            query_param(&authorize, param).is_some(),
            "the authorization request has no {param}"
        );
    }

    // ...which asks for consent...
    let consent = browser.get(authorize.as_str()).await?;
    ensure!(
        consent.response.status.is_success(),
        "the consent page: {}",
        consent.response.status
    );
    let csrf = form_value(consent.response.body_as_str(), "csrf")
        .ok_or_else(|| eyre!("no consent form at {authorize}"))?;

    // ...and posts back the request's own parameters with the answer.
    let request = Form::parse_uri(&authorize);
    let mut fields = vec![("csrf", csrf.as_str()), ("action", "allow")];
    fields.extend(request.iter());
    let approved = browser
        .post_form_until(idp.url("/authorize"), &fields, leaves_idp)
        .await?;
    let callback = approved
        .redirect
        .ok_or_else(|| {
            eyre!(
                "Bastion did not redirect back to ott ({})",
                approved.response.status
            )
        })?
        .to_string();
    ensure!(
        callback.starts_with(&app.url("/auth/callback?")),
        "Bastion redirected somewhere unexpected: {callback}"
    );
    ensure!(
        query_param(&callback, "code").is_some() && query_param(&callback, "state").is_some(),
        "no code and state in {callback}"
    );

    // ott exchanges the code (with PKCE and its secret), checks the ID token, and signs the user in.
    let signed_in = browser.get(callback.as_str()).await?;
    ensure!(
        signed_in.response.status.is_success(),
        "ott rejected the callback: {} at {}",
        signed_in.response.status,
        signed_in.url
    );
    let profile = browser.get(app.url("/profile")).await?;
    ensure!(
        profile.response.status.is_success() && profile.response.body_as_str().contains(EMAIL),
        "ott's profile page doesn't show {EMAIL} ({})",
        profile.response.status
    );

    // Someone else can't replay the callback: it needs the login's own pre-auth session.
    let replay = stack.browser().get(callback.as_str()).await?;
    ensure!(
        replay.response.status.is_client_error(),
        "a replayed callback gave {}",
        replay.response.status
    );

    step("Smoke test: the API refuses callers who may not register clients");
    refuses_no_token(stack).await?;
    refuses_openid_token(stack, &mut browser).await?;

    crate::tailscale::run(stack).await?;

    step(&format!(
        "Smoke test passed: {EMAIL} signed in to ott through Bastion"
    ));
    Ok(())
}

/// A client registration which a refused caller attempts.
fn refused_client() -> PutClientRequest {
    PutClientRequest {
        client_id: None,
        domains: vec!["127.0.0.1".into()],
        name: "should not be registered".into(),
        confidential: false,
        service_scopes: Default::default(),
        resources: Default::default(),
        capabilities: Default::default(),
        redirect_uris: Default::default(),
    }
}

async fn refuses_no_token(stack: &Stack) -> Result<()> {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    // The client always sends a token, so this request is made by hand.
    let body = serde_json::to_vec(&refused_client())?;
    let visit = stack
        .browser()
        .navigate(
            Method::PUT,
            stack.idp.url(&format!("/api/clients/{REFUSED_CLIENT}")),
            headers,
            body.into(),
            |_| false,
        )
        .await?;
    ensure!(
        visit.response.status == StatusCode::UNAUTHORIZED,
        "registering a client with no token gave {}",
        visit.response.status
    );
    Ok(())
}

/// A person's token, however it was come by, does not administer clients.
async fn refuses_openid_token(stack: &Stack, browser: &mut TestBrowser) -> Result<()> {
    let token = openid_token(stack, browser)
        .await
        .wrap_err("getting an openid token")?;
    match stack
        .api(TokenSource::Fixed(token))?
        .put_client(REFUSED_CLIENT, &refused_client())
        .await
    {
        Ok(registered) => bail!("an openid token registered a client: {registered:?}"),
        Err(error) => ensure!(
            error.status() == Some(StatusCode::FORBIDDEN),
            "registering a client with an openid token: {:#}",
            eyre::Report::from(error)
        ),
    }
    Ok(())
}

/// An access token with only the `openid` scope, issued to ott's client.
///
/// `browser` is signed in and has already approved ott, so Bastion does not ask again.
async fn openid_token(stack: &Stack, browser: &mut TestBrowser) -> Result<Secret> {
    let (idp, app) = (&stack.idp, &stack.app);
    let redirect_uri = app.url("/auth/callback");
    let verifier = PkceVerifier::generate();
    let challenge = verifier.challenge();
    let method = challenge.method.to_string();

    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("response_type", "code"),
            ("client_id", CLIENT_ID),
            ("redirect_uri", &redirect_uri),
            ("scope", "openid"),
            ("state", "smoke"),
            ("code_challenge", &challenge.value),
            ("code_challenge_method", &method),
        ])
        .finish();
    let authorized = browser
        .get_until(idp.url(&format!("/authorize?{query}")), |next: &Uri| {
            next.authority().map(|a| a.as_str()) != Some(idp.authority())
        })
        .await?;
    let callback = authorized
        .redirect
        .ok_or_else(|| eyre!("no authorization code ({})", authorized.response.status))?
        .to_string();
    let code = query_param(&callback, "code").ok_or_else(|| eyre!("no code in {callback}"))?;

    let answer = stack
        .browser()
        .post_form(
            idp.url("/api/oauth/token"),
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", &redirect_uri),
                ("client_id", CLIENT_ID),
                ("client_secret", stack.client_secret()?.revealed()),
                ("code_verifier", verifier.revealed()),
            ],
        )
        .await?;
    ensure!(
        answer.response.status.is_success(),
        "the token endpoint: {}",
        answer.response.status
    );
    let body: serde_json::Value = serde_json::from_str(answer.response.body_as_str())?;
    ensure!(
        body["scope"] == "openid",
        "expected only openid, got {}",
        body["scope"]
    );
    let token = body["access_token"]
        .as_str()
        .ok_or_else(|| eyre!("no access token in the answer"))?;
    Ok(Secret::from(token.to_owned()))
}

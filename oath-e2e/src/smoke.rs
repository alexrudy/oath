//! A login walked from outside: the same steps a browser takes, over real sockets.

use eyre::{Result, ensure, eyre};
use http::Uri;
use oath_testing::http::{Form, query_param};

use crate::stack::{EMAIL, Stack, form_value, sign_in, step};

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

    step(&format!(
        "Smoke test passed: {EMAIL} signed in to ott through Bastion"
    ));
    Ok(())
}

//! Low-level OAuth2 token endpoint.
//!
//! [`TokenEndpoint`] knows how to POST a [`GrantRequest`]
//! to the configured `/token` URL and parse the response back into a
//! [`oath_types::token::TokenResponse`]. It does not own a [`TokenSet`](oath_types::token::TokenSet)
//! — refreshing a long-lived credential happens at the layer above
//! (see [`crate::client::OAuth2Client`]).
//!
//! ```no_run
//! # use oath::{ClientCredentialsRequest, ScopeSet, TokenEndpoint};
//! # use secret::Secret;
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let endpoint = TokenEndpoint::builder()
//!     .client_id("svc-account")
//!     .client_secret(Secret::from(std::env::var("OAUTH_CLIENT_SECRET")?))
//!     .token_uri("https://provider.example.com/oauth/token".parse()?)
//!     .build()?;
//!
//! let scope: ScopeSet = "read:things".parse()?;
//! let response = endpoint
//!     .exchange(ClientCredentialsRequest::new().scope(scope))
//!     .await?;
//! println!("got access token, expires in {:?}", response.expires_in);
//! # Ok(())
//! # }
//! ```

use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use http::{HeaderValue, Method, Request, Response, Uri};
use http_body_util::BodyExt as _;
use hyperdriver::Body;
use hyperdriver::client::SharedClientService;
use hyperdriver::service::SharedService;
use jaws::key::{JwkSet, PublicWebKey};
use oath_types::discovery::{MissingRequiredUri, ProviderUri, ProviderUriBuilder};
use oath_types::token::{OAuthErrorCode, OAuthErrorResponse, TokenInformation};
use secret::Secret;
use thiserror::Error;
use tokio::sync::Mutex;
use tower::ServiceExt as _;

use crate::TokenResponse;
use crate::error::{Error, MetadataError};

use oath_types::ScopeSet;
use oath_types::grant::{DeviceAuthorizationResponse, DeviceCodeRequest, GrantRequest};

/// How the client credentials are presented to the token endpoint.
///
/// RFC 6749 §2.3.1 lets the server accept either form. Some providers
/// only accept one or the other; check the provider's documentation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ClientAuthStyle {
    /// `client_id` and `client_secret` go in the request body. Default.
    #[default]
    RequestBody,
    /// `client_id` and `client_secret` go in an HTTP Basic auth header.
    BasicAuthHeader,
}

/// Reasons [`TokenEndpointBuilder::build`] can fail.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BuilderError {
    /// `client_id` was not set.
    #[error("TokenEndpoint requires a client_id")]
    MissingClientId,
    /// `token_uri` was not set.
    #[error("Endpoint requires a {}", .0.0)]
    MissingRequiredUri(#[from] MissingRequiredUri),
}

/// The shortest time between two attempts to fetch an endpoint's keys again.
const KEY_COOLDOWN: Duration = Duration::from_secs(30);

struct Inner {
    client_id: String,
    client_secret: Option<Secret>,
    endpoints: ProviderUri,
    redirect_uri: Option<Uri>,
    issuer: Option<String>,
    iss_parameter_supported: bool,
    validate_nonce: bool,
    auth_style: ClientAuthStyle,
    /// The public keys tokens are verified with. A successful refetch replaces them. This
    /// lock is never held across an await.
    keys: RwLock<Option<Arc<JwkSet<PublicWebKey>>>>,
    /// Where to fetch `keys` again from. Without it, `keys` are never replaced.
    jwks_uri: Option<Uri>,
    key_cooldown: Duration,
    /// When the last attempt to fetch `keys` again started, successful or not. Held for the
    /// whole fetch, so a burst of tokens with unknown keys makes one request.
    last_key_fetch: Mutex<Option<Instant>>,
    transport: SharedClientService<Body, Body>,
}

impl Inner {
    fn current_keys(&self) -> Option<Arc<JwkSet<PublicWebKey>>> {
        self.keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn replace_keys(&self, keys: JwkSet<PublicWebKey>) {
        *self.keys.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(keys));
    }
}

impl fmt::Debug for Inner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenEndpoint")
            .field("client_id", &self.client_id)
            .field("client_secret", &self.client_secret)
            .field("redirect_uri", &self.redirect_uri)
            .field("issuer", &self.issuer)
            .field("iss_parameter_supported", &self.iss_parameter_supported)
            .field("validate_nonce", &self.validate_nonce)
            .field("auth_style", &self.auth_style)
            .field("keys", &self.current_keys())
            .field("endpoints", &self.endpoints)
            .finish_non_exhaustive()
    }
}

/// A configured handle to an OAuth2 token endpoint.
///
/// Cheaply cloneable — internally `Arc`-backed.
#[derive(Debug, Clone)]
pub struct TokenEndpoint {
    inner: Arc<Inner>,
}

impl TokenEndpoint {
    /// Start configuring a new endpoint. See [`TokenEndpointBuilder`].
    pub fn builder() -> TokenEndpointBuilder {
        TokenEndpointBuilder::default()
    }

    /// The configured `client_id`.
    pub fn client_id(&self) -> &str {
        &self.inner.client_id
    }

    /// The authorization endpoint URI, if configured.
    pub fn auth_uri(&self) -> Option<&Uri> {
        self.inner.endpoints.authorization_endpoint.as_ref()
    }

    /// The token endpoint URI.
    pub fn token_uri(&self) -> &Uri {
        &self.inner.endpoints.token_endpoint
    }

    /// The device authorization endpoint URI, if configured.
    pub fn device_uri(&self) -> Option<&Uri> {
        self.inner.endpoints.device_authorization_endpoint.as_ref()
    }

    /// The introspection endpoint URI, if configured.
    pub fn introspection_uri(&self) -> Option<&Uri> {
        self.inner.endpoints.introspection_endpoint.as_ref()
    }

    /// The userinfo endpoint URI, if configured.
    pub fn userinfo_uri(&self) -> Option<&Uri> {
        self.inner.endpoints.userinfo_endpoint.as_ref()
    }

    /// The configured redirect URI, if any. Sent as `redirect_uri` in
    /// authorization-code exchanges and in the authorization URL.
    pub fn redirect_uri(&self) -> Option<&Uri> {
        self.inner.redirect_uri.as_ref()
    }

    /// The provider's OIDC issuer identifier, if known. Set from
    /// discovery metadata, or explicitly via
    /// [`TokenEndpointBuilder::issuer`]. ID tokens from this provider are
    /// expected to carry exactly this `iss` claim.
    pub fn issuer(&self) -> Option<&str> {
        self.inner.issuer.as_deref()
    }

    /// Whether the provider advertises RFC 9207 support: an `iss`
    /// parameter in every authorization response. Set from discovery
    /// metadata, or via
    /// [`TokenEndpointBuilder::authorization_response_iss_parameter_supported`].
    pub fn authorization_response_iss_parameter_supported(&self) -> bool {
        self.inner.iss_parameter_supported
    }

    /// The configured client-auth style.
    pub fn auth_style(&self) -> ClientAuthStyle {
        self.inner.auth_style
    }

    /// The set of public JWK keys used to verify tokens, as it is now. A refetch replaces the
    /// set, so a handle taken here keeps the keys it was taken with.
    pub fn keys(&self) -> Option<Arc<JwkSet<PublicWebKey>>> {
        self.inner.current_keys()
    }

    /// Fetch the keys again, because a token was signed with a key that `stale`, the set the
    /// token was checked against, does not hold.
    ///
    /// Returns whether the token is worth checking again: either this call replaced the keys,
    /// or one that ran before it did. Attempts are rate-limited to one per cooldown, and a
    /// fetch that fails or returns an empty set keeps the keys already held.
    pub(crate) async fn refresh_keys(&self, stale: &Arc<JwkSet<PublicWebKey>>) -> bool {
        let Some(jwks_uri) = self.inner.jwks_uri.as_ref() else {
            return false;
        };

        let mut last_fetch = self.inner.last_key_fetch.lock().await;
        if self
            .keys()
            .is_some_and(|current| !Arc::ptr_eq(&current, stale))
        {
            return true;
        }
        if let Some(at) = *last_fetch
            && at.elapsed() < self.inner.key_cooldown
        {
            return false;
        }

        *last_fetch = Some(Instant::now());
        match crate::discovery::fetch_jwks(jwks_uri.clone()).await {
            Ok(keys) if keys.is_empty() => {
                tracing::warn!(uri = %jwks_uri, "provider's key set is empty; keeping the keys already held");
                false
            }
            Ok(keys) => {
                self.inner.replace_keys(keys);
                true
            }
            Err(error) => {
                tracing::warn!(uri = %jwks_uri, %error, "could not fetch the provider's keys again; keeping the keys already held");
                false
            }
        }
    }

    /// Whether the provider requires nonce validation.
    pub fn validate_nonce(&self) -> bool {
        self.inner.validate_nonce
    }

    /// Exchange a grant for a token response.
    #[tracing::instrument(skip_all)]
    pub async fn exchange(&self, grant: impl Into<GrantRequest>) -> Result<TokenResponse, Error> {
        let fields = grant.into().build_fields(self.inner.redirect_uri.as_ref());
        self.post_form_for(&self.inner.endpoints.token_endpoint, fields)
            .await
    }

    /// Initiate the device authorization grant (RFC 8628 §3.1).
    ///
    /// POSTs `client_id` (+ optional `scope`) to the configured
    /// `device_uri`. The returned [`DeviceAuthorizationResponse`] holds
    /// the `user_code` you display to the user and the `device_code`
    /// you feed to [`Self::poll_device_token`].
    #[tracing::instrument(skip_all)]
    pub async fn start_device_flow(
        &self,
        scope: Option<ScopeSet>,
    ) -> Result<DeviceAuthorizationResponse, Error> {
        self.start_device_flow_for(scope, &[]).await
    }

    /// Initiate the device authorization grant for `resources` (RFC 8707): each is sent as
    /// its own `resource` field. A server may accept only one. The tokens it issues for the
    /// device code are for the same resource, so the token requests need not name it again.
    #[tracing::instrument(skip_all)]
    pub async fn start_device_flow_for(
        &self,
        scope: Option<ScopeSet>,
        resources: &[String],
    ) -> Result<DeviceAuthorizationResponse, Error> {
        let device_uri = self
            .inner
            .endpoints
            .device_authorization_endpoint
            .clone()
            .ok_or(Error::Metadata(MetadataError::MissingField("device_uri")))?;
        let mut fields = Vec::with_capacity(1);
        if let Some(scope) = scope {
            fields.push(("scope", scope.to_string()));
        }
        for resource in resources {
            fields.push(("resource", resource.clone()));
        }
        self.post_form_for(&device_uri, fields).await
    }

    /// Introspects a token to get its information.
    #[tracing::instrument(skip_all)]
    pub async fn introspect_token(&self, token: &str) -> Result<TokenInformation, Error> {
        let Some(uri) = self.introspection_uri() else {
            return Err(Error::Metadata(MetadataError::MissingField(
                "introspect_uri",
            )));
        };

        let fields = vec![("token", token.into())];
        self.post_form_for(uri, fields).await
    }

    /// Poll the token endpoint until the user completes the device flow.
    ///
    /// Honors the server's `interval` and `expires_in`. Per RFC 8628 §3.5,
    /// `authorization_pending` is silently retried, and `slow_down`
    /// increases the polling interval by 5 seconds. Other server-issued
    /// errors (including `access_denied` and `expired_token`) propagate as
    /// [`Error::TokenError`]. If `expires_in` elapses without a result,
    /// returns [`Error::DeviceFlowTimeout`].
    #[tracing::instrument(skip_all)]
    pub async fn poll_device_token(
        &self,
        auth: &DeviceAuthorizationResponse,
    ) -> Result<TokenResponse, Error> {
        let deadline =
            tokio::time::Instant::now() + std::time::Duration::from_secs(auth.expires_in);
        let mut interval = std::time::Duration::from_secs(auth.interval.max(1));

        loop {
            tokio::time::sleep(interval).await;

            if tokio::time::Instant::now() >= deadline {
                return Err(Error::DeviceFlowTimeout);
            }

            let request = DeviceCodeRequest::new(auth.device_code.clone());
            match self.exchange(request).await {
                Ok(response) => return Ok(response),
                Err(Error::TokenError(err)) => match err.code {
                    OAuthErrorCode::AuthorizationPending => {
                        // Keep polling at the same cadence.
                    }
                    OAuthErrorCode::SlowDown => {
                        // RFC 8628 §3.5: increase the polling interval by 5 seconds.
                        interval += std::time::Duration::from_secs(5);
                    }
                    _ => return Err(Error::TokenError(err)),
                },
                Err(other) => return Err(other),
            }
        }
    }

    async fn post_form_for<R>(
        &self,
        target: &Uri,
        mut fields: Vec<(&'static str, String)>,
    ) -> Result<R, Error>
    where
        R: serde::de::DeserializeOwned,
    {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(target.clone())
            .header(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded"),
            )
            .header(
                http::header::ACCEPT,
                HeaderValue::from_static("application/json"),
            );

        match self.inner.auth_style {
            ClientAuthStyle::RequestBody => {
                fields.push(("client_id", self.inner.client_id.clone()));
                if let Some(secret) = &self.inner.client_secret {
                    fields.push(("client_secret", secret.revealed().to_owned()));
                }
            }
            ClientAuthStyle::BasicAuthHeader => {
                let header = api_client::basic_auth(
                    &self.inner.client_id,
                    self.inner.client_secret.as_ref().map(Secret::revealed),
                );
                builder = builder.header(http::header::AUTHORIZATION, header);
            }
        }

        let body = oath_types::uri::serialize_form(fields.into_iter());
        let request = builder
            .body(Body::from(body))
            .expect("OAuth2 form request must build");

        let response = self
            .inner
            .transport
            .clone()
            .oneshot(request)
            .await
            .map_err(|e| Error::Transport(api_client::Error::Request(e)))?;

        parse_response(response, target).await
    }
}

async fn parse_response<R: serde::de::DeserializeOwned>(
    response: Response<Body>,
    url: &Uri,
) -> Result<R, Error> {
    let (parts, body) = response.into_parts();
    let status = parts.status;

    let collected = body
        .collect()
        .await
        .map_err(|e| Error::Transport(api_client::Error::ResponseBody(e)))?;
    let bytes = collected.to_bytes();

    if status.is_success() {
        return serde_json::from_slice::<R>(&bytes).map_err(|source| Error::Deserialize {
            source,
            body: String::from_utf8_lossy(&bytes).into_owned(),
            url: url.to_string(),
        });
    }

    // Non-2xx: try the OAuth2 §5.2 error envelope first; fall back to
    // a generic BadResponse if the body doesn't match.
    if let Ok(err) = serde_json::from_slice::<OAuthErrorResponse>(&bytes) {
        return Err(Error::TokenError(err));
    }
    Err(Error::BadResponse {
        status,
        body: String::from_utf8_lossy(&bytes).into_owned(),
        url: url.to_string(),
    })
}

/// Builder for [`TokenEndpoint`].
#[derive(Default)]
pub struct TokenEndpointBuilder {
    client_id: Option<String>,
    client_secret: Option<Secret>,
    provider_uri: ProviderUriBuilder,
    redirect_uri: Option<Uri>,
    issuer: Option<String>,
    iss_parameter_supported: bool,
    validate_nonce: bool,
    auth_style: ClientAuthStyle,
    keys: Option<JwkSet<PublicWebKey>>,
    jwks_uri: Option<Uri>,
    key_cooldown: Option<Duration>,
    transport: Option<SharedClientService<Body, Body>>,
}

impl fmt::Debug for TokenEndpointBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenEndpointBuilder")
            .field("client_id", &self.client_id)
            .field("client_secret", &self.client_secret)
            .field("redirect_uri", &self.redirect_uri)
            .field("provider_uri", &self.provider_uri)
            .field("issuer", &self.issuer)
            .field("iss_parameter_supported", &self.iss_parameter_supported)
            .field("validate_nonce", &self.validate_nonce)
            .field("auth_style", &self.auth_style)
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

impl TokenEndpointBuilder {
    /// Required: the OAuth2 client identifier issued by the provider.
    pub fn client_id(mut self, id: impl Into<String>) -> Self {
        self.client_id = Some(id.into());
        self
    }

    /// Optional: the client secret. Public clients omit this.
    pub fn client_secret(mut self, secret: impl Into<Secret>) -> Self {
        self.client_secret = Some(secret.into());
        self
    }

    /// Set the token endpoint URI.
    pub fn token_uri(mut self, token_uri: Uri) -> Self {
        self.provider_uri = self.provider_uri.token_endpoint(token_uri);
        self
    }

    /// Set the authorization endpoint URI.
    pub fn auth_uri(mut self, auth_uri: Uri) -> Self {
        self.provider_uri = self.provider_uri.authorization_endpoint(auth_uri);
        self
    }

    /// Set the device endpoint URI.
    pub fn device_uri(mut self, device_uri: Uri) -> Self {
        self.provider_uri = self.provider_uri.device_authorization_endpoint(device_uri);
        self
    }

    /// Optional: the set of public JWK keys used to verify tokens.
    /// When not provided, ID tokens will not be supported. A set given here is never fetched
    /// again unless a `jwks_uri` is also set.
    pub fn keys(mut self, keys: JwkSet<PublicWebKey>) -> Self {
        self.keys = Some(keys);
        self
    }

    /// Where to fetch the keys again from, when a token is signed with a key they don't hold.
    /// Set by [`OAuthProviderConfig::provider`](crate::provider::OAuthProviderConfig::provider),
    /// which fetches the keys from the same place at startup.
    pub(crate) fn jwks_uri(mut self, uri: Uri) -> Self {
        self.jwks_uri = Some(uri);
        self
    }

    /// Use another shortest time between attempts to fetch the keys again.
    #[cfg(test)]
    pub(crate) fn key_cooldown(mut self, cooldown: Duration) -> Self {
        self.key_cooldown = Some(cooldown);
        self
    }

    /// Optional: whether the provider requires nonce validation.
    pub fn validate_nonce(mut self, validate_nonce: bool) -> Self {
        self.validate_nonce = validate_nonce;
        self
    }

    /// Populate `auth_uri`, `token_uri`, `device_uri`, `issuer`, and RFC
    /// 9207 support from a [`crate::discovery::ProviderMetadata`]
    /// document.
    ///
    /// Endpoints and issuer settings previously set on the builder are
    /// overwritten; client credentials, redirect URI, and auth style are
    /// left untouched.
    /// Returns an error if the metadata's `token_endpoint` or any
    /// populated optional endpoint fails to parse as a URI.
    pub fn from_metadata(
        mut self,
        metadata: &oath_types::discovery::ProviderMetadata,
    ) -> Result<Self, MetadataError> {
        self.provider_uri = metadata.endpoints.validate()?.builder();
        self.issuer = Some(metadata.issuer.clone());
        self.iss_parameter_supported = metadata.authorization_response_iss_parameter_supported;
        self.validate_nonce = metadata.supports_id_token();
        Ok(self)
    }

    /// Optional: whether the provider sends an RFC 9207 `iss` parameter
    /// in every authorization response. Set automatically by
    /// [`from_metadata`](Self::from_metadata).
    pub fn authorization_response_iss_parameter_supported(mut self, supported: bool) -> Self {
        self.iss_parameter_supported = supported;
        self
    }

    /// Optional: the provider's OIDC issuer identifier, compared exactly
    /// against the `iss` claim of ID tokens. Set automatically by
    /// [`from_metadata`](Self::from_metadata).
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    /// Optional: the redirect URI registered with the provider.
    ///
    /// Used by [`crate::grant::AuthorizationUrl`] and appended to the
    /// authorization-code grant body. Per RFC 6749 §4.1.3 it MUST match
    /// the value used in the authorization request.
    pub fn redirect_uri(mut self, uri: Uri) -> Self {
        self.redirect_uri = Some(uri);
        self
    }

    /// How to send client credentials. Defaults to
    /// [`ClientAuthStyle::RequestBody`].
    pub fn auth_style(mut self, style: ClientAuthStyle) -> Self {
        self.auth_style = style;
        self
    }

    /// Inject a transport service. Intended primarily for tests using
    /// `oath_testing::mock::ScriptedMock`; production callers should
    /// usually rely on the default TLS-enabled transport.
    pub fn transport<S>(mut self, service: S) -> Self
    where
        S: tower::Service<
                http::Request<Body>,
                Response = http::Response<Body>,
                Error = hyperdriver::client::Error,
            > + Clone
            + Send
            + Sync
            + 'static,
        S::Future: Send + 'static,
    {
        self.transport = Some(SharedService::new(service));
        self
    }

    /// Finalize the builder.
    pub fn build(self) -> Result<TokenEndpoint, BuilderError> {
        let client_id = self.client_id.ok_or(BuilderError::MissingClientId)?;

        let uris = self.provider_uri.build()?;

        let transport = self.transport.unwrap_or_else(default_transport);

        Ok(TokenEndpoint {
            inner: Arc::new(Inner {
                client_id,
                client_secret: self.client_secret,
                redirect_uri: self.redirect_uri,
                endpoints: uris,
                issuer: self.issuer,
                iss_parameter_supported: self.iss_parameter_supported,
                validate_nonce: self.validate_nonce,
                auth_style: self.auth_style,
                keys: RwLock::new(self.keys.map(Arc::new)),
                jwks_uri: self.jwks_uri,
                key_cooldown: self.key_cooldown.unwrap_or(KEY_COOLDOWN),
                last_key_fetch: Mutex::new(None),
                transport,
            }),
        })
    }
}

fn default_transport() -> SharedClientService<Body, Body> {
    oath_tls::install_default_provider();
    hyperdriver::Client::build_tcp_http()
        .with_default_tls()
        .build_service()
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::StatusCode;

    use oath_pkce::PkceVerifier;
    use oath_testing::mock::ScriptedMock;
    use oath_types::ScopeSet;
    use oath_types::grant::{AuthorizationCodeRequest, ClientCredentialsRequest, RefreshRequest};
    use oath_types::token::TokenType;

    fn token_uri() -> Uri {
        "https://example.com/oauth/token".parse().unwrap()
    }

    fn endpoint_with(mock: ScriptedMock) -> TokenEndpoint {
        TokenEndpoint::builder()
            .client_id("the-client")
            .client_secret(Secret::from("the-secret"))
            .token_uri(token_uri())
            .transport(mock)
            .build()
            .unwrap()
    }

    #[test]
    fn builder_requires_client_id_and_token_uri() {
        let err = TokenEndpoint::builder()
            .token_uri(token_uri())
            .build()
            .unwrap_err();
        assert_eq!(err, BuilderError::MissingClientId);

        let err = TokenEndpoint::builder().client_id("x").build().unwrap_err();
        assert_eq!(
            err,
            BuilderError::MissingRequiredUri(MissingRequiredUri("token_endpoint"))
        );
    }

    #[tokio::test]
    async fn client_credentials_happy_path() {
        let mock = ScriptedMock::new();

        mock.enqueue_json(
            "/oauth/token",
            StatusCode::OK,
            br#"{"access_token":"atok","token_type":"Bearer","expires_in":3600}"#,
        );
        let endpoint = endpoint_with(mock);

        let scope: ScopeSet = "read write".parse().unwrap();
        let response = endpoint
            .exchange(ClientCredentialsRequest::new().scope(scope))
            .await
            .expect("exchange should succeed");

        assert_eq!(response.access_token.revealed(), "atok");
        assert_eq!(response.token_type, TokenType::Bearer);
        assert_eq!(response.expires_in, Some(3600));
        assert!(response.refresh_token.is_none());
    }

    #[tokio::test]
    async fn authorization_code_with_pkce_happy_path() {
        let mock = ScriptedMock::new();

        mock.enqueue_json(
            "/oauth/token",
            StatusCode::OK,
            br#"{"access_token":"a","token_type":"Bearer","refresh_token":"r","expires_in":600}"#,
        );

        let endpoint = TokenEndpoint::builder()
            .client_id("c")
            .client_secret(Secret::from("s"))
            .token_uri(token_uri())
            .redirect_uri("https://app.example.com/cb".parse().unwrap())
            .transport(mock)
            .build()
            .unwrap();

        let verifier = PkceVerifier::generate();
        let response = endpoint
            .exchange(AuthorizationCodeRequest::new("the-code").pkce(verifier))
            .await
            .unwrap();
        assert_eq!(response.access_token.revealed(), "a");
        assert_eq!(response.refresh_token.unwrap().revealed(), "r");
    }

    #[tokio::test]
    async fn refresh_grant_happy_path() {
        let mock = ScriptedMock::new();

        mock.enqueue_json(
            "/oauth/token",
            StatusCode::OK,
            br#"{"access_token":"new","token_type":"Bearer"}"#,
        );
        let endpoint = endpoint_with(mock);

        let refresh = Secret::from("old-refresh");
        let response = endpoint
            .exchange(RefreshRequest::new(refresh))
            .await
            .unwrap();
        assert_eq!(response.access_token.revealed(), "new");
    }

    #[tokio::test]
    async fn oauth2_error_body_maps_to_token_error() {
        let mock = ScriptedMock::new();
        mock.enqueue_json(
            "/oauth/token",
            StatusCode::BAD_REQUEST,
            br#"{"error":"invalid_grant","error_description":"bad code"}"#,
        );
        let endpoint = endpoint_with(mock);

        let err = endpoint
            .exchange(AuthorizationCodeRequest::new("nope"))
            .await
            .unwrap_err();

        match err {
            Error::TokenError(resp) => {
                assert_eq!(resp.code, OAuthErrorCode::InvalidGrant);
                assert_eq!(resp.error_description.as_deref(), Some("bad code"));
            }
            other => panic!("expected TokenError, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn non_oauth2_error_falls_back_to_bad_response() {
        let mock = ScriptedMock::new();
        mock.enqueue_json(
            "/oauth/token",
            StatusCode::INTERNAL_SERVER_ERROR,
            b"upstream is on fire",
        );
        let endpoint = endpoint_with(mock);

        let err = endpoint
            .exchange(ClientCredentialsRequest::new())
            .await
            .unwrap_err();

        match err {
            Error::BadResponse { status, body, url } => {
                assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
                assert_eq!(body, "upstream is on fire");
                assert_eq!(url, "https://example.com/oauth/token");
            }
            other => panic!("expected BadResponse, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn refetching_keys_waits_out_the_cooldown() {
        let jwks_uri = oath_testing::jwt::serve_jwks().await.parse().unwrap();
        let endpoint = TokenEndpoint::builder()
            .client_id("the-client")
            .token_uri(token_uri())
            .keys(JwkSet::default())
            .jwks_uri(jwks_uri)
            .key_cooldown(Duration::from_secs(3600))
            .build()
            .unwrap();

        let held = endpoint.keys().unwrap();
        assert!(
            endpoint.refresh_keys(&held).await,
            "the first attempt fetches the keys"
        );

        let held = endpoint.keys().unwrap();
        assert!(
            !endpoint.refresh_keys(&held).await,
            "an attempt within the cooldown does not fetch"
        );
    }
}

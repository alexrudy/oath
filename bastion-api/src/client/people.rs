//! A service's question about a person: what may this account do here?
//!
//! See `bastion/reference/PEOPLE_GRANTS.md`.

use std::time::Duration;

use http::header::{ACCEPT, AUTHORIZATION, HeaderValue};
use http::{Request, Uri};
use http_body_util::{BodyExt as _, Limited};
use hyperdriver::Body;
use oath_types::grant::ClientCredentials;
use percent_encoding::utf8_percent_encode;
use secret::Secret;
use tower::ServiceExt as _;

use super::{BoxError, Error, ErrorBody, SEGMENT, decode};
use crate::{AccountAccess, AccountId};

/// The longest Bastion is given to answer.
const TIMEOUT: Duration = Duration::from_secs(5);

/// The largest answer accepted.
const MAX_BODY: usize = 256 * 1024;

/// Asks Bastion what accounts may do in one client, authenticating as that client: with its
/// secret if it is confidential, and with its service secret if it is public.
///
/// Nothing is kept between questions, so a grant withdrawn in Bastion, or an account disabled
/// there, stops working on the next one. An error says nothing about the account: the service
/// should answer that it can't tell, not that the person has no access.
///
/// ```no_run
/// # use bastion_api::AccountId;
/// # use bastion_api::client::PeopleClient;
/// # use hyperdriver::Body;
/// # async fn is_admin<S>(service: S, sub: &str) -> Result<bool, Box<dyn std::error::Error>>
/// # where
/// #     S: tower::Service<http::Request<Body>, Response = http::Response<Body>> + Clone,
/// #     S::Error: std::error::Error + Send + Sync + 'static,
/// # {
/// let people = PeopleClient::new(
///     service,
///     "https://bastion.example.com".parse()?,
///     "web-app",
///     std::env::var("CLIENT_SECRET")?.into(),
/// );
/// let access = people.account_access(sub.parse::<AccountId>()?).await?;
/// Ok(access.active && access.roles.iter().any(|role| role == "admin"))
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct PeopleClient<S> {
    service: S,
    base: Uri,
    client_id: String,
    secret: Secret,
}

impl<S> PeopleClient<S> {
    /// Ask the Bastion at `base`, as the client `client_id`, with its secret or service
    /// secret.
    pub fn new(service: S, base: Uri, client_id: impl Into<String>, secret: Secret) -> Self {
        Self {
            service,
            base,
            client_id: client_id.into(),
            secret,
        }
    }

    /// The `Authorization` header which says who is asking. RFC 6749 §2.3.1 has the id and
    /// secret form-encoded first.
    fn authorization(&self) -> HeaderValue {
        let encode = |value: &str| utf8_percent_encode(value, SEGMENT).to_string();
        ClientCredentials {
            client_id: encode(&self.client_id),
            client_secret: Some(encode(self.secret.revealed()).into()),
        }
        .encode()
    }
}

impl<S, B> PeopleClient<S>
where
    S: tower::Service<Request<Body>, Response = http::Response<B>> + Clone,
    S::Error: Into<BoxError>,
    B: http_body::Body,
    B::Error: Into<BoxError>,
{
    /// What `account` may do in this client.
    ///
    /// An account which is disabled or unknown is not [`active`](AccountAccess::active). Any
    /// answer but success is an error, including a refusal of this client's own credentials.
    pub async fn account_access(&self, account: AccountId) -> Result<AccountAccess, Error> {
        let uri = format!(
            "{}/api/clients/{}/accounts/{account}/grants",
            self.base.to_string().trim_end_matches('/'),
            utf8_percent_encode(&self.client_id, SEGMENT),
        );
        let request = Request::get(uri)
            .header(ACCEPT, HeaderValue::from_static("application/json"))
            .header(AUTHORIZATION, self.authorization())
            .body(Body::empty())
            .map_err(|error| Error::Request(error.into()))?;

        let exchange = async {
            let response = self
                .service
                .clone()
                .oneshot(request)
                .await
                .map_err(|error| Error::Transport(error.into()))?;
            let (parts, body) = response.into_parts();
            let body = std::pin::pin!(Limited::new(body, MAX_BODY))
                .collect()
                .await
                .map_err(Error::Transport)?
                .to_bytes();
            Ok::<_, Error>((parts.status, body))
        };
        let (status, body) = tokio::time::timeout(TIMEOUT, exchange)
            .await
            .map_err(|error| Error::Transport(error.into()))??;

        if !status.is_success() {
            let body = serde_json::from_slice(&body).map_or_else(
                |_| ErrorBody::Text(String::from_utf8_lossy(&body).into_owned()),
                ErrorBody::OAuth,
            );
            return Err(Error::Api { status, body });
        }
        decode(status, &body)
    }
}

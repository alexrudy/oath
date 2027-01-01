//! A service's questions about its callers: what may this account, or this client, do here?
//!
//! See `bastion/reference/PEOPLE_GRANTS.md`, and `GRANTS.md` for clients.

use std::fmt;
use std::time::Duration;

use http::header::{ACCEPT, AUTHORIZATION, HeaderValue};
use http::{Request, Uri};
use http_body_util::{BodyExt as _, Limited};
use hyperdriver::Body;
use moka::future::Cache;
use oath_types::grant::ClientCredentials;
use percent_encoding::utf8_percent_encode;
use secret::Secret;
use tower::ServiceExt as _;

use super::{BoxError, Error, ErrorBody, SEGMENT, decode};
use crate::{AccountAccess, AccountId, SubjectAccess};

/// The longest Bastion is given to answer.
const TIMEOUT: Duration = Duration::from_secs(5);

/// The largest answer accepted.
const MAX_BODY: usize = 256 * 1024;

/// The most accounts, and the most clients, whose answers are kept, if any are.
const MAX_CACHED: u64 = 10_000;

/// Asks Bastion what accounts, and other clients, may do in one client, authenticating as that client: with its
/// secret if it is confidential, and with its service secret if it is public.
///
/// Every question goes to Bastion, so a grant withdrawn there, or an account disabled there,
/// stops working on the next one. A service which asks many times in quick succession, such as
/// for each API call a page makes, can keep the answers for a short time with
/// [`caching`](Self::caching).
///
/// An error says nothing about the account: the service should answer that it can't tell, not
/// that the person has no access.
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
/// Ok(access.has_role("admin"))
/// # }
/// ```
#[derive(Clone)]
pub struct PeopleClient<S> {
    service: S,
    base: Uri,
    client_id: String,
    secret: Secret,
    /// Answers by account, if they are kept.
    answers: Option<Cache<AccountId, AccountAccess>>,
    /// Answers by client, if they are kept.
    client_answers: Option<Cache<String, SubjectAccess>>,
}

/// Leaves out the answers, which say what people may do.
impl<S: fmt::Debug> fmt::Debug for PeopleClient<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeopleClient")
            .field("service", &self.service)
            .field("base", &self.base)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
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
            answers: None,
            client_answers: None,
        }
    }

    /// Keep each answer for `max_age`, and answer from it without asking Bastion again.
    ///
    /// A change made in Bastion, such as withdrawing a grant or disabling an account, can take
    /// up to `max_age` to reach the service. So can access newly given to someone who was just
    /// refused, unless the service [refreshes](Self::refresh_account_access) the answer before
    /// it refuses them. A minute is enough to cover the requests of a page load; choose no longer than
    /// you would accept a disabled account still working.
    ///
    /// Answers are fetched when they are first asked for. Questions about one account which
    /// arrive together share one request, and its error if it fails. Errors are not kept, and
    /// an answer older than `max_age` is never used, even if Bastion can't be reached.
    ///
    /// Clones made from the returned client share its answers.
    pub fn caching(mut self, max_age: Duration) -> Self {
        self.answers = Some(
            Cache::builder()
                .max_capacity(MAX_CACHED)
                .time_to_live(max_age)
                .build(),
        );
        self.client_answers = Some(
            Cache::builder()
                .max_capacity(MAX_CACHED)
                .time_to_live(max_age)
                .build(),
        );
        self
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
    ///
    /// The answer may be one kept from an earlier question, if this client is
    /// [`caching`](Self::caching).
    pub async fn account_access(&self, account: AccountId) -> Result<AccountAccess, Error> {
        match &self.answers {
            Some(answers) => answers
                .try_get_with(account, self.ask(account))
                .await
                .map_err(|error| Error::clone(&error)),
            None => self.ask(account).await,
        }
    }

    /// What `account` may do in this client, asked of Bastion now, whatever answer was kept.
    ///
    /// The answer replaces the kept one, if this client is [`caching`](Self::caching). Use this
    /// before refusing someone, whose access may have just been given, and before something
    /// which can't be undone, since their access may have just been withdrawn.
    ///
    /// Every call is a request to Bastion. Where a refusal is routine, such as when deciding
    /// whether to show a link, use [`account_access`](Self::account_access) alone. If Bastion
    /// can't be asked, this is an error and the kept answer stays until it runs out.
    pub async fn refresh_account_access(&self, account: AccountId) -> Result<AccountAccess, Error> {
        let access = self.ask(account).await?;
        if let Some(answers) = &self.answers {
            answers.insert(account, access.clone()).await;
        }
        Ok(access)
    }

    /// What the client `subject`, acting as itself, may do in this client.
    ///
    /// Ask this about a token from the client credentials grant, whose `sub` is `client:<id>`:
    /// pass the id. A client which is disabled, unknown or public is not
    /// [`active`](SubjectAccess::active). The answer is kept as for
    /// [`account_access`](Self::account_access).
    pub async fn client_access(&self, subject: &str) -> Result<SubjectAccess, Error> {
        match &self.client_answers {
            Some(answers) => answers
                .try_get_with_by_ref(subject, self.ask_client(subject))
                .await
                .map_err(|error| Error::clone(&error)),
            None => self.ask_client(subject).await,
        }
    }

    /// What the client `subject` may do in this client, asked of Bastion now, as
    /// [`refresh_account_access`](Self::refresh_account_access) does for an account.
    pub async fn refresh_client_access(&self, subject: &str) -> Result<SubjectAccess, Error> {
        let access = self.ask_client(subject).await?;
        if let Some(answers) = &self.client_answers {
            answers.insert(subject.to_owned(), access.clone()).await;
        }
        Ok(access)
    }

    async fn ask_client(&self, subject: &str) -> Result<SubjectAccess, Error> {
        let subject = utf8_percent_encode(subject, SEGMENT);
        self.get(&format!("clients/{subject}/grants")).await
    }

    /// Ask Bastion what `account` may do.
    async fn ask(&self, account: AccountId) -> Result<AccountAccess, Error> {
        self.get(&format!("accounts/{account}/grants")).await
    }

    /// Get what is at `path` under this client in Bastion's API.
    async fn get<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T, Error> {
        let uri = format!(
            "{}/api/clients/{}/{path}",
            self.base.to_string().trim_end_matches('/'),
            utf8_percent_encode(&self.client_id, SEGMENT),
        );
        let request = Request::get(uri)
            .header(ACCEPT, HeaderValue::from_static("application/json"))
            .header(AUTHORIZATION, self.authorization())
            .body(Body::empty())
            .map_err(Error::request)?;

        let exchange = async {
            let response = self
                .service
                .clone()
                .oneshot(request)
                .await
                .map_err(Error::transport)?;
            let (parts, body) = response.into_parts();
            let body = std::pin::pin!(Limited::new(body, MAX_BODY))
                .collect()
                .await
                .map_err(Error::transport)?
                .to_bytes();
            Ok::<_, Error>((parts.status, body))
        };
        let (status, body) = tokio::time::timeout(TIMEOUT, exchange)
            .await
            .map_err(Error::transport)??;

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

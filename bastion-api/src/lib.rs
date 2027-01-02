//! The request and response types of Bastion's JSON API (`/api`).
//!
//! The server and its clients both use these, so they cannot disagree about what is on the
//! wire. `bastion/reference/API.md` describes the API itself.
//!
//! Requests can be serialized and responses deserialized, so that either end can use them.
//! With the `client` feature, [`client`] sends them.

mod account_grants;
mod accounts;
mod api_tokens;
mod audit;
#[cfg(feature = "client")]
pub mod client;
mod client_grants;
mod client_tokens;
mod clients;
mod declaration;
mod ids;
mod passwords;
mod publisher_ceiling;
mod publishers;
mod registrar;
#[cfg(feature = "registrar-key")]
pub mod registrar_key;
mod self_service;
mod tokens;
mod trust;

pub use self::account_grants::{AccountAccess, AccountGrants, AccountGrantsRecord};
pub use self::accounts::{
    AccountInfo, AccountStatus, CreateAccountRequest, Credential, LinkResponse, PasskeyInfo,
    RegistrationLinkInfo, RegistrationRequest, RegistrationResponse, ResetAccountRequest,
};
pub use self::api_tokens::{ApiTokenInfo, CreateApiTokenRequest, CreateApiTokenResponse};
pub use self::audit::{
    AuditActor, AuditEntry, AuditResult, AuditVia, InvalidAuditEntry, MAX_AUDIT_ENTRIES,
    MAX_AUDIT_ENTRY_BYTES, RecordAuditRequest, RecordAuditResponse,
};
pub use self::client_grants::{ClientGrants, ClientGrantsRecord, SubjectAccess};
pub use self::client_tokens::{
    ActiveToken, CLIENT_TOKEN_PREFIX, CheckClientTokenRequest, ClientTokenInfo,
    CreateClientTokenRequest, CreateClientTokenResponse, TokenAccess,
};
pub use self::clients::{
    ClientDetails, ClientInfo, PatchClientRequest, PutClientRequest, RegisterClientRequest,
    RegisterClientResponse, ServiceSecretResponse,
};
pub use self::declaration::{
    ClientDeclaration, ClientGrantsDeclaration, Declaration, PublisherDeclaration,
};
pub use self::ids::{AccountId, InvalidPasskeyId, PasskeyId, PublisherId, TokenId};
pub use self::passwords::{Passcode, Password};
pub use self::publisher_ceiling::{ClaimBound, PublisherCeiling};
pub use self::publishers::{
    ClaimRule, CreatePublisherRequest, OidcTokenInfo, PublisherDetail, PutPublisher, RequestInfo,
    TrustedTokenInfo,
};
pub use self::registrar::{
    CeilingInfo, FileCeilingInfo, RegistrarCredentialInfo, RegistrarDetails, RegistrarInfo,
    RegistrarKeyInfo,
};
pub use self::self_service::{
    AccountInfoResponse, AuthorizationInfo, ListAuthorizationsResponse, ListPasskeysResponse,
    RevokeAuthorizationRequest, RevokeAuthorizationResponse,
};
pub use self::tokens::RegistrationToken;
pub use self::trust::{InvalidIssuerName, TrustedIssuer};

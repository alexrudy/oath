//! Bastion's own scopes.
//!
//! [`oath_types::Scope`] is the protocol's idea of a scope: a token of text. What `bastion:account`
//! or `bastion:admin:clients` *means* is Bastion's business, so it lives here, as extension
//! traits on the shared types, and the rest of oath never hears of it.
//!
//! All of Bastion's scopes are in the [`NAMESPACE`] `bastion:`. They come in two kinds:
//!
//! * **Self-service** scopes, such as [`BastionScope::BASTION_ACCOUNT`], which a user may grant
//!   to an OAuth client on the consent page.
//! * **Administrative** scopes, all in the [`ADMIN_NAMESPACE`] `bastion:admin:`. They are
//!   [reserved](BastionScope::is_reserved): only Bastion puts them in a token, and only the local
//!   access token and administrators' API tokens hold them. The administrative scopes get their own namespace so that a
//!   scope's power shows in its name: `bastion:account` (a user's) and `bastion:admin:accounts`
//!   (the administrator's) are not one letter apart.
//!
//! See `SCOPES.md`.

use oath_types::{Scope, ScopeSet};

/// The namespace of Bastion's own scopes. Everything that begins with it is Bastion's to define,
/// so a third party's scopes must not use it.
// Used by the checks on scopes that enter a token, which are still to come.
#[allow(dead_code)]
pub const NAMESPACE: &str = "bastion:";

/// The namespace of Bastion's administrative scopes, `bastion:admin:*`.
pub const ADMIN_NAMESPACE: &str = "bastion:admin:";

/// Bastion's scopes, and what Bastion makes of a [`Scope`].
pub trait BastionScope {
    /// `bastion:account`: a user's token manages that user's own account (it lists its
    /// authorizations and passkeys, and revokes authorizations). **Self-service**: a user may
    /// grant it to an OAuth client, so it is not [reserved](BastionScope::is_reserved).
    const BASTION_ACCOUNT: Scope;

    /// `bastion:client:publishers`: a user's token manages the trusted publishers of the client
    /// it was issued to, if the user's account has the `bastion:publishers` role for it and the
    /// client's service sends the request.
    /// **Self-service**: a user may grant it to an OAuth client, so it is not
    /// [reserved](BastionScope::is_reserved). The scope says the user let the application act;
    /// the role says the user may.
    const BASTION_CLIENT_PUBLISHERS: Scope;

    /// `bastion:admin:clients`: register, inspect, delete and manage OAuth clients and their
    /// trusted publishers. **Administrative and [reserved](BastionScope::is_reserved)**: no OAuth
    /// flow grants it.
    const BASTION_CLIENTS: Scope;

    /// `bastion:admin:accounts`: create, inspect, change and delete accounts and their
    /// registration links. **Administrative and [reserved](BastionScope::is_reserved)**: no
    /// OAuth flow grants it.
    const BASTION_ACCOUNTS: Scope;

    /// `bastion:admin:clients:read`: read what [`BASTION_CLIENTS`](BastionScope::BASTION_CLIENTS)
    /// manages, and registrars, and change nothing. **Administrative and
    /// [reserved](BastionScope::is_reserved)**.
    const BASTION_CLIENTS_READ: Scope;

    /// `bastion:admin:accounts:read`: read what
    /// [`BASTION_ACCOUNTS`](BastionScope::BASTION_ACCOUNTS) manages, and change nothing.
    /// **Administrative and [reserved](BastionScope::is_reserved)**.
    const BASTION_ACCOUNTS_READ: Scope;

    /// `bastion:admin:device`: a **capability of a client**, not of a token. An administrator
    /// gives it to a client to let that client issue device codes (RFC 8628). It is
    /// [reserved](BastionScope::is_reserved), so no authorization request, consent or token
    /// can carry it.
    const BASTION_DEVICE: Scope;

    /// `bastion:admin:audit:append`: a **capability of a client**, as
    /// [`BASTION_DEVICE`](BastionScope::BASTION_DEVICE) is. It lets the client's service add
    /// entries to Bastion's audit log.
    const BASTION_AUDIT_APPEND: Scope;

    /// Whether this is something a client can be given, and not a scope of a token.
    fn is_capability(&self) -> bool;

    /// Whether only Bastion itself may put this scope in a token.
    ///
    /// Every scope in the [`bastion:admin:`](ADMIN_NAMESPACE) namespace is reserved, and so is
    /// `bastion:admin` itself. It is deliberately a rule about the *namespace*, not a list: an
    /// administrative scope Bastion does not define yet is reserved too, so a new one cannot be
    /// granted by omission. The rest of `bastion:` (the self-service
    /// [`BASTION_ACCOUNT`](BastionScope::BASTION_ACCOUNT), say) is not: a user may grant it.
    ///
    /// Anything that lets a scope into a token on someone's say-so (an authorization request, a
    /// refresh, a token exchange, a trusted publisher's configuration) must refuse these.
    fn is_reserved(&self) -> bool;

    /// What the scope lets a client do, as the consent page tells the user: the protocol's
    /// scopes ([`Scope::description`]) and Bastion's own.
    fn consent_description(&self) -> Option<&'static str>;
}

impl BastionScope for Scope {
    const BASTION_ACCOUNT: Scope = Scope::from_static("bastion:account");
    const BASTION_CLIENT_PUBLISHERS: Scope = Scope::from_static("bastion:client:publishers");
    const BASTION_CLIENTS: Scope = Scope::from_static("bastion:admin:clients");
    const BASTION_ACCOUNTS: Scope = Scope::from_static("bastion:admin:accounts");
    const BASTION_CLIENTS_READ: Scope = Scope::from_static("bastion:admin:clients:read");
    const BASTION_ACCOUNTS_READ: Scope = Scope::from_static("bastion:admin:accounts:read");
    const BASTION_DEVICE: Scope = Scope::from_static("bastion:admin:device");
    const BASTION_AUDIT_APPEND: Scope = Scope::from_static("bastion:admin:audit:append");

    fn is_capability(&self) -> bool {
        [Self::BASTION_DEVICE, Self::BASTION_AUDIT_APPEND].contains(self)
    }

    fn is_reserved(&self) -> bool {
        let admin = ADMIN_NAMESPACE.trim_end_matches(':');
        self.as_str() == admin || self.as_str().starts_with(ADMIN_NAMESPACE)
    }

    fn consent_description(&self) -> Option<&'static str> {
        if *self == Self::BASTION_ACCOUNT {
            return Some("Manage your Bastion account");
        }
        if *self == Self::BASTION_CLIENT_PUBLISHERS {
            return Some("Manage the trusted publishers of the clients you look after");
        }
        self.description()
    }
}

/// What Bastion makes of a [`ScopeSet`].
pub trait BastionScopeSet {
    /// The first [reserved](BastionScope::is_reserved) scope in the set, if there is one.
    fn reserved(&self) -> Option<&Scope>;
}

impl BastionScopeSet for ScopeSet {
    fn reserved(&self) -> Option<&Scope> {
        self.iter().find(|scope| scope.is_reserved())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bastions_own_scopes_are_valid_tokens_in_its_namespace() {
        for scope in [
            Scope::BASTION_ACCOUNT,
            Scope::BASTION_CLIENT_PUBLISHERS,
            Scope::BASTION_CLIENTS,
            Scope::BASTION_ACCOUNTS,
            Scope::BASTION_CLIENTS_READ,
            Scope::BASTION_ACCOUNTS_READ,
            Scope::BASTION_DEVICE,
            Scope::BASTION_AUDIT_APPEND,
        ] {
            assert_eq!(Scope::new(scope.as_str().to_owned()).unwrap(), scope);
            assert!(scope.as_str().starts_with(NAMESPACE));
        }
    }

    #[test]
    fn the_administrative_scopes_are_reserved_and_the_rest_are_not() {
        assert!(Scope::BASTION_CLIENTS.is_reserved());
        assert!(Scope::BASTION_ACCOUNTS.is_reserved());
        assert!(Scope::BASTION_CLIENTS_READ.is_reserved());
        assert!(Scope::BASTION_ACCOUNTS_READ.is_reserved());
        assert!(Scope::BASTION_DEVICE.is_reserved());
        assert!(Scope::BASTION_AUDIT_APPEND.is_reserved());
        assert!(!Scope::BASTION_ACCOUNT.is_reserved(), "self-service");
        assert!(
            !Scope::BASTION_CLIENT_PUBLISHERS.is_reserved(),
            "self-service"
        );
        assert!(!Scope::OPENID.is_reserved());
        assert!(!Scope::EMAIL.is_reserved());
        assert!(!Scope::from_static("publish:library").is_reserved());
    }

    #[test]
    fn the_administrative_scopes_are_all_in_the_admin_namespace() {
        for scope in [
            Scope::BASTION_CLIENTS,
            Scope::BASTION_ACCOUNTS,
            Scope::BASTION_CLIENTS_READ,
            Scope::BASTION_ACCOUNTS_READ,
        ] {
            assert!(scope.as_str().starts_with(ADMIN_NAMESPACE), "{scope}");
        }
        assert!(!Scope::BASTION_ACCOUNT.as_str().starts_with(ADMIN_NAMESPACE));
        assert!(
            !Scope::BASTION_CLIENT_PUBLISHERS
                .as_str()
                .starts_with(ADMIN_NAMESPACE)
        );
    }

    #[test]
    fn the_whole_admin_namespace_is_reserved_even_for_scopes_not_yet_defined() {
        assert!(Scope::from_static("bastion:admin:keys").is_reserved());
        assert!(Scope::from_static("bastion:admin:something-new").is_reserved());
        assert!(Scope::from_static("bastion:admin:clients:read").is_reserved());
        assert!(Scope::from_static("bastion:admin:").is_reserved());
        assert!(
            Scope::from_static("bastion:admin").is_reserved(),
            "the namespace's own name, for an umbrella scope"
        );
    }

    #[test]
    fn only_the_admin_namespace_is_reserved_not_the_rest_of_bastions() {
        assert!(!Scope::from_static("bastion:account").is_reserved());
        assert!(!Scope::from_static("bastion:something-new").is_reserved());
        assert!(!Scope::from_static("bastion:").is_reserved());

        // Near misses are other scopes.
        for other in [
            "bastion:administrator",
            "bastion:accounts",
            "bastion:clients",
            "bastionx:admin:clients",
            "Bastion:admin:clients",
            "admin:clients",
        ] {
            assert!(!Scope::from_static(other).is_reserved(), "{other}");
        }
    }

    #[test]
    fn a_set_reports_its_first_reserved_scope() {
        let set: ScopeSet = "openid bastion:account bastion:admin:clients email"
            .parse()
            .unwrap();
        assert_eq!(set.reserved(), Some(&Scope::BASTION_CLIENTS));

        let set: ScopeSet = "openid email bastion:account".parse().unwrap();
        assert_eq!(set.reserved(), None);
        assert_eq!(ScopeSet::new().reserved(), None);
    }

    #[test]
    fn the_consent_page_describes_the_protocols_scopes_and_bastions() {
        assert_eq!(
            Scope::BASTION_ACCOUNT.consent_description(),
            Some("Manage your Bastion account")
        );
        assert!(
            Scope::BASTION_CLIENT_PUBLISHERS
                .consent_description()
                .is_some()
        );
        assert_eq!(
            Scope::OPENID.consent_description(),
            Scope::OPENID.description()
        );
        assert!(Scope::OPENID.consent_description().is_some());
        assert_eq!(Scope::from_static("publish").consent_description(), None);
    }
}

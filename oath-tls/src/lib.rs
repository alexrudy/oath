//! Choose the TLS crypto provider when more than one backend is compiled in.
//!
//! Cargo features are additive, so a build can enable both `ring` and
//! `aws-lc-rs`. rustls then refuses to pick one and panics when the first TLS
//! configuration is built, unless a provider was installed for the process.

// Depended on only so that this crate's features also select the backend for
// `hyperdriver`, which refuses to compile with TLS and no backend.
use hyperdriver as _;
use rustls::crypto::CryptoProvider;

/// Install this build's crypto provider for the process, unless there is one already.
///
/// `aws-lc-rs` is used when the `tls-aws-lc` feature is enabled, and `ring`
/// otherwise. Call this before building a TLS configuration, including through a
/// default HTTP client. An application which installed its own provider keeps it.
pub fn install_default_provider() {
    if CryptoProvider::get_default().is_none() {
        // This fails only if another thread installed a provider first.
        let _ = provider().install_default();
    }
}

#[cfg(feature = "tls-aws-lc")]
fn provider() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

#[cfg(all(feature = "tls-ring", not(feature = "tls-aws-lc")))]
fn provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

#[cfg(not(any(feature = "tls-ring", feature = "tls-aws-lc")))]
compile_error!("enable at least one of the `tls-ring` and `tls-aws-lc` features");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installs_the_preferred_provider() {
        install_default_provider();
        install_default_provider();

        let installed = CryptoProvider::get_default().expect("a provider is installed");
        assert_eq!(
            format!("{:?}", installed.key_provider),
            format!("{:?}", provider().key_provider)
        );
    }
}

//! Inbound and upstream TLS configuration, certificate loading, and hot reload.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;

pub mod inbound;
pub mod upstream;

pub use inbound::{
    ReloadableTlsConfig, TlsError, build_server_config, load_certs, load_private_key,
};
pub use upstream::build_upstream_connector;

/// Return the explicit `ring` crypto provider pinned by `TECH_STACK.md`.
pub(crate) fn ring_provider() -> Arc<CryptoProvider> {
    #[allow(deprecated)] // reason: ring crypto provider is pinned by TECH_STACK.md
    Arc::new(rustls::crypto::ring::default_provider())
}

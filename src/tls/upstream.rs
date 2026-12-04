//! Upstream HTTPS connector built on `hyper-rustls` with mandatory certificate verification.

use std::time::Duration;

use hyper_rustls::{FixedServerNameResolver, HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::connect::HttpConnector;
use rustls::ClientConfig;
use rustls::RootCertStore;
use rustls_pki_types::ServerName;

use crate::config::model::UpstreamTlsConfig;
use crate::tls::inbound::{TlsError, load_certs};
use crate::tls::ring_provider;

/// Build a pooled `hyper-rustls` connector with mandatory certificate and
/// hostname verification using `webpki-roots` plus an optional `ca_file`.
///
/// Verification cannot be disabled.
///
/// # Errors
///
/// Returns [`TlsError`] if `ca_file` cannot be read/parsed or `server_name`
/// is not a valid DNS name or IP address.
pub fn build_upstream_connector(
    tls: Option<&UpstreamTlsConfig>,
    connect_timeout: Duration,
) -> Result<HttpsConnector<HttpConnector>, TlsError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Some(ca_file) = tls.and_then(|cfg| cfg.ca_file.as_deref()) {
        for cert in load_certs(ca_file)? {
            roots.add(cert)?;
        }
    }

    let client_config = ClientConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();

    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_nodelay(true);
    http.set_connect_timeout(Some(connect_timeout));

    let builder = HttpsConnectorBuilder::new()
        .with_tls_config(client_config)
        .https_or_http();

    let builder = if let Some(name) = tls.and_then(|cfg| cfg.server_name.as_deref()) {
        let server_name = ServerName::try_from(name.to_owned())
            .map_err(|_| TlsError::InvalidServerName(name.to_owned()))?;
        builder.with_server_name_resolver(FixedServerNameResolver::new(server_name))
    } else {
        builder
    };

    Ok(builder.enable_all_versions().wrap_connector(http))
}

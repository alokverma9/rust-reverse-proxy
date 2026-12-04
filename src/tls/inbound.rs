//! Inbound TLS certificate loading, `rustls::ServerConfig` construction, and hot reload.

use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use rustls::ServerConfig;
use rustls::version::{TLS12, TLS13};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use thiserror::Error;
use tokio_rustls::TlsAcceptor;
use tracing::warn;

use crate::config::model::{TlsConfig, TlsMinVersion};
use crate::tls::ring_provider;

/// Errors produced when loading TLS certificates, private keys, or building TLS configs.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TlsError {
    /// Failed to open or stat a TLS file on disk.
    #[error("failed to read TLS {kind} `{}`: {source}", path.display())]
    Io {
        /// Path to the file.
        path: PathBuf,
        /// Human-readable role (`"certificate"`, `"private key"`, `"CA bundle"`).
        kind: &'static str,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Failed to parse PEM data from a TLS file.
    #[error("failed to parse PEM {kind} `{}`: {source}", path.display())]
    Pem {
        /// Path to the file.
        path: PathBuf,
        /// Human-readable role.
        kind: &'static str,
        /// Underlying PEM parsing error.
        #[source]
        source: rustls_pki_types::pem::Error,
    },

    /// Certificate file contained no X.509 certificates.
    #[error("TLS certificate file `{}` contains no certificates", path.display())]
    EmptyCertChain {
        /// Path to the certificate file.
        path: PathBuf,
    },

    /// Private key file is world-writable on Unix.
    #[error("TLS private key `{}` is world-writable (mode {mode:04o}); refusing to load", path.display())]
    WorldWritableKey {
        /// Path to the key file.
        path: PathBuf,
        /// File mode bits (`mode & 0o777`).
        mode: u32,
    },

    /// `rustls` rejected the certificate/key pair or protocol configuration.
    #[error("invalid TLS configuration: {0}")]
    Rustls(#[from] rustls::Error),

    /// Upstream TLS `server_name` is not a valid DNS name or IP address.
    #[error("invalid upstream TLS server_name `{0}`")]
    InvalidServerName(String),
}

/// Load a PEM-encoded X.509 certificate chain from `path`.
///
/// # Errors
///
/// Returns [`TlsError`] if the file cannot be opened, contains invalid PEM,
/// or yields zero certificates.
pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let file = File::open(path).map_err(|source| TlsError::Io {
        path: path.to_path_buf(),
        kind: "certificate",
        source,
    })?;
    let mut reader = BufReader::new(file);
    let mut certs = Vec::new();
    for item in CertificateDer::pem_reader_iter(&mut reader) {
        let cert = item.map_err(|source| TlsError::Pem {
            path: path.to_path_buf(),
            kind: "certificate",
            source,
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(TlsError::EmptyCertChain {
            path: path.to_path_buf(),
        });
    }
    Ok(certs)
}

/// Load a PEM-encoded private key from `path` after checking Unix file permissions.
///
/// Logs a warning if the key is group- or world-readable (`mode & 0o077 != 0`),
/// and returns [`TlsError::WorldWritableKey`] if world-writable (`mode & 0o002 != 0`).
///
/// # Errors
///
/// Returns [`TlsError`] if the file cannot be opened, has unsafe permissions,
/// or does not contain a valid PEM private key.
pub fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, TlsError> {
    let file = File::open(path).map_err(|source| TlsError::Io {
        path: path.to_path_buf(),
        kind: "private key",
        source,
    })?;
    check_key_permissions(&file, path)?;

    let mut reader = BufReader::new(file);
    PrivateKeyDer::from_pem_reader(&mut reader).map_err(|source| TlsError::Pem {
        path: path.to_path_buf(),
        kind: "private key",
        source,
    })
}

fn check_key_permissions(file: &File, path: &Path) -> Result<(), TlsError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = file.metadata() {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o002 != 0 {
                return Err(TlsError::WorldWritableKey {
                    path: path.to_path_buf(),
                    mode,
                });
            }
            if mode & 0o077 != 0 {
                warn!(
                    path = %path.display(),
                    mode = format_args!("{mode:04o}"),
                    "TLS private key has permissive mode; restrict with chmod 600"
                );
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (file, path);
    Ok(())
}

/// Build a hardened `rustls::ServerConfig` from [`TlsConfig`] using the explicit
/// `ring` crypto provider and ALPN `["h2", "http/1.1"]`.
///
/// # Errors
///
/// Returns [`TlsError`] if reading or parsing the certificate/key fails or if
/// the key does not match the leaf certificate.
pub fn build_server_config(cfg: &TlsConfig) -> Result<Arc<ServerConfig>, TlsError> {
    let certs = load_certs(&cfg.cert_file)?;
    let key = load_private_key(&cfg.key_file)?;

    let versions: &[&rustls::SupportedProtocolVersion] = match cfg.min_version {
        TlsMinVersion::V1_2 => &[&TLS13, &TLS12],
        TlsMinVersion::V1_3 => &[&TLS13],
    };

    let provider = ring_provider();
    let mut server_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;

    server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(server_cfg))
}

/// Lock-free, hot-reloadable TLS server configuration backed by [`ArcSwap`].
#[derive(Debug, Clone)]
pub struct ReloadableTlsConfig {
    config: TlsConfig,
    current: Arc<ArcSwap<ServerConfig>>,
}

impl ReloadableTlsConfig {
    /// Load certificates and construct a new [`ReloadableTlsConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] if the initial certificate or key fails to load.
    pub fn new(cfg: &TlsConfig) -> Result<Self, TlsError> {
        let server_cfg = build_server_config(cfg)?;
        Ok(Self {
            config: cfg.clone(),
            current: Arc::new(ArcSwap::new(server_cfg)),
        })
    }

    /// Return a [`TlsAcceptor`] using the latest loaded [`ServerConfig`].
    #[must_use]
    pub fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(self.current.load_full())
    }

    /// Return the configured [`TlsConfig`].
    #[must_use]
    pub fn config(&self) -> &TlsConfig {
        &self.config
    }

    /// Re-read the certificate chain and private key from disk and atomically
    /// swap the active [`ServerConfig`] on success.
    ///
    /// On error, the previous [`ServerConfig`] remains active.
    ///
    /// # Errors
    ///
    /// Returns [`TlsError`] if the new certificate or key cannot be loaded or validated.
    pub fn reload(&self) -> Result<(), TlsError> {
        let next = build_server_config(&self.config)?;
        self.current.store(next);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    use tempfile::TempDir;

    use super::*;

    fn write_test_cert(dir: &TempDir, name: &str) -> (PathBuf, PathBuf) {
        let cert = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        fs::write(&cert_path, cert.cert.pem()).unwrap();
        fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        (cert_path, key_path)
    }

    fn tls_config(cert_file: PathBuf, key_file: PathBuf, min_version: TlsMinVersion) -> TlsConfig {
        TlsConfig {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            cert_file,
            key_file,
            min_version,
            handshake_timeout: Duration::from_secs(5),
            reload_on_sighup: true,
        }
    }

    #[test]
    fn builds_server_config_with_alpn_and_min_version() {
        let dir = TempDir::new().unwrap();
        let (cert, key) = write_test_cert(&dir, "localhost");

        let cfg = tls_config(cert, key, TlsMinVersion::V1_3);
        let server_cfg = build_server_config(&cfg).unwrap();
        assert_eq!(
            server_cfg.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    #[test]
    fn missing_or_garbled_pem_fails_with_clear_error() {
        let dir = TempDir::new().unwrap();
        let missing = tls_config(
            dir.path().join("nope.pem"),
            dir.path().join("key.pem"),
            TlsMinVersion::V1_2,
        );
        assert!(matches!(
            build_server_config(&missing),
            Err(TlsError::Io { .. })
        ));

        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        fs::write(&cert_path, "not a pem").unwrap();
        fs::write(&key_path, "not a key").unwrap();
        let garbled = tls_config(cert_path, key_path, TlsMinVersion::V1_2);
        assert!(matches!(
            build_server_config(&garbled),
            Err(TlsError::EmptyCertChain { .. })
        ));
    }

    #[test]
    fn mismatched_cert_and_key_fail() {
        let dir1 = TempDir::new().unwrap();
        let dir2 = TempDir::new().unwrap();
        let (cert1, _) = write_test_cert(&dir1, "a.example");
        let (_, key2) = write_test_cert(&dir2, "b.example");
        let cfg = tls_config(cert1, key2, TlsMinVersion::V1_2);
        assert!(matches!(
            build_server_config(&cfg),
            Err(TlsError::Rustls(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn world_writable_key_is_refused() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let (cert, key) = write_test_cert(&dir, "localhost");
        fs::set_permissions(&key, fs::Permissions::from_mode(0o666)).unwrap();

        let cfg = tls_config(cert, key, TlsMinVersion::V1_2);
        assert!(matches!(
            build_server_config(&cfg),
            Err(TlsError::WorldWritableKey { .. })
        ));
    }

    #[test]
    fn reloadable_tls_config_keeps_old_on_error() {
        let dir = TempDir::new().unwrap();
        let (cert, key) = write_test_cert(&dir, "localhost");
        let cfg = tls_config(cert.clone(), key.clone(), TlsMinVersion::V1_2);
        let reloadable = ReloadableTlsConfig::new(&cfg).unwrap();

        // Corrupt the key file and attempt reload: must fail and keep working.
        fs::write(&key, "corrupted").unwrap();
        assert!(reloadable.reload().is_err());

        // Replace with a fresh valid cert/key and reload: must succeed.
        let _ = write_test_cert(&dir, "reloaded.example");
        assert!(reloadable.reload().is_ok());
    }
}

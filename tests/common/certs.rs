//! Runtime `rcgen` certificate helpers for TLS integration tests (never committed to disk).
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    missing_docs,
    reason = "integration test support helpers"
)]

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, date_time_ymd};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tempfile::TempDir;

pub struct TestCa {
    pub ca_pem: String,
    pub ca_der: CertificateDer<'static>,
    pub ca_path: PathBuf,
    issuer: Issuer<'static, KeyPair>,
    _dir: Arc<TempDir>,
}

pub struct TestCert {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub cert_pem: String,
    pub key_pem: String,
    pub cert_der: CertificateDer<'static>,
    pub key_der: PrivateKeyDer<'static>,
    _dir: TempDir,
}

impl TestCa {
    pub fn new(cn: &str) -> Self {
        let dir = Arc::new(TempDir::new().unwrap());
        let mut params = CertificateParams::new(vec![cn.to_owned()]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let ca_pem = cert.pem();
        let ca_der = cert.der().clone();
        let ca_path = dir.path().join("ca.pem");
        fs::write(&ca_path, &ca_pem).unwrap();

        let issuer = Issuer::new(params, key);
        Self {
            ca_pem,
            ca_der,
            ca_path,
            issuer,
            _dir: dir,
        }
    }

    pub fn issue_leaf(&self, sans: Vec<String>, expired: bool) -> TestCert {
        let dir = TempDir::new().unwrap();
        let mut params = CertificateParams::new(sans).unwrap();
        if expired {
            params.not_before = date_time_ymd(2019, 1, 1);
            params.not_after = date_time_ymd(2020, 1, 1);
        }
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();

        let cert_pem = cert.pem();
        let key_pem = key.serialize_pem();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        fs::write(&cert_path, &cert_pem).unwrap();
        fs::write(&key_path, &key_pem).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let cert_der = cert.der().clone();
        let key_der = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();

        TestCert {
            cert_path,
            key_path,
            cert_pem,
            key_pem,
            cert_der,
            key_der,
            _dir: dir,
        }
    }
}

//! Integration tests for inbound TLS termination, ALPN HTTP/2, protocol floor,
//! startup key errors, handshake timeout, and certificate hot reload.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test assertions"
)]

mod common;

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::certs::TestCa;
use common::{BackendMode, EchoPayload, TestBackend, base_proxy_config, shutdown_proxy};
use ferrogate::config::model::{TlsConfig, TlsMinVersion};
use ferrogate::server::{StartupError, start_proxy};
use ferrogate::tls::TlsError;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::RootCertStore;
use rustls::version::{TLS12, TLS13};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)] // reason: ring crypto provider is pinned by TECH_STACK.md
    Arc::new(rustls::crypto::ring::default_provider())
}

fn client_connector(
    ca: &TestCa,
    versions: &[&'static rustls::SupportedProtocolVersion],
    alpn: Vec<Vec<u8>>,
) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(ca.ca_der.clone()).unwrap();

    let mut cfg = rustls::ClientConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    TlsConnector::from(Arc::new(cfg))
}

fn tls_proxy_config(
    backend_url: &str,
    cert_path: std::path::PathBuf,
    key_path: std::path::PathBuf,
    min_version: TlsMinVersion,
    handshake_timeout: Duration,
) -> ferrogate::Config {
    let mut cfg = base_proxy_config(backend_url);
    cfg.tls = Some(TlsConfig {
        listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        cert_file: cert_path,
        key_file: key_path,
        min_version,
        handshake_timeout,
        reload_on_sighup: true,
    });
    cfg
}

#[tokio::test]
async fn https_http1_and_alpn_http2_handshake_succeed() {
    let ca = TestCa::new("Inbound Test CA");
    let leaf = ca.issue_leaf(vec!["localhost".to_owned()], false);

    let backend = TestBackend::start(BackendMode::Echo);
    let cfg = tls_proxy_config(
        &format!("http://{}", backend.addr),
        leaf.cert_path.clone(),
        leaf.key_path.clone(),
        TlsMinVersion::V1_2,
        Duration::from_secs(5),
    );
    let cancel = CancellationToken::new();
    let running = start_proxy(&cfg, &cancel).unwrap();
    let tls_addr = running.tls_listen_addr.unwrap();

    // 1. HTTP/1.1 over TLS
    let h1_connector = client_connector(&ca, &[&TLS13, &TLS12], vec![b"http/1.1".to_vec()]);
    let tcp = TcpStream::connect(tls_addr).await.unwrap();
    let tls_stream = h1_connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(
        tls_stream.get_ref().1.alpn_protocol(),
        Some(&b"http/1.1"[..])
    );

    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .uri("/hello-h1")
        .header("host", "localhost")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let echo: EchoPayload = serde_json::from_slice(&body).unwrap();
    assert_eq!(echo.path, "/hello-h1");
    assert_eq!(
        echo.headers.get("x-forwarded-proto").unwrap(),
        &vec!["https".to_owned()]
    );

    // 2. HTTP/2 via ALPN
    let h2_connector = client_connector(&ca, &[&TLS13, &TLS12], vec![b"h2".to_vec()]);
    let tcp2 = TcpStream::connect(tls_addr).await.unwrap();
    let tls_stream2 = h2_connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp2)
        .await
        .unwrap();
    assert_eq!(tls_stream2.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));

    let (mut h2_sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream2))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let req2 = Request::builder()
        .uri("https://localhost/hello-h2")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp2 = h2_sender.send_request(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let body2 = resp2.into_body().collect().await.unwrap().to_bytes();
    let echo2: EchoPayload = serde_json::from_slice(&body2).unwrap();
    assert_eq!(echo2.path, "/hello-h2");
    assert_eq!(
        echo2.headers.get("x-forwarded-proto").unwrap(),
        &vec!["https".to_owned()]
    );

    shutdown_proxy(running, cancel).await;
    backend.shutdown().await;
}

#[tokio::test]
async fn tls_1_2_refused_when_min_version_is_1_3() {
    let ca = TestCa::new("TLS 1.3 Test CA");
    let leaf = ca.issue_leaf(vec!["localhost".to_owned()], false);

    let backend = TestBackend::start(BackendMode::Echo);
    let cfg = tls_proxy_config(
        &format!("http://{}", backend.addr),
        leaf.cert_path.clone(),
        leaf.key_path.clone(),
        TlsMinVersion::V1_3,
        Duration::from_secs(5),
    );
    let cancel = CancellationToken::new();
    let running = start_proxy(&cfg, &cancel).unwrap();
    let tls_addr = running.tls_listen_addr.unwrap();

    let tls12_only = client_connector(&ca, &[&TLS12], vec![b"http/1.1".to_vec()]);
    let tcp = TcpStream::connect(tls_addr).await.unwrap();
    let res = tls12_only
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await;
    assert!(
        res.is_err(),
        "TLS 1.2 must be rejected when min_version=1.3"
    );

    shutdown_proxy(running, cancel).await;
    backend.shutdown().await;
}

#[tokio::test]
async fn missing_or_garbled_key_fails_at_startup() {
    let ca = TestCa::new("Startup Error CA");
    let leaf = ca.issue_leaf(vec!["localhost".to_owned()], false);
    let backend = TestBackend::start(BackendMode::Echo);
    let cancel = CancellationToken::new();

    // Missing key file
    let missing_cfg = tls_proxy_config(
        &format!("http://{}", backend.addr),
        leaf.cert_path.clone(),
        leaf.key_path.with_file_name("does-not-exist.pem"),
        TlsMinVersion::V1_2,
        Duration::from_secs(5),
    );
    let err = start_proxy(&missing_cfg, &cancel).unwrap_err();
    assert!(matches!(err, StartupError::Tls(TlsError::Io { .. })));

    // Garbled key file
    fs::write(&leaf.key_path, "not valid pem key material").unwrap();
    let garbled_cfg = tls_proxy_config(
        &format!("http://{}", backend.addr),
        leaf.cert_path.clone(),
        leaf.key_path.clone(),
        TlsMinVersion::V1_2,
        Duration::from_secs(5),
    );
    let err = start_proxy(&garbled_cfg, &cancel).unwrap_err();
    assert!(matches!(err, StartupError::Tls(TlsError::Pem { .. })));

    backend.shutdown().await;
}

#[tokio::test]
async fn tls_handshake_timeout_closes_stalled_client() {
    let ca = TestCa::new("Timeout CA");
    let leaf = ca.issue_leaf(vec!["localhost".to_owned()], false);
    let backend = TestBackend::start(BackendMode::Echo);

    let cfg = tls_proxy_config(
        &format!("http://{}", backend.addr),
        leaf.cert_path.clone(),
        leaf.key_path.clone(),
        TlsMinVersion::V1_2,
        Duration::from_millis(80),
    );
    let cancel = CancellationToken::new();
    let running = start_proxy(&cfg, &cancel).unwrap();
    let tls_addr = running.tls_listen_addr.unwrap();

    let mut tcp = TcpStream::connect(tls_addr).await.unwrap();
    // Send partial non-TLS bytes or nothing and wait for server to close.
    tcp.write_all(b"\x16\x03\x01").await.unwrap();
    let mut buf = [0_u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), tcp.read(&mut buf))
        .await
        .expect("stalled TLS handshake should time out promptly")
        .unwrap();
    assert_eq!(n, 0);

    shutdown_proxy(running, cancel).await;
    backend.shutdown().await;
}

#[tokio::test]
async fn tls_certificate_hot_reload_serves_new_cert() {
    let ca = TestCa::new("Reload CA");
    let leaf1 = ca.issue_leaf(vec!["first.example".to_owned()], false);
    let leaf2 = ca.issue_leaf(vec!["second.example".to_owned()], false);

    let backend = TestBackend::start(BackendMode::Echo);
    let cfg = tls_proxy_config(
        &format!("http://{}", backend.addr),
        leaf1.cert_path.clone(),
        leaf1.key_path.clone(),
        TlsMinVersion::V1_2,
        Duration::from_secs(5),
    );
    let cancel = CancellationToken::new();
    let running = start_proxy(&cfg, &cancel).unwrap();
    let tls_addr = running.tls_listen_addr.unwrap();

    let connector = client_connector(&ca, &[&TLS13, &TLS12], vec![b"http/1.1".to_vec()]);

    // Before reload: second.example fails verification
    let tcp1 = TcpStream::connect(tls_addr).await.unwrap();
    assert!(
        connector
            .connect(ServerName::try_from("second.example").unwrap(), tcp1)
            .await
            .is_err()
    );

    // Swap cert/key files on disk and reload
    fs::write(&leaf1.cert_path, &leaf2.cert_pem).unwrap();
    fs::write(&leaf1.key_path, &leaf2.key_pem).unwrap();
    running.tls_config.as_ref().unwrap().reload().unwrap();

    // After reload: second.example succeeds
    let tcp2 = TcpStream::connect(tls_addr).await.unwrap();
    assert!(
        connector
            .connect(ServerName::try_from("second.example").unwrap(), tcp2)
            .await
            .is_ok()
    );

    shutdown_proxy(running, cancel).await;
    backend.shutdown().await;
}

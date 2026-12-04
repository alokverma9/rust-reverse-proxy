//! Integration tests for mandatory upstream HTTPS certificate and hostname verification.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test assertions"
)]

mod common;

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use common::certs::{TestCa, TestCert};
use common::{base_proxy_config, send_request, shutdown_proxy};
use ferrogate::config::model::UpstreamTlsConfig;
use ferrogate::server::{bind_tcp_listener, start_proxy};
use http::{Request, Response, StatusCode};
use http_body_util::{Empty, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

struct TestHttpsBackend {
    url: String,
    cancel: CancellationToken,
    tracker: TaskTracker,
    accept_task: tokio::task::JoinHandle<()>,
}

impl TestHttpsBackend {
    fn start(cert: &TestCert) -> Self {
        #[allow(deprecated)] // reason: ring crypto provider is pinned by TECH_STACK.md
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert_der.clone()], cert.key_der.clone_key())
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener =
            bind_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let tracker = TaskTracker::new();

        let loop_cancel = cancel.clone();
        let loop_tracker = tracker.clone();
        let accept_task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    () = loop_cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((tcp, _)) = accepted else {
                    break;
                };
                let acceptor = acceptor.clone();
                let conn_cancel = loop_cancel.clone();
                loop_tracker.spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let svc = service_fn(|req: Request<Incoming>| async move {
                        let body = format!("https-ok:{}", req.uri().path());
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
                    });
                    let conn = http1::Builder::new().serve_connection(TokioIo::new(tls), svc);
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = conn.as_mut() => {}
                        () = conn_cancel.cancelled() => {
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                        }
                    }
                });
            }
        });

        Self {
            url: format!("https://127.0.0.1:{}", addr.port()),
            cancel,
            tracker,
            accept_task,
        }
    }

    async fn shutdown(self) {
        self.cancel.cancel();
        let _ = self.accept_task.await;
        self.tracker.close();
        self.tracker.wait().await;
    }
}

fn upstream_tls_proxy_config(
    backend_url: &str,
    tls: Option<UpstreamTlsConfig>,
) -> ferrogate::Config {
    let mut cfg = base_proxy_config(backend_url);
    cfg.upstreams[0].tls = tls;
    cfg
}

async fn get_path(addr: SocketAddr, path: &str) -> (StatusCode, Bytes) {
    let req = Request::builder()
        .uri(path)
        .header("host", "localhost")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let (status, _, body) = send_request(addr, req).await;
    (status, body)
}

#[tokio::test]
async fn https_upstream_succeeds_with_matching_ca_and_server_name() {
    let ca = TestCa::new("Upstream Root CA");
    let cert = ca.issue_leaf(vec!["backend.internal".to_owned()], false);
    let backend = TestHttpsBackend::start(&cert);

    let cfg = upstream_tls_proxy_config(
        &backend.url,
        Some(UpstreamTlsConfig {
            ca_file: Some(ca.ca_path.clone()),
            server_name: Some("backend.internal".to_owned()),
        }),
    );
    let cancel = CancellationToken::new();
    let running = start_proxy(&cfg, &cancel).unwrap();

    let (status, body) = get_path(running.listen_addr, "/secure").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, Bytes::from_static(b"https-ok:/secure"));

    shutdown_proxy(running, cancel).await;
    backend.shutdown().await;
}

#[tokio::test]
async fn https_upstream_rejects_wrong_ca() {
    let backend_ca = TestCa::new("Backend CA");
    let untrusted_ca = TestCa::new("Different CA");
    let cert = backend_ca.issue_leaf(vec!["backend.internal".to_owned()], false);
    let backend = TestHttpsBackend::start(&cert);

    // Proxy trusts untrusted_ca, not backend_ca -> must reject with 502.
    let cfg = upstream_tls_proxy_config(
        &backend.url,
        Some(UpstreamTlsConfig {
            ca_file: Some(untrusted_ca.ca_path.clone()),
            server_name: Some("backend.internal".to_owned()),
        }),
    );
    let cancel = CancellationToken::new();
    let running = start_proxy(&cfg, &cancel).unwrap();

    let (status, _) = get_path(running.listen_addr, "/secure").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    shutdown_proxy(running, cancel).await;
    backend.shutdown().await;
}

#[tokio::test]
async fn https_upstream_rejects_expired_cert() {
    let ca = TestCa::new("Expired Test CA");
    let expired_cert = ca.issue_leaf(vec!["backend.internal".to_owned()], true);
    let backend = TestHttpsBackend::start(&expired_cert);

    let cfg = upstream_tls_proxy_config(
        &backend.url,
        Some(UpstreamTlsConfig {
            ca_file: Some(ca.ca_path.clone()),
            server_name: Some("backend.internal".to_owned()),
        }),
    );
    let cancel = CancellationToken::new();
    let running = start_proxy(&cfg, &cancel).unwrap();

    let (status, _) = get_path(running.listen_addr, "/secure").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    shutdown_proxy(running, cancel).await;
    backend.shutdown().await;
}

#[tokio::test]
async fn https_upstream_rejects_hostname_mismatch() {
    let ca = TestCa::new("Hostname Test CA");
    let cert = ca.issue_leaf(vec!["other.internal".to_owned()], false);
    let backend = TestHttpsBackend::start(&cert);

    let cfg = upstream_tls_proxy_config(
        &backend.url,
        Some(UpstreamTlsConfig {
            ca_file: Some(ca.ca_path.clone()),
            server_name: Some("backend.internal".to_owned()),
        }),
    );
    let cancel = CancellationToken::new();
    let running = start_proxy(&cfg, &cancel).unwrap();

    let (status, _) = get_path(running.listen_addr, "/secure").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    shutdown_proxy(running, cancel).await;
    backend.shutdown().await;
}

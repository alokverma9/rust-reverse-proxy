//! Integration tests for API-key authentication, secret-free logging,
//! and policy chain ordering (`auth -> rate_limit -> transform`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    missing_docs,
    reason = "integration tests"
)]

mod common;

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use ferrogate::config::Config;
use ferrogate::config::model::{
    ApiKeyEntry, AuthConfig, AuthType, BackendConfig, CircuitBreakerConfig, HealthCheckConfig,
    LbAlgorithm, PoolConfig, RateLimitConfig, RetryConfig, RouteConfig, TimeoutOverrides,
    TransformConfig, UpstreamConfig,
};
use http::{Request, StatusCode};
use http_body_util::Empty;
use sha2::{Digest, Sha256};
use tracing_subscriber::fmt::MakeWriter;

use common::{BackendMode, EchoPayload, TestBackend, TestProxy, send_request};

fn sha256_hex(raw: &str) -> String {
    let digest: [u8; 32] = Sha256::digest(raw.as_bytes()).into();
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[derive(Clone)]
struct SharedLogBuffer(Arc<Mutex<Vec<u8>>>);

struct BufferWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for BufferWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self.0.lock().unwrap();
        guard.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for SharedLogBuffer {
    type Writer = BufferWriter;

    fn make_writer(&'a self) -> Self::Writer {
        BufferWriter(Arc::clone(&self.0))
    }
}

fn auth_config(
    backend_addr: SocketAddr,
    header: &str,
    raw_key: &str,
    rate_limit: Option<RateLimitConfig>,
) -> Config {
    let mut cfg = Config::default();
    cfg.server.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.logging.access_log = true;
    cfg.upstreams = vec![UpstreamConfig {
        name: "app".to_owned(),
        algorithm: LbAlgorithm::RoundRobin,
        backends: vec![BackendConfig {
            url: format!("http://{backend_addr}"),
            weight: Some(1),
        }],
        timeouts: TimeoutOverrides::default(),
        pool: PoolConfig::default(),
        tls: None,
        health_check: HealthCheckConfig::default(),
        circuit_breaker: CircuitBreakerConfig::default(),
        retry: RetryConfig::default(),
    }];
    cfg.routes = vec![RouteConfig {
        name: "api".to_owned(),
        host: None,
        path_prefix: "/".to_owned(),
        upstream: "app".to_owned(),
        strip_prefix: None,
        rewrite_prefix: None,
        max_request_body_bytes: None,
        timeouts: TimeoutOverrides::default(),
        rate_limit,
        auth: Some(AuthConfig {
            kind: AuthType::ApiKey,
            header: header.to_owned(),
            keys: vec![ApiKeyEntry {
                name: "partner-a".to_owned(),
                sha256: sha256_hex(raw_key),
            }],
        }),
        transform: TransformConfig::default(),
    }];
    cfg
}

#[tokio::test]
async fn api_key_auth_enforces_401_and_allows_valid_key() {
    let backend = TestBackend::start(BackendMode::Echo);
    let secret = "fg_live_canary_secret_9876543210abcdef";
    let cfg = auth_config(backend.addr, "X-Custom-Key", secret, None);
    let proxy = TestProxy::start_with_config(&cfg);

    // Missing key -> 401
    let req_missing = Request::builder()
        .uri("/data")
        .header("host", "localhost")
        .body(Empty::<Bytes>::new())
        .unwrap();
    assert_eq!(
        send_request(proxy.addr, req_missing).await.0,
        StatusCode::UNAUTHORIZED
    );

    // Wrong key -> 401
    let req_wrong = Request::builder()
        .uri("/data")
        .header("host", "localhost")
        .header("x-custom-key", "wrong-secret")
        .body(Empty::<Bytes>::new())
        .unwrap();
    assert_eq!(
        send_request(proxy.addr, req_wrong).await.0,
        StatusCode::UNAUTHORIZED
    );

    // Valid key -> 200
    let req_ok = Request::builder()
        .uri("/data")
        .header("host", "localhost")
        .header("x-custom-key", secret)
        .body(Empty::<Bytes>::new())
        .unwrap();
    let (status, _, body) = send_request(proxy.addr, req_ok).await;
    assert_eq!(status, StatusCode::OK);
    let echo: EchoPayload = serde_json::from_slice(&body).unwrap();
    assert_eq!(echo.path, "/data");

    proxy.shutdown().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn auth_failure_logs_never_contain_secret_key() {
    let backend = TestBackend::start(BackendMode::Echo);
    let valid_secret = "fg_live_valid_secret_canary_000111222";
    let invalid_canary = "fg_live_attacker_canary_999888777";
    let cfg = auth_config(backend.addr, "X-Api-Key", valid_secret, None);

    let log_buf = SharedLogBuffer(Arc::new(Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(log_buf.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let proxy = TestProxy::start_with_config(&cfg);

    let req_bad = Request::builder()
        .uri("/secret-check")
        .header("host", "localhost")
        .header("x-api-key", invalid_canary)
        .body(Empty::<Bytes>::new())
        .unwrap();
    assert_eq!(
        send_request(proxy.addr, req_bad).await.0,
        StatusCode::UNAUTHORIZED
    );

    let req_good = Request::builder()
        .uri("/secret-check")
        .header("host", "localhost")
        .header("x-api-key", valid_secret)
        .body(Empty::<Bytes>::new())
        .unwrap();
    assert_eq!(send_request(proxy.addr, req_good).await.0, StatusCode::OK);

    proxy.shutdown().await;
    backend.shutdown().await;

    let logs = String::from_utf8(log_buf.0.lock().unwrap().clone()).unwrap();
    assert!(
        !logs.contains(valid_secret),
        "valid secret leaked in logs: {logs}"
    );
    assert!(
        !logs.contains(invalid_canary),
        "presented key leaked in logs: {logs}"
    );
}

#[tokio::test]
async fn policy_chain_short_circuits_auth_before_rate_limit() {
    let backend = TestBackend::start(BackendMode::Echo);
    let secret = "fg_live_order_test_key_1234567890";
    let cfg = auth_config(
        backend.addr,
        "X-Api-Key",
        secret,
        Some(RateLimitConfig {
            requests_per_second: 1,
            burst: Some(1),
            key: "client_ip".to_owned(),
            max_tracked_keys: 1_000,
        }),
    );
    let proxy = TestProxy::start_with_config(&cfg);

    // Flood with 5 unauthenticated requests. They must all get 401 and must NOT
    // consume the 1-token rate-limit bucket!
    for _ in 0..5 {
        let req = Request::builder()
            .uri("/check")
            .header("host", "localhost")
            .body(Empty::<Bytes>::new())
            .unwrap();
        assert_eq!(
            send_request(proxy.addr, req).await.0,
            StatusCode::UNAUTHORIZED
        );
    }

    // First authenticated request must still succeed (200), proving auth ran first.
    let req_ok = Request::builder()
        .uri("/check")
        .header("host", "localhost")
        .header("x-api-key", secret)
        .body(Empty::<Bytes>::new())
        .unwrap();
    assert_eq!(send_request(proxy.addr, req_ok).await.0, StatusCode::OK);

    // Second authenticated request hits the 1-burst rate limit -> 429.
    let req_limited = Request::builder()
        .uri("/check")
        .header("host", "localhost")
        .header("x-api-key", secret)
        .body(Empty::<Bytes>::new())
        .unwrap();
    assert_eq!(
        send_request(proxy.addr, req_limited).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );

    proxy.shutdown().await;
    backend.shutdown().await;
}

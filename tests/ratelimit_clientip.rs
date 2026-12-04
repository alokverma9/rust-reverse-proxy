//! Integration tests for client-IP resolution and rate limiting.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    missing_docs,
    reason = "integration tests"
)]

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use bytes::Bytes;
use ferrogate::config::Config;
use ferrogate::config::model::{
    BackendConfig, CircuitBreakerConfig, HealthCheckConfig, LbAlgorithm, PoolConfig,
    RateLimitConfig, RetryConfig, RouteConfig, TimeoutOverrides, TransformConfig, UpstreamConfig,
};
use http::{Request, StatusCode};
use http_body_util::Empty;

use common::{BackendMode, TestBackend, TestProxy, send_request};

fn base_config(
    backend_addr: SocketAddr,
    trusted_proxies: Vec<&str>,
    rl: RateLimitConfig,
) -> Config {
    let mut cfg = Config::default();
    cfg.server.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.server.trusted_proxies = trusted_proxies
        .into_iter()
        .map(|s| s.parse().unwrap())
        .collect();
    cfg.logging.access_log = false;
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
        rate_limit: Some(rl),
        auth: None,
        transform: TransformConfig::default(),
    }];
    cfg
}

#[tokio::test]
async fn untrusted_peer_xff_spoofing_is_ignored_by_rate_limiter() {
    let backend = TestBackend::start(BackendMode::Echo);
    let cfg = base_config(
        backend.addr,
        vec!["10.0.0.0/8"], // 127.0.0.1 is NOT trusted
        RateLimitConfig {
            requests_per_second: 1,
            burst: Some(2),
            key: "client_ip".to_owned(),
            max_tracked_keys: 1_000,
        },
    );
    let proxy = TestProxy::start_with_config(&cfg);

    // Attacker varies X-Forwarded-For on every request, but peer is untrusted 127.0.0.1.
    for i in 1..=2 {
        let req = Request::builder()
            .uri("/hello")
            .header("host", "localhost")
            .header("x-forwarded-for", format!("198.51.100.{i}"))
            .body(Empty::<Bytes>::new())
            .unwrap();
        let (status, _, _) = send_request(proxy.addr, req).await;
        assert_eq!(status, StatusCode::OK);
    }

    let req3 = Request::builder()
        .uri("/hello")
        .header("host", "localhost")
        .header("x-forwarded-for", "198.51.100.99")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let (status3, headers3, _) = send_request(proxy.addr, req3).await;
    assert_eq!(status3, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers3.contains_key("retry-after"));

    proxy.shutdown().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn trusted_proxy_uses_rightmost_untrusted_hop_for_rate_limit() {
    let backend = TestBackend::start(BackendMode::Echo);
    let cfg = base_config(
        backend.addr,
        vec!["127.0.0.1/32", "10.0.0.0/8"],
        RateLimitConfig {
            requests_per_second: 1,
            burst: Some(1),
            key: "client_ip".to_owned(),
            max_tracked_keys: 1_000,
        },
    );
    let proxy = TestProxy::start_with_config(&cfg);

    // Client A behind trusted proxy 10.0.0.5
    let req_a1 = Request::builder()
        .uri("/a1")
        .header("host", "localhost")
        .header("x-forwarded-for", "198.51.100.1, 203.0.113.10, 10.0.0.5")
        .body(Empty::<Bytes>::new())
        .unwrap();
    assert_eq!(send_request(proxy.addr, req_a1).await.0, StatusCode::OK);

    // Same client A (even with a different spoofed left hop) is rate limited
    let req_a2 = Request::builder()
        .uri("/a2")
        .header("host", "localhost")
        .header("x-forwarded-for", "198.51.100.2, 203.0.113.10, 10.0.0.9")
        .body(Empty::<Bytes>::new())
        .unwrap();
    assert_eq!(
        send_request(proxy.addr, req_a2).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );

    // Different client B (203.0.113.20) is allowed
    let req_b = Request::builder()
        .uri("/b")
        .header("host", "localhost")
        .header("x-forwarded-for", "203.0.113.20, 10.0.0.5")
        .body(Empty::<Bytes>::new())
        .unwrap();
    assert_eq!(send_request(proxy.addr, req_b).await.0, StatusCode::OK);

    proxy.shutdown().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn header_key_rate_limit_partitions_by_header() {
    let backend = TestBackend::start(BackendMode::Echo);
    let cfg = base_config(
        backend.addr,
        vec![],
        RateLimitConfig {
            requests_per_second: 1,
            burst: Some(1),
            key: "header:X-Tenant-Id".to_owned(),
            max_tracked_keys: 1_000,
        },
    );
    let proxy = TestProxy::start_with_config(&cfg);

    let req_t1 = Request::builder()
        .uri("/test")
        .header("host", "localhost")
        .header("x-tenant-id", "alpha")
        .body(Empty::<Bytes>::new())
        .unwrap();
    assert_eq!(send_request(proxy.addr, req_t1).await.0, StatusCode::OK);

    let req_t1_again = Request::builder()
        .uri("/test")
        .header("host", "localhost")
        .header("x-tenant-id", "alpha")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let (status, headers, _) = send_request(proxy.addr, req_t1_again).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let retry_after: u64 = headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!(retry_after >= 1);

    let req_t2 = Request::builder()
        .uri("/test")
        .header("host", "localhost")
        .header("x-tenant-id", "beta")
        .body(Empty::<Bytes>::new())
        .unwrap();
    assert_eq!(send_request(proxy.addr, req_t2).await.0, StatusCode::OK);

    proxy.shutdown().await;
    backend.shutdown().await;
}

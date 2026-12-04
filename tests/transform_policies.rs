//! Integration tests for request/response header and path transforms.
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
    RequestHeaderTransform, ResponseHeaderTransform, RetryConfig, RouteConfig, TimeoutOverrides,
    TransformConfig, UpstreamConfig,
};
use http::{Request, StatusCode};
use http_body_util::Empty;

use common::{BackendMode, EchoPayload, TestBackend, TestProxy, send_request};

#[tokio::test]
async fn header_and_path_transforms_work_end_to_end() {
    let backend = TestBackend::start(BackendMode::Echo);
    let mut cfg = Config::default();
    cfg.server.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.logging.access_log = false;
    cfg.upstreams = vec![UpstreamConfig {
        name: "app".to_owned(),
        algorithm: LbAlgorithm::RoundRobin,
        backends: vec![BackendConfig {
            url: format!("http://{}", backend.addr),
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
        name: "v1".to_owned(),
        host: None,
        path_prefix: "/api/v1".to_owned(),
        upstream: "app".to_owned(),
        strip_prefix: Some("/api/v1".to_owned()),
        rewrite_prefix: Some("/v2".to_owned()),
        max_request_body_bytes: None,
        timeouts: TimeoutOverrides::default(),
        rate_limit: None,
        auth: None,
        transform: TransformConfig {
            request_headers: RequestHeaderTransform {
                set: [("X-Gateway".to_owned(), "ferrogate".to_owned())]
                    .into_iter()
                    .collect(),
                add: [("X-Trace".to_owned(), "added".to_owned())]
                    .into_iter()
                    .collect(),
                remove: vec!["X-Debug".to_owned()],
            },
            response_headers: ResponseHeaderTransform {
                set: [("X-Served-By".to_owned(), "ferrogate-gw".to_owned())]
                    .into_iter()
                    .collect(),
                remove: vec!["Content-Type".to_owned()],
            },
        },
    }];

    let proxy = TestProxy::start_with_config(&cfg);

    // Even if client tries `Connection: X-Gateway` to strip our transform header,
    // hop-by-hop stripping happens BEFORE transforms (SEC-07).
    let req = Request::builder()
        .uri("/api/v1/users?active=true")
        .header("host", "localhost")
        .header("connection", "X-Gateway")
        .header("x-debug", "secret-debug")
        .header("x-trace", "initial")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let (status, headers, body) = send_request(proxy.addr, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-served-by"], "ferrogate-gw");
    assert!(!headers.contains_key("content-type"));

    let echo: EchoPayload = serde_json::from_slice(&body).unwrap();
    assert_eq!(echo.path, "/v2/users");
    assert_eq!(echo.query.as_deref(), Some("active=true"));
    assert_eq!(echo.headers["x-gateway"], vec!["ferrogate"]);
    assert!(!echo.headers.contains_key("x-debug"));
    assert_eq!(echo.headers["x-trace"], vec!["initial", "added"]);

    proxy.shutdown().await;
    backend.shutdown().await;
}

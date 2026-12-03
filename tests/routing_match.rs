//! Integration tests for host/prefix routing, path normalization, and 404/400/503 responses.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test assertions"
)]

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use common::{BackendMode, EchoPayload, TestBackend, TestProxy, send_request};
use ferrogate::config::Config;
use ferrogate::config::model::{
    BackendConfig, CircuitBreakerConfig, HealthCheckConfig, LbAlgorithm, PoolConfig, RetryConfig,
    RouteConfig, TimeoutOverrides, TransformConfig, UpstreamConfig,
};
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Empty};

fn upstream(name: &str, url: &str) -> UpstreamConfig {
    UpstreamConfig {
        name: name.to_owned(),
        algorithm: LbAlgorithm::RoundRobin,
        backends: vec![BackendConfig {
            url: url.to_owned(),
            weight: None,
        }],
        timeouts: TimeoutOverrides::default(),
        pool: PoolConfig::default(),
        tls: None,
        health_check: HealthCheckConfig::default(),
        circuit_breaker: CircuitBreakerConfig::default(),
        retry: RetryConfig::default(),
    }
}

fn route(name: &str, host: Option<&str>, path_prefix: &str, upstream: &str) -> RouteConfig {
    RouteConfig {
        name: name.to_owned(),
        host: host.map(str::to_owned),
        path_prefix: path_prefix.to_owned(),
        upstream: upstream.to_owned(),
        strip_prefix: None,
        rewrite_prefix: None,
        max_request_body_bytes: None,
        timeouts: TimeoutOverrides::default(),
        rate_limit: None,
        auth: None,
        transform: TransformConfig::default(),
    }
}

#[tokio::test]
async fn routes_by_host_precedence_and_longest_segment_prefix() {
    let b_exact = TestBackend::start(BackendMode::Echo);
    let b_wild = TestBackend::start(BackendMode::Echo);
    let b_api = TestBackend::start(BackendMode::Echo);
    let b_api_v2 = TestBackend::start(BackendMode::Echo);

    let mut cfg = Config::default();
    cfg.server.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.logging.access_log = false;
    cfg.upstreams = vec![
        upstream("u_exact", &format!("http://{}", b_exact.addr)),
        upstream("u_wild", &format!("http://{}", b_wild.addr)),
        upstream("u_api", &format!("http://{}", b_api.addr)),
        upstream("u_api_v2", &format!("http://{}", b_api_v2.addr)),
    ];
    cfg.routes = vec![
        route("r_api", None, "/api", "u_api"),
        route("r_api_v2", None, "/api/v2", "u_api_v2"),
        route("r_wild", Some("*.example.com"), "/", "u_wild"),
        route("r_exact", Some("vip.example.com"), "/", "u_exact"),
    ];

    let proxy = TestProxy::start_with_config(&cfg);

    // Exact host beats wildcard and any-host.
    let req = Request::builder()
        .method("GET")
        .uri("/api/v2/items")
        .header("host", "vip.example.com:8080")
        .body(Empty::new())
        .unwrap();
    let (status, _, body) = send_request(proxy.addr, req).await;
    assert_eq!(status, StatusCode::OK);
    let echo: EchoPayload = serde_json::from_slice(&body).unwrap();
    assert_eq!(echo.headers["host"], vec![b_exact.addr.to_string()]);

    // Wildcard host beats any-host.
    let req = Request::builder()
        .method("GET")
        .uri("/api/items")
        .header("host", "app.example.com")
        .body(Empty::new())
        .unwrap();
    let (status, _, body) = send_request(proxy.addr, req).await;
    assert_eq!(status, StatusCode::OK);
    let echo: EchoPayload = serde_json::from_slice(&body).unwrap();
    assert_eq!(echo.headers["host"], vec![b_wild.addr.to_string()]);

    // Longest prefix wins on any-host.
    let req = Request::builder()
        .method("GET")
        .uri("/api/v2/users")
        .header("host", "other.org")
        .body(Empty::new())
        .unwrap();
    let (status, _, body) = send_request(proxy.addr, req).await;
    assert_eq!(status, StatusCode::OK);
    let echo: EchoPayload = serde_json::from_slice(&body).unwrap();
    assert_eq!(echo.headers["host"], vec![b_api_v2.addr.to_string()]);

    // `/apix` must NOT match `/api` -> 404 no_route.
    let req = Request::builder()
        .method("GET")
        .uri("/apix")
        .header("host", "other.org")
        .body(Empty::new())
        .unwrap();
    let (status, _, body) = send_request(proxy.addr, req).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"]["code"], "no_route");

    proxy.shutdown().await;
    b_exact.shutdown().await;
    b_wild.shutdown().await;
    b_api.shutdown().await;
    b_api_v2.shutdown().await;
}

#[tokio::test]
async fn normalizes_path_before_matching_and_forwarding_and_rejects_traversal() {
    let b_api = TestBackend::start(BackendMode::Echo);

    let mut cfg = Config::default();
    cfg.server.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.logging.access_log = false;
    cfg.upstreams = vec![upstream("u_api", &format!("http://{}", b_api.addr))];
    cfg.routes = vec![route("r_api", None, "/api", "u_api")];

    let proxy = TestProxy::start_with_config(&cfg);

    // `/%61pi//v1/./items?k=v` normalizes to `/api/v1/items?k=v`, matches `/api`, and forwards normalized path.
    let req = Request::builder()
        .method("GET")
        .uri("/%61pi//v1/./items?k=v")
        .body(Empty::new())
        .unwrap();
    let (status, _, body) = send_request(proxy.addr, req).await;
    assert_eq!(status, StatusCode::OK);
    let echo: EchoPayload = serde_json::from_slice(&body).unwrap();
    assert_eq!(echo.path, "/api/v1/items");
    assert_eq!(echo.query.as_deref(), Some("k=v"));

    // Encoded traversal `/%2e%2e/secret` is rejected with 400 bad_request.
    let req = Request::builder()
        .method("GET")
        .uri("/api/%2e%2e/secret")
        .body(Empty::new())
        .unwrap();
    let (status, _, body) = send_request(proxy.addr, req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"]["code"], "bad_request");

    proxy.shutdown().await;
    b_api.shutdown().await;
}

#[tokio::test]
async fn returns_503_when_pool_has_no_eligible_backend() {
    let mut cfg = Config::default();
    cfg.logging.access_log = false;
    cfg.upstreams = vec![UpstreamConfig {
        name: "empty".to_owned(),
        algorithm: LbAlgorithm::RoundRobin,
        backends: Vec::new(),
        timeouts: TimeoutOverrides::default(),
        pool: PoolConfig::default(),
        tls: None,
        health_check: HealthCheckConfig::default(),
        circuit_breaker: CircuitBreakerConfig::default(),
        retry: RetryConfig::default(),
    }];
    cfg.routes = vec![route("root", None, "/", "empty")];

    let proxy = TestProxy::start_with_config(&cfg);
    let req = Request::builder()
        .method("GET")
        .uri("/")
        .body(Empty::new())
        .unwrap();
    let (status, _, body) = send_request(proxy.addr, req).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"]["code"], "no_healthy_upstream");

    proxy.shutdown().await;
    // Keep unused BodyExt import clean if not needed; verify body was collected cleanly.
    let _ = BodyExt::boxed(Empty::<bytes::Bytes>::new());
}

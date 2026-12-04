//! Integration tests for idempotent pre-response retry safety.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    missing_docs,
    reason = "integration test assertions"
)]

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::time::Duration;

use bytes::Bytes;
use common::{BackendMode, TestBackend, TestProxy, send_http1, send_request};
use ferrogate::config::Config;
use ferrogate::config::model::{
    BackendConfig, CircuitBreakerConfig, HealthCheckConfig, LbAlgorithm, PoolConfig, RetryConfig,
    RouteConfig, TimeoutDefaults, TimeoutOverrides, TransformConfig, UpstreamConfig,
};
use http::{Request, StatusCode};
use http_body_util::{Empty, Full};

fn unused_local_url() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    format!("http://{addr}")
}

fn two_backend_config(url1: String, url2: String, max_attempts: u8) -> Config {
    let mut cfg = Config::default();
    cfg.server.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.logging.access_log = false;
    cfg.upstreams.push(UpstreamConfig {
        name: "api".to_owned(),
        algorithm: LbAlgorithm::RoundRobin,
        backends: vec![
            BackendConfig {
                url: url1,
                weight: None,
            },
            BackendConfig {
                url: url2,
                weight: None,
            },
        ],
        timeouts: TimeoutOverrides::default(),
        pool: PoolConfig::default(),
        tls: None,
        health_check: HealthCheckConfig::default(),
        circuit_breaker: CircuitBreakerConfig::default(),
        retry: RetryConfig {
            max_attempts,
            methods: vec!["GET".to_owned(), "HEAD".to_owned(), "OPTIONS".to_owned()],
        },
    });
    cfg.routes.push(RouteConfig {
        name: "root".to_owned(),
        host: None,
        path_prefix: "/".to_owned(),
        upstream: "api".to_owned(),
        strip_prefix: None,
        rewrite_prefix: None,
        max_request_body_bytes: None,
        timeouts: TimeoutOverrides::default(),
        rate_limit: None,
        auth: None,
        transform: TransformConfig::default(),
    });
    cfg
}

#[tokio::test]
async fn get_retries_on_connect_refused_and_succeeds_on_second_backend() {
    let dead_url = unused_local_url();
    let healthy = TestBackend::start(BackendMode::Echo);

    // First round-robin pick hits `dead_url`, second attempt retries on `healthy`.
    let cfg = two_backend_config(dead_url, healthy.base_url(), 2);
    let proxy = TestProxy::start_with_config(&cfg);

    let req = Request::builder()
        .method("GET")
        .uri("/retry-me")
        .header("host", "localhost")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let (status, _headers, _body) = send_request(proxy.addr, req).await;
    assert_eq!(status, StatusCode::OK);

    proxy.shutdown().await;
    healthy.shutdown().await;
}

#[tokio::test]
async fn post_is_never_retried_on_connect_refused() {
    let dead_url = unused_local_url();
    let healthy = TestBackend::start(BackendMode::Echo);

    let cfg = two_backend_config(dead_url, healthy.base_url(), 3);
    let proxy = TestProxy::start_with_config(&cfg);

    let req = Request::builder()
        .method("POST")
        .uri("/no-retry")
        .header("host", "localhost")
        .body(Full::new(Bytes::from_static(b"payload")))
        .unwrap();
    let resp = send_http1(proxy.addr, req).await;
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

    proxy.shutdown().await;
    healthy.shutdown().await;
}

#[tokio::test]
async fn get_with_body_is_never_retried() {
    let dead_url = unused_local_url();
    let healthy = TestBackend::start(BackendMode::Echo);

    let cfg = two_backend_config(dead_url, healthy.base_url(), 3);
    let proxy = TestProxy::start_with_config(&cfg);

    let req = Request::builder()
        .method("GET")
        .uri("/get-with-body")
        .header("host", "localhost")
        .body(Full::new(Bytes::from_static(b"body")))
        .unwrap();
    let resp = send_http1(proxy.addr, req).await;
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

    proxy.shutdown().await;
    healthy.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn response_header_timeout_is_not_retried() {
    let slow = TestBackend::start(BackendMode::Delay {
        delay: Duration::from_secs(10),
        status: StatusCode::OK,
        body: Bytes::from_static(b"late"),
    });
    let healthy = TestBackend::start(BackendMode::Echo);

    let mut cfg = two_backend_config(slow.base_url(), healthy.base_url(), 3);
    cfg.defaults.timeouts = TimeoutDefaults {
        connect: Duration::from_secs(1),
        response_header: Duration::from_secs(2),
        idle: Duration::from_secs(5),
        total: None,
    };

    let proxy = TestProxy::start_with_config(&cfg);
    let addr = proxy.addr;

    let req_task = tokio::spawn(async move {
        let req = Request::builder()
            .method("GET")
            .uri("/slow")
            .header("host", "localhost")
            .body(Empty::<Bytes>::new())
            .unwrap();
        send_request(addr, req).await
    });

    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(2)).await;

    let (status, _headers, body) = req_task.await.unwrap();
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"]["code"], "upstream_timeout");

    proxy.shutdown().await;
    slow.shutdown().await;
    healthy.shutdown().await;
}

//! Paused-time integration tests for proxy timeouts and Slowloris protection.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    missing_docs,
    reason = "integration test assertions"
)]

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::{BackendMode, TestBackend, TestProxy, send_http1, send_request};
use ferrogate::config::Config;
use ferrogate::config::model::{
    BackendConfig, CircuitBreakerConfig, HealthCheckConfig, LbAlgorithm, PoolConfig, RetryConfig,
    RouteConfig, TimeoutDefaults, TimeoutOverrides, TransformConfig, UpstreamConfig,
};
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn base_config(backend_url: String) -> Config {
    let mut cfg = Config::default();
    cfg.server.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.logging.access_log = false;
    cfg.upstreams.push(UpstreamConfig {
        name: "api".to_owned(),
        algorithm: LbAlgorithm::RoundRobin,
        backends: vec![BackendConfig {
            url: backend_url,
            weight: None,
        }],
        timeouts: TimeoutOverrides::default(),
        pool: PoolConfig::default(),
        tls: None,
        health_check: HealthCheckConfig::default(),
        circuit_breaker: CircuitBreakerConfig::default(),
        retry: RetryConfig::default(),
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

#[tokio::test(start_paused = true)]
async fn response_header_timeout_returns_504_json() {
    let backend = TestBackend::start(BackendMode::Delay {
        delay: Duration::from_secs(10),
        status: StatusCode::OK,
        body: Bytes::from_static(b"too late"),
    });
    let mut cfg = base_config(backend.base_url());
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
            .uri("/slow-headers")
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
    backend.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn idle_timeout_aborts_stalled_response_body_stream() {
    let gate = Arc::new(tokio::sync::Notify::new());
    let first_sent = Arc::new(tokio::sync::Notify::new());
    let backend = TestBackend::start(BackendMode::ChunkedGated {
        first: Bytes::from_static(b"first-"),
        second: Bytes::from_static(b"second"),
        gate: Arc::clone(&gate),
        first_sent: Arc::clone(&first_sent),
    });

    let mut cfg = base_config(backend.base_url());
    cfg.defaults.timeouts = TimeoutDefaults {
        connect: Duration::from_secs(1),
        response_header: Duration::from_secs(5),
        idle: Duration::from_secs(2),
        total: None,
    };

    let proxy = TestProxy::start_with_config(&cfg);
    let req = Request::builder()
        .method("GET")
        .uri("/stream")
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let mut resp = send_http1(proxy.addr, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let first_frame = resp.body_mut().frame().await.unwrap().unwrap();
    assert_eq!(
        first_frame.into_data().unwrap(),
        Bytes::from_static(b"first-")
    );

    let next_task = tokio::spawn(async move { resp.into_body().collect().await });
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(2)).await;

    let res = next_task.await.unwrap();
    assert!(
        res.is_err(),
        "stalled body stream must abort after idle timeout"
    );

    gate.notify_one();
    proxy.shutdown().await;
    backend.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn slowloris_trickled_headers_closed_and_permit_released() {
    let backend = TestBackend::start(BackendMode::Echo);
    let mut cfg = base_config(backend.base_url());
    cfg.server.max_connections = 1;
    cfg.server.header_read_timeout = Duration::from_secs(2);

    let proxy = TestProxy::start_with_config(&cfg);

    // Client 1 opens a connection and trickles partial headers (Slowloris).
    let mut slow_client = TcpStream::connect(proxy.addr).await.unwrap();
    slow_client
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n")
        .await
        .unwrap();

    // Advance past header_read_timeout so the server closes Client 1 and releases the single permit.
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;

    let mut buf = [0_u8; 256];
    let n = slow_client.read(&mut buf).await.unwrap();
    assert_eq!(
        n, 0,
        "slowloris connection must be closed on header timeout"
    );
    drop(slow_client);

    // Client 2 must now be able to acquire the released connection permit and succeed.
    let req = Request::builder()
        .method("GET")
        .uri("/ok")
        .header("host", "localhost")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let (status, _headers, _body) = send_request(proxy.addr, req).await;
    assert_eq!(status, StatusCode::OK);

    proxy.shutdown().await;
    backend.shutdown().await;
}

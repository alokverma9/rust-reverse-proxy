//! Least-connections integration tests: slow-backend avoidance and abort-safe
//! in-flight accounting.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test assertions"
)]

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use common::{BackendMode, EchoPayload, TestBackend, TestProxy, send_request};
use ferrogate::config::Config;
use ferrogate::config::model::{
    BackendConfig, CircuitBreakerConfig, HealthCheckConfig, LbAlgorithm, PoolConfig, RetryConfig,
    RouteConfig, TimeoutOverrides, TransformConfig, UpstreamConfig,
};
use ferrogate::proxy::handler::ProxyHandler;
use http::{Request, StatusCode};
use http_body_util::Empty;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;

fn least_conn_config(urls: &[String]) -> Config {
    let mut cfg = Config::default();
    cfg.server.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.logging.access_log = false;
    cfg.upstreams = vec![UpstreamConfig {
        name: "api".to_owned(),
        algorithm: LbAlgorithm::LeastConnections,
        backends: urls
            .iter()
            .map(|url| BackendConfig {
                url: url.clone(),
                weight: None,
            })
            .collect(),
        timeouts: TimeoutOverrides::default(),
        pool: PoolConfig::default(),
        tls: None,
        health_check: HealthCheckConfig::default(),
        circuit_breaker: CircuitBreakerConfig::default(),
        retry: RetryConfig::default(),
    }];
    cfg.routes = vec![RouteConfig {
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
    }];
    cfg
}

#[tokio::test]
async fn least_connections_avoids_slow_backend_under_concurrency() {
    let slow = TestBackend::start(BackendMode::Delay {
        delay: Duration::from_millis(250),
        status: StatusCode::OK,
        body: Bytes::from_static(b"slow"),
    });
    let fast = TestBackend::start(BackendMode::Echo);

    let cfg = least_conn_config(&[
        format!("http://{}", slow.addr),
        format!("http://{}", fast.addr),
    ]);
    let proxy = TestProxy::start_with_config(&cfg);

    // Prime both backends with 2 concurrent requests so the slow backend holds 1
    // in-flight connection while the fast backend finishes immediately.
    let prime_a = tokio::spawn({
        let addr = proxy.addr;
        async move {
            let req = Request::builder()
                .method("GET")
                .uri("/prime")
                .body(Empty::new())
                .unwrap();
            send_request(addr, req).await
        }
    });
    let prime_b = tokio::spawn({
        let addr = proxy.addr;
        async move {
            let req = Request::builder()
                .method("GET")
                .uri("/prime")
                .body(Empty::new())
                .unwrap();
            send_request(addr, req).await
        }
    });

    // Wait briefly for one of the two prime requests to complete on the fast backend.
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Now send 20 requests while the slow backend is still busy; fast backend
    // has 0 in-flight vs slow backend's 1, so slow gets <= 20% of new requests.
    let slow_hits = Arc::new(AtomicUsize::new(0));
    let fast_hits = Arc::new(AtomicUsize::new(0));

    for _ in 0..20 {
        let req = Request::builder()
            .method("GET")
            .uri("/work")
            .body(Empty::new())
            .unwrap();
        let (status, _, body) = send_request(proxy.addr, req).await;
        assert_eq!(status, StatusCode::OK);
        if body == b"slow".as_slice() {
            slow_hits.fetch_add(1, Ordering::Relaxed);
        } else {
            let _: EchoPayload = serde_json::from_slice(&body).unwrap();
            fast_hits.fetch_add(1, Ordering::Relaxed);
        }
    }

    let _ = prime_a.await.unwrap();
    let _ = prime_b.await.unwrap();

    let slow_count = slow_hits.load(Ordering::Relaxed);
    let fast_count = fast_hits.load(Ordering::Relaxed);
    assert_eq!(slow_count + fast_count, 20);
    assert!(
        slow_count <= 4,
        "expected slow backend to receive <= 20% (<= 4) of requests, got {slow_count} (fast={fast_count})"
    );

    proxy.shutdown().await;
    slow.shutdown().await;
    fast.shutdown().await;
}

fn start_in_process_proxy(
    cfg: &Config,
    cancel: &tokio_util::sync::CancellationToken,
) -> (
    SocketAddr,
    ferrogate::upstream::SharedState,
    tokio_util::task::TaskTracker,
    tokio::task::JoinHandle<()>,
) {
    let handler = ProxyHandler::from_config(cfg).unwrap();
    let shared_state = Arc::clone(handler.state());
    let listener = ferrogate::server::bind_tcp_listener(cfg.server.listen).unwrap();
    let addr = listener.local_addr().unwrap();
    let tracker = tokio_util::task::TaskTracker::new();
    let builder = Arc::new(ferrogate::server::build_http_builder(&cfg.server));

    let loop_cancel = cancel.clone();
    let loop_tracker = tracker.clone();
    let max_conns = cfg.server.max_connections;
    let accept_task = tokio::spawn(async move {
        ferrogate::server::run_accept_loop(
            listener,
            max_conns,
            loop_tracker,
            loop_cancel.clone(),
            move |stream, peer| {
                let builder = Arc::clone(&builder);
                let handler = handler.clone();
                let cancel = loop_cancel.clone();
                async move {
                    ferrogate::server::serve_connection(
                        &builder,
                        stream,
                        peer,
                        cancel,
                        move |req, peer_addr| {
                            let handler = handler.clone();
                            async move { handler.handle(req, peer_addr).await }
                        },
                    )
                    .await;
                }
            },
        )
        .await;
    });

    (addr, shared_state, tracker, accept_task)
}

#[tokio::test]
async fn inflight_counter_stays_elevated_until_body_ends_and_releases_on_client_abort() {
    let gate = Arc::new(Notify::new());
    let first_sent = Arc::new(Notify::new());
    let backend = TestBackend::start(BackendMode::ChunkedGated {
        first: Bytes::from_static(b"chunk1-"),
        second: Bytes::from_static(b"chunk2"),
        gate: Arc::clone(&gate),
        first_sent: Arc::clone(&first_sent),
    });

    let mut cfg = Config::default();
    cfg.server.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.logging.access_log = false;
    cfg.upstreams = vec![UpstreamConfig {
        name: "stream".to_owned(),
        algorithm: LbAlgorithm::LeastConnections,
        backends: vec![BackendConfig {
            url: format!("http://{}", backend.addr),
            weight: None,
        }],
        timeouts: TimeoutOverrides::default(),
        pool: PoolConfig::default(),
        tls: None,
        health_check: HealthCheckConfig::default(),
        circuit_breaker: CircuitBreakerConfig::default(),
        retry: RetryConfig::default(),
    }];
    cfg.routes = vec![RouteConfig {
        name: "root".to_owned(),
        host: None,
        path_prefix: "/".to_owned(),
        upstream: "stream".to_owned(),
        strip_prefix: None,
        rewrite_prefix: None,
        max_request_body_bytes: None,
        timeouts: TimeoutOverrides::default(),
        rate_limit: None,
        auth: None,
        transform: TransformConfig::default(),
    }];

    let cancel = tokio_util::sync::CancellationToken::new();
    let (addr, shared_state, tracker, accept_task) = start_in_process_proxy(&cfg, &cancel);

    // Connect raw TCP client and read the first chunk, then abort before the second chunk.
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(b"GET /stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();

    let mut buf = [0u8; 512];
    let mut received = Vec::new();
    loop {
        let n = tcp.read(&mut buf).await.unwrap();
        assert!(n > 0);
        received.extend_from_slice(&buf[..n]);
        if received.windows(7).any(|w| w == b"chunk1-") {
            break;
        }
    }

    let snap = shared_state.load();
    let pool = snap.pool("stream").unwrap();
    assert_eq!(pool.backends()[0].inflight_count(), 1);

    // Client aborts mid-stream; release backend gate so hyper finishes/drops the body.
    drop(tcp);
    gate.notify_waiters();

    // Poll until inflight returns to 0 (bounded timeout).
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if pool.backends()[0].inflight_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("inflight counter must return to 0 after client abort");

    cancel.cancel();
    let _ = accept_task.await;
    tracker.close();
    tracker.wait().await;
    backend.shutdown().await;
}

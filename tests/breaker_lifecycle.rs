#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    missing_docs,
    reason = "integration tests"
)]

mod common;

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use common::{BackendMode, TestBackend, TestProxy, send_raw, send_request};
use ferrogate::config::Config;
use ferrogate::config::model::{
    BackendConfig, CircuitBreakerConfig, HealthCheckConfig, LbAlgorithm, PoolConfig, RetryConfig,
    RouteConfig, TimeoutDefaults, TimeoutOverrides, TransformConfig, UpstreamConfig,
};
use ferrogate::server::bind_tcp_listener;
use ferrogate::upstream::{Pool, SelectError};
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::{Empty, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

struct CountingToggleBackend {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    healthy: Arc<AtomicBool>,
    cancel: CancellationToken,
}

impl CountingToggleBackend {
    fn start(initially_healthy: bool) -> Self {
        let listener =
            bind_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let healthy = Arc::new(AtomicBool::new(initially_healthy));
        let cancel = CancellationToken::new();

        let loop_hits = Arc::clone(&hits);
        let loop_healthy = Arc::clone(&healthy);
        let loop_cancel = cancel.clone();
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    () = loop_cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((stream, _)) = accepted else {
                    break;
                };
                let hits = Arc::clone(&loop_hits);
                let healthy = Arc::clone(&loop_healthy);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let hits = Arc::clone(&hits);
                        let healthy = Arc::clone(&healthy);
                        async move {
                            if req.uri().path() == "/healthz" {
                                return Ok::<_, Infallible>(Response::new(Full::new(
                                    Bytes::from_static(b"ok"),
                                )));
                            }
                            hits.fetch_add(1, Ordering::Relaxed);
                            let status = if healthy.load(Ordering::Acquire) {
                                StatusCode::OK
                            } else {
                                StatusCode::SERVICE_UNAVAILABLE
                            };
                            let mut resp = Response::new(Full::new(Bytes::from_static(b"ok")));
                            *resp.status_mut() = status;
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        Self {
            addr,
            hits,
            healthy,
            cancel,
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn shutdown(&self) {
        self.cancel.cancel();
    }
}

fn make_breaker_config(
    urls: &[String],
    circuit_breaker: CircuitBreakerConfig,
    retry: RetryConfig,
) -> Config {
    let mut cfg = Config::default();
    cfg.server.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.logging.access_log = false;
    cfg.upstreams = vec![UpstreamConfig {
        name: "app".to_owned(),
        algorithm: LbAlgorithm::RoundRobin,
        backends: urls
            .iter()
            .map(|u| BackendConfig {
                url: u.clone(),
                weight: Some(1),
            })
            .collect(),
        pool: PoolConfig::default(),
        timeouts: TimeoutOverrides::default(),
        tls: None,
        retry,
        health_check: HealthCheckConfig {
            interval: Duration::from_secs(3600),
            ..HealthCheckConfig::default()
        },
        circuit_breaker,
    }];
    cfg.routes = vec![RouteConfig {
        name: "default".to_owned(),
        host: None,
        path_prefix: "/".to_owned(),
        strip_prefix: None,
        rewrite_prefix: None,
        upstream: "app".to_owned(),
        timeouts: TimeoutOverrides::default(),
        max_request_body_bytes: None,
        rate_limit: None,
        auth: None,
        transform: TransformConfig::default(),
    }];
    cfg
}

async fn send_get(addr: SocketAddr, path: &str) -> (StatusCode, HeaderMap, Bytes) {
    let req = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", "localhost")
        .body(Empty::new())
        .unwrap();
    send_request(addr, req).await
}

#[tokio::test]
async fn backend_503s_trip_breaker_fast_fail_and_recover_via_half_open_probe() {
    let backend = CountingToggleBackend::start(false);
    let cb_cfg = CircuitBreakerConfig {
        failure_threshold: 2,
        open_duration: Duration::from_millis(150),
        success_threshold: 2,
        half_open_max_probes: 1,
        failure_statuses: vec![502, 503, 504],
    };
    let cfg = make_breaker_config(
        &[backend.url()],
        cb_cfg,
        RetryConfig {
            max_attempts: 1,
            ..RetryConfig::default()
        },
    );
    let proxy = TestProxy::start_with_config(&cfg);

    // 2 consecutive 503s hit the backend and trip the breaker Open.
    for _ in 0..2 {
        let (status, _, _) = send_get(proxy.addr, "/").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }
    assert_eq!(backend.hits.load(Ordering::Relaxed), 2);

    // 3rd request fails fast with 503 circuit_open without touching the backend.
    let (status, headers, body) = send_get(proxy.addr, "/").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(headers.contains_key(http::header::RETRY_AFTER));
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"]["code"], "circuit_open");
    assert_eq!(
        backend.hits.load(Ordering::Relaxed),
        2,
        "fast-fail must not touch the backend"
    );

    // Flip backend to healthy and wait past open_duration for HalfOpen probing.
    backend.healthy.store(true, Ordering::Release);
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 2 consecutive HalfOpen successes close the breaker.
    for _ in 0..2 {
        let (status, _, _) = send_get(proxy.addr, "/").await;
        assert_eq!(status, StatusCode::OK);
    }
    assert_eq!(backend.hits.load(Ordering::Relaxed), 4);

    // Subsequent requests continue to succeed in Closed state.
    let (status, _, _) = send_get(proxy.addr, "/").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(backend.hits.load(Ordering::Relaxed), 5);

    proxy.shutdown().await;
    backend.shutdown();
}

#[tokio::test]
async fn non_failure_statuses_do_not_trip_breaker() {
    let backend = TestBackend::start(BackendMode::Status(StatusCode::INTERNAL_SERVER_ERROR));
    let cb_cfg = CircuitBreakerConfig {
        failure_threshold: 2,
        open_duration: Duration::from_secs(30),
        success_threshold: 1,
        half_open_max_probes: 1,
        failure_statuses: vec![502, 503, 504],
    };
    let cfg = make_breaker_config(
        &[format!("http://{}", backend.addr)],
        cb_cfg,
        RetryConfig {
            max_attempts: 1,
            ..RetryConfig::default()
        },
    );
    let proxy = TestProxy::start_with_config(&cfg);

    // 500 is NOT in default failure_statuses [502, 503, 504], so it never trips the breaker.
    for i in 0..5 {
        let (status, _, body) = send_get(proxy.addr, "/").await;
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "iteration {i} body: {}",
            String::from_utf8_lossy(&body)
        );
    }

    proxy.shutdown().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn retry_excludes_breaker_open_backend_and_releases_permit_on_retry() {
    // Bind and immediately drop a listener to get an unused port that refuses connections.
    let dead_listener =
        bind_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    let dead_url = format!("http://{}", dead_listener.local_addr().unwrap());
    drop(dead_listener);

    let ok_backend = TestBackend::start(BackendMode::Echo);
    let ok_url = format!("http://{}", ok_backend.addr);
    let cb_cfg = CircuitBreakerConfig {
        failure_threshold: 2,
        open_duration: Duration::from_secs(30),
        success_threshold: 1,
        half_open_max_probes: 1,
        failure_statuses: vec![502, 503, 504],
    };
    let cfg = make_breaker_config(
        &[dead_url.clone(), ok_url.clone()],
        cb_cfg.clone(),
        RetryConfig {
            max_attempts: 2,
            methods: vec!["GET".to_owned()],
        },
    );
    let proxy = TestProxy::start_with_config(&cfg);

    // Multiple GET requests: connect errors on dead_url trip its breaker and retry onto ok_backend.
    for _ in 0..6 {
        let (status, _, _) = send_get(proxy.addr, "/hello").await;
        assert_eq!(status, StatusCode::OK);
    }

    proxy.shutdown().await;
    ok_backend.shutdown().await;
}

#[tokio::test]
async fn pool_select_excludes_open_breakers_and_reports_all_open() {
    let cb_cfg = CircuitBreakerConfig {
        failure_threshold: 2,
        open_duration: Duration::from_secs(30),
        success_threshold: 1,
        half_open_max_probes: 1,
        failure_statuses: vec![502, 503, 504],
    };
    let upstream_cfg = UpstreamConfig {
        name: "app".to_owned(),
        algorithm: LbAlgorithm::RoundRobin,
        backends: vec![
            BackendConfig {
                url: "http://127.0.0.1:1".to_owned(),
                weight: Some(1),
            },
            BackendConfig {
                url: "http://127.0.0.1:2".to_owned(),
                weight: Some(1),
            },
        ],
        pool: PoolConfig::default(),
        timeouts: TimeoutOverrides::default(),
        tls: None,
        retry: RetryConfig::default(),
        health_check: HealthCheckConfig::default(),
        circuit_breaker: cb_cfg,
    };
    let pool = Pool::from_config(&upstream_cfg, &TimeoutDefaults::default()).unwrap();

    // Trip backend 0's breaker.
    pool.backends()[0]
        .breaker()
        .try_acquire(tokio::time::Instant::now())
        .unwrap()
        .failure();
    pool.backends()[0]
        .breaker()
        .try_acquire(tokio::time::Instant::now())
        .unwrap()
        .failure();

    // Subsequent selections must exclude backend 0 and pick backend 1.
    for _ in 0..4 {
        let sel = pool.select(&[]).unwrap();
        assert_eq!(sel.index, 1);
        sel.breaker.success();
    }

    // Trip backend 1's breaker as well -> SelectError::AllBreakersOpen.
    pool.backends()[1]
        .breaker()
        .try_acquire(tokio::time::Instant::now())
        .unwrap()
        .failure();
    pool.backends()[1]
        .breaker()
        .try_acquire(tokio::time::Instant::now())
        .unwrap()
        .failure();
    assert_eq!(pool.select(&[]).unwrap_err(), SelectError::AllBreakersOpen);
}

#[tokio::test]
async fn cancelled_streaming_response_trips_breaker_and_releases_half_open_probe() {
    let gate = Arc::new(Notify::new());
    let first_sent = Arc::new(Notify::new());
    let stream_backend = TestBackend::start(BackendMode::ChunkedGated {
        first: Bytes::from_static(b"part1-"),
        second: Bytes::from_static(b"part2"),
        gate: Arc::clone(&gate),
        first_sent: Arc::clone(&first_sent),
    });

    let cb_cfg = CircuitBreakerConfig {
        failure_threshold: 1,
        open_duration: Duration::from_millis(120),
        success_threshold: 1,
        half_open_max_probes: 1,
        failure_statuses: vec![502, 503, 504],
    };
    let cfg = make_breaker_config(
        &[format!("http://{}", stream_backend.addr)],
        cb_cfg,
        RetryConfig {
            max_attempts: 1,
            ..RetryConfig::default()
        },
    );
    let proxy = TestProxy::start_with_config(&cfg);

    // Open a raw TCP connection, read the 200 headers + first chunk, then abort the client socket.
    let mut stream = TcpStream::connect(proxy.addr).await.unwrap();
    stream
        .write_all(b"GET /stream HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    first_sent.notified().await;
    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf).await.unwrap();
    assert!(n > 0);
    drop(stream);

    // Unblock backend so the proxy task observes the client abort promptly.
    gate.notify_waiters();
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Cancellation counted as failure (failure_threshold=1), so the next request fast-fails with 503.
    let resp = send_raw(
        proxy.addr,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 503"));

    // After open_duration, HalfOpen admits a probe (no permit leaked by the cancelled request).
    tokio::time::sleep(Duration::from_millis(150)).await;
    let ((status, _, body), ()) = tokio::join!(send_get(proxy.addr, "/recover"), async {
        first_sent.notified().await;
        gate.notify_waiters();
    });
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&body[..], b"part1-part2");

    proxy.shutdown().await;
    stream_backend.shutdown().await;
}

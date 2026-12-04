//! Integration tests for active health checks, automatic failover, recovery,
//! flap suppression, 503 Retry-After fail-closed behavior, and checker shutdown.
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
use ferrogate::config::Config;
use ferrogate::config::model::{
    BackendConfig, CircuitBreakerConfig, HealthCheckConfig, LbAlgorithm, PoolConfig, RetryConfig,
    RouteConfig, TimeoutDefaults, TimeoutOverrides, TransformConfig, UpstreamConfig,
};
use ferrogate::health::{HealthChecker, HealthStatus, spawn_health_checkers};
use ferrogate::server::bind_tcp_listener;
use ferrogate::upstream::Pool;
use http::{Request, Response, StatusCode, header};
use http_body_util::{Empty, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use common::{TestProxy, send_request};

struct ToggleBackend {
    addr: SocketAddr,
    healthy: Arc<AtomicBool>,
    probe_count: Arc<AtomicUsize>,
    last_user_agent: Arc<Mutex<Option<String>>>,
    cancel: CancellationToken,
    tracker: TaskTracker,
}

impl ToggleBackend {
    fn start(initially_healthy: bool, label: &'static str) -> Self {
        let listener =
            bind_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let healthy = Arc::new(AtomicBool::new(initially_healthy));
        let probe_count = Arc::new(AtomicUsize::new(0));
        let last_user_agent = Arc::new(Mutex::new(None));
        let cancel = CancellationToken::new();
        let tracker = TaskTracker::new();

        let h = Arc::clone(&healthy);
        let probes = Arc::clone(&probe_count);
        let ua_slot = Arc::clone(&last_user_agent);
        let loop_cancel = cancel.clone();
        let loop_tracker = tracker.clone();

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
                let h = Arc::clone(&h);
                let probes = Arc::clone(&probes);
                let ua_slot = Arc::clone(&ua_slot);
                let conn_cancel = loop_cancel.clone();
                loop_tracker.spawn(serve_toggle_conn(
                    stream,
                    h,
                    probes,
                    ua_slot,
                    label,
                    conn_cancel,
                ));
            }
        });

        Self {
            addr,
            healthy,
            probe_count,
            last_user_agent,
            cancel,
            tracker,
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    async fn shutdown(self) {
        self.cancel.cancel();
        self.tracker.close();
        self.tracker.wait().await;
    }
}

async fn serve_toggle_conn(
    stream: tokio::net::TcpStream,
    healthy: Arc<AtomicBool>,
    probes: Arc<AtomicUsize>,
    ua_slot: Arc<Mutex<Option<String>>>,
    label: &'static str,
    conn_cancel: CancellationToken,
) {
    let io = TokioIo::new(stream);
    let svc = service_fn(move |req: Request<Incoming>| {
        let h = Arc::clone(&healthy);
        let probes = Arc::clone(&probes);
        let ua_slot = Arc::clone(&ua_slot);
        async move {
            if req.uri().path() == "/healthz" {
                probes.fetch_add(1, Ordering::Relaxed);
                if let Some(ua) = req
                    .headers()
                    .get(header::USER_AGENT)
                    .and_then(|v| v.to_str().ok())
                {
                    *ua_slot.lock().await = Some(ua.to_owned());
                }
                let status = if h.load(Ordering::Acquire) {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                };
                return Ok::<_, Infallible>(
                    Response::builder()
                        .status(status)
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                );
            }
            Ok::<_, Infallible>(
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(label.as_bytes())))
                    .unwrap(),
            )
        }
    });
    let conn = http1::Builder::new().serve_connection(io, svc);
    tokio::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => {}
        () = conn_cancel.cancelled() => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
    }
}

fn make_health_config(
    urls: &[String],
    health_check: HealthCheckConfig,
) -> (Config, UpstreamConfig) {
    let mut cfg = Config::default();
    cfg.server.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.logging.access_log = false;
    let upstream = UpstreamConfig {
        name: "api".to_owned(),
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
        health_check,
        circuit_breaker: CircuitBreakerConfig::default(),
        retry: RetryConfig::default(),
        tls: None,
    };
    cfg.upstreams = vec![upstream.clone()];
    cfg.routes = vec![RouteConfig {
        name: "default".to_owned(),
        host: None,
        path_prefix: "/".to_owned(),
        strip_prefix: None,
        rewrite_prefix: None,
        upstream: "api".to_owned(),
        timeouts: TimeoutOverrides::default(),
        max_request_body_bytes: None,
        rate_limit: None,
        auth: None,
        transform: TransformConfig::default(),
    }];
    (cfg, upstream)
}

#[tokio::test]
async fn failover_removes_unhealthy_backend_and_restores_after_rise() {
    let b1 = ToggleBackend::start(true, "b1");
    let b2 = ToggleBackend::start(true, "b2");
    let hc = HealthCheckConfig {
        path: "/healthz".to_owned(),
        interval: Duration::from_secs(5),
        timeout: Duration::from_secs(1),
        rise: 2,
        fall: 3,
        expected_status: "200-299".to_owned(),
        start_healthy: true,
    };
    let (_cfg, upstream) = make_health_config(&[b1.url(), b2.url()], hc);
    let pool = Arc::new(Pool::from_config(&upstream, &TimeoutDefaults::default()).unwrap());
    let mut checker = HealthChecker::try_new(Arc::clone(&pool)).unwrap();
    let cancel = CancellationToken::new();

    // Initial two rounds: both become Healthy, and User-Agent is set.
    checker.run_round(&cancel).await;
    checker.run_round(&cancel).await;
    assert_eq!(pool.backends()[0].health_status(), HealthStatus::Healthy);
    assert_eq!(pool.backends()[1].health_status(), HealthStatus::Healthy);
    assert_eq!(pool.backends()[0].inflight_count(), 0);
    assert_eq!(pool.backends()[1].inflight_count(), 0);
    assert!(b1.probe_count.load(Ordering::Relaxed) >= 2);
    let ua = b1.last_user_agent.lock().await.clone().unwrap();
    assert!(
        ua.starts_with("ferrogate-health/"),
        "unexpected User-Agent: {ua}"
    );

    // Fail b2 twice (< fall=3): still Healthy, single/double blip suppressed.
    b2.healthy.store(false, Ordering::Release);
    checker.run_round(&cancel).await;
    checker.run_round(&cancel).await;
    assert_eq!(pool.backends()[1].health_status(), HealthStatus::Healthy);

    // A single success resets the failure streak (flap suppression).
    b2.healthy.store(true, Ordering::Release);
    checker.run_round(&cancel).await;
    assert_eq!(pool.backends()[1].health_status(), HealthStatus::Healthy);

    // Now fail b2 `fall = 3` consecutive times -> removed from selection.
    b2.healthy.store(false, Ordering::Release);
    for _ in 0..3 {
        checker.run_round(&cancel).await;
    }
    assert_eq!(pool.backends()[1].health_status(), HealthStatus::Unhealthy);
    for _ in 0..10 {
        let sel = pool.select(&[]).unwrap();
        assert_eq!(sel.index, 0, "unhealthy backend b2 must not be selected");
        sel.breaker.success();
    }

    // Revive b2: 1 success (< rise=2) keeps it Unhealthy; 2nd restores it.
    b2.healthy.store(true, Ordering::Release);
    checker.run_round(&cancel).await;
    assert_eq!(pool.backends()[1].health_status(), HealthStatus::Unhealthy);
    checker.run_round(&cancel).await;
    assert_eq!(pool.backends()[1].health_status(), HealthStatus::Healthy);

    let mut seen = [false; 2];
    for _ in 0..4 {
        let sel = pool.select(&[]).unwrap();
        seen[sel.index] = true;
        sel.breaker.success();
    }
    assert_eq!(seen, [true, true]);

    b1.shutdown().await;
    b2.shutdown().await;
}

#[tokio::test]
async fn all_unhealthy_returns_503_with_retry_after_and_recovers() {
    let b1 = ToggleBackend::start(false, "b1");
    let hc = HealthCheckConfig {
        path: "/healthz".to_owned(),
        interval: Duration::from_millis(150),
        timeout: Duration::from_millis(100),
        rise: 2,
        fall: 2,
        expected_status: "200".to_owned(),
        start_healthy: false,
    };
    let (cfg, _upstream) = make_health_config(&[b1.url()], hc);
    let proxy = TestProxy::start_with_config(&cfg);

    // start_healthy = false and backend probes 503 => 503 + Retry-After.
    let req = Request::builder()
        .method("GET")
        .uri("/hello")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let (status, headers, body) = send_request(proxy.addr, req).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        headers
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"]["code"], "no_healthy_upstream");

    // Revive backend; background health checker probes and restores it after `rise = 2`.
    b1.healthy.store(true, Ordering::Release);
    let mut recovered = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let req2 = Request::builder()
            .method("GET")
            .uri("/hello")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let (st, _hdrs, body2) = send_request(proxy.addr, req2).await;
        if st == StatusCode::OK {
            assert_eq!(&body2[..], b"b1");
            recovered = true;
            break;
        }
    }
    assert!(recovered, "backend did not recover within 3s");

    proxy.shutdown().await;
    b1.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn paused_time_removes_dead_backend_within_fall_times_interval() {
    // Unreachable closed port ensures probes fail immediately via connect error.
    let dead_listener =
        bind_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let hc = HealthCheckConfig {
        path: "/healthz".to_owned(),
        interval: Duration::from_secs(2),
        timeout: Duration::from_millis(500),
        rise: 2,
        fall: 3,
        expected_status: "200".to_owned(),
        start_healthy: true,
    };
    let (_cfg, upstream) = make_health_config(&[format!("http://{dead_addr}")], hc);
    let pool = Arc::new(Pool::from_config(&upstream, &TimeoutDefaults::default()).unwrap());

    let cancel = CancellationToken::new();
    let tracker = TaskTracker::new();
    spawn_health_checkers([&pool], &tracker, &cancel);

    // Initial round fires at t=0; 2 more intervals (even with +20% jitter = 2.4s each)
    // complete within fall * interval = 6s.
    let start = tokio::time::Instant::now();
    for _ in 0..24 {
        if pool.backends()[0].health_status() == HealthStatus::Unhealthy {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    assert_eq!(pool.backends()[0].health_status(), HealthStatus::Unhealthy);
    assert!(
        start.elapsed() <= Duration::from_secs(6),
        "took {:?}, expected <= 6s",
        start.elapsed()
    );
    assert!(pool.select(&[]).is_err());

    // Shutdown cancels the checker task cleanly without leaking.
    cancel.cancel();
    tracker.close();
    tokio::time::timeout(Duration::from_secs(1), tracker.wait())
        .await
        .expect("health checker task did not exit on cancellation");
}

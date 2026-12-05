//! Security regression tests for path-normalization bypasses, open-proxy
//! prevention, Host header validation, and X-Forwarded-For spoofing.
//!
//! Covers SECURITY.md §7 catalog items: `T-PB-01`, `T-PB-02`, `T-OP-01`,
//! `T-OP-02`, `T-HO-01`, and `T-XF-01`.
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
use common::{BackendMode, EchoPayload, TestBackend, TestProxy, base_proxy_config, send_http1};
use ferrogate::config::Config;
use ferrogate::config::model::{
    BackendConfig, CircuitBreakerConfig, HealthCheckConfig, LbAlgorithm, PoolConfig,
    RateLimitConfig, RetryConfig, RouteConfig, TimeoutOverrides, TransformConfig, UpstreamConfig,
};
use ferrogate::server::bind_tcp_listener;
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Empty, Full};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn upstream(name: &str, url: String) -> UpstreamConfig {
    UpstreamConfig {
        name: name.to_owned(),
        algorithm: LbAlgorithm::RoundRobin,
        backends: vec![BackendConfig { url, weight: None }],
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

async fn send_raw_bytes(addr: SocketAddr, raw: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(raw).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut buf)).await;
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn t_pb_01_02_path_traversal_and_segment_boundary_bypass_prevented() {
    let b_api = TestBackend::start(BackendMode::Echo);
    let b_admin = TestBackend::start(BackendMode::Echo);

    let mut cfg = Config::default();
    cfg.server.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.admin.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.logging.access_log = false;
    cfg.upstreams = vec![
        upstream("u_api", b_api.base_url()),
        upstream("u_admin", b_admin.base_url()),
    ];
    cfg.routes = vec![
        route("r_api", None, "/api", "u_api"),
        route("r_admin", None, "/admin", "u_admin"),
    ];

    let proxy = TestProxy::start_with_config(&cfg);

    // T-PB-01: traversal and NUL bytes must return 400 and never reach either upstream.
    for bad_path in ["/api/../admin", "/api/%2e%2e/admin", "/api/%00"] {
        let req = Request::builder()
            .method("GET")
            .uri(bad_path)
            .header(header::HOST, "localhost")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = send_http1(proxy.addr, req).await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for {bad_path}"
        );
    }

    // `//api` collapses to `/api` and routes to `u_api` (not `u_admin`).
    let req = Request::builder()
        .method("GET")
        .uri("//api")
        .header(header::HOST, "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = send_http1(proxy.addr, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let echo: EchoPayload =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(echo.path, "/api");
    assert_eq!(echo.headers["host"], vec![b_api.addr.to_string()]);

    // `/api%2fadmin` must NOT decode `%2f` into `/`, so it does not match `/api` or `/admin` -> 404.
    let req = Request::builder()
        .method("GET")
        .uri("/api%2fadmin")
        .header(header::HOST, "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = send_http1(proxy.addr, req).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // T-PB-02: `/apix` must NOT match prefix `/api` -> 404.
    let req = Request::builder()
        .method("GET")
        .uri("/apix")
        .header(header::HOST, "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = send_http1(proxy.addr, req).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    proxy.shutdown().await;
    b_api.shutdown().await;
    b_admin.shutdown().await;
}

#[tokio::test]
async fn t_op_01_02_not_an_open_proxy_for_connect_or_absolute_form_uri() {
    let backend = TestBackend::start(BackendMode::Echo);

    // Bind a trap TCP listener representing an external SSRF target (`evil.test`).
    let trap_listener =
        bind_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    let trap_addr = trap_listener.local_addr().unwrap();
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_hits_clone = Arc::clone(&trap_hits);
    let trap_task = tokio::spawn(async move {
        while let Ok((_stream, _)) = trap_listener.accept().await {
            trap_hits_clone.fetch_add(1, Ordering::SeqCst);
        }
    });

    let mut cfg = Config::default();
    cfg.server.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.admin.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.logging.access_log = false;
    cfg.upstreams = vec![upstream("u_good", backend.base_url())];
    cfg.routes = vec![route(
        "r_good",
        Some("good.example.com"),
        "/hello",
        "u_good",
    )];

    let proxy = TestProxy::start_with_config(&cfg);

    // T-OP-01: CONNECT is rejected with 405 Method Not Allowed.
    let connect_raw = send_raw_bytes(
        proxy.addr,
        format!("CONNECT {trap_addr} HTTP/1.1\r\nHost: {trap_addr}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await;
    assert!(
        connect_raw.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
        "expected 405, got:\n{connect_raw}"
    );

    // T-OP-02: Absolute-form URI targeting trap_addr routes by Host/path rules and NEVER dials trap_addr.
    let abs_raw = send_raw_bytes(
        proxy.addr,
        format!(
            "GET http://{trap_addr}/hello?x=1 HTTP/1.1\r\nHost: good.example.com\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(
        abs_raw.starts_with("HTTP/1.1 200 OK\r\n"),
        "expected 200 routed by Host, got:\n{abs_raw}"
    );
    let body_start = abs_raw.find("\r\n\r\n").unwrap() + 4;
    let echo: EchoPayload = serde_json::from_str(&abs_raw[body_start..]).unwrap();
    assert_eq!(echo.path, "/hello");
    assert_eq!(
        echo.headers.get("x-forwarded-host"),
        Some(&vec!["good.example.com".to_owned()])
    );
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "proxy must never dial absolute-form URI authority"
    );

    trap_task.abort();
    proxy.shutdown().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn t_ho_01_host_missing_duplicate_invalid_returns_400_and_h2_authority_validated() {
    let backend = TestBackend::start(BackendMode::Echo);
    let cfg = base_proxy_config(&backend.base_url());
    let proxy = TestProxy::start_with_config(&cfg);

    let bad_requests: &[(&str, &[u8])] = &[
        (
            "missing Host",
            b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n",
        ),
        (
            "duplicate Host",
            b"GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\nConnection: close\r\n\r\n",
        ),
        (
            "empty Host",
            b"GET / HTTP/1.1\r\nHost: \r\nConnection: close\r\n\r\n",
        ),
        (
            "Host with whitespace",
            b"GET / HTTP/1.1\r\nHost: bad host\r\nConnection: close\r\n\r\n",
        ),
        (
            "Host with userinfo",
            b"GET / HTTP/1.1\r\nHost: user@evil.test\r\nConnection: close\r\n\r\n",
        ),
        (
            "Host with port 0",
            b"GET / HTTP/1.1\r\nHost: example.com:0\r\nConnection: close\r\n\r\n",
        ),
        (
            "Host with non-numeric port",
            b"GET / HTTP/1.1\r\nHost: example.com:abc\r\nConnection: close\r\n\r\n",
        ),
    ];

    for (label, raw) in bad_requests {
        let resp = send_raw_bytes(proxy.addr, raw).await;
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "{label}: expected 400 Bad Request, got:\n{resp}"
        );
    }

    // Valid IPv6 literal Host with port succeeds and populates X-Forwarded-Host.
    let ok_req = Request::builder()
        .method("GET")
        .uri("/ipv6-host")
        .header(header::HOST, "[::1]:8080")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let ok_resp = send_http1(proxy.addr, ok_req).await;
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let echo: EchoPayload =
        serde_json::from_slice(&ok_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        echo.headers.get("x-forwarded-host"),
        Some(&vec!["[::1]:8080".to_owned()])
    );

    // HTTP/2 mismatched :authority vs Host is rejected with 400.
    let stream = TcpStream::connect(proxy.addr).await.unwrap();
    let (mut h2_sender, h2_conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        TokioIo::new(stream),
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });
    let h2_conflict = Request::builder()
        .method("GET")
        .uri("http://a.example/check")
        .header(header::HOST, "b.example")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let h2_resp = h2_sender.send_request(h2_conflict).await.unwrap();
    assert_eq!(h2_resp.status(), StatusCode::BAD_REQUEST);

    proxy.shutdown().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn t_xf_01_spoofed_xff_from_untrusted_peer_ignored_for_rate_limit_and_forwarded() {
    let backend = TestBackend::start(BackendMode::Echo);
    let mut cfg = base_proxy_config(&backend.base_url());
    cfg.server.trusted_proxies = vec!["10.0.0.0/8".parse().unwrap()];
    cfg.routes[0].rate_limit = Some(RateLimitConfig {
        requests_per_second: 1,
        burst: Some(1),
        key: "client_ip".to_owned(),
        max_tracked_keys: 1_000,
    });

    let proxy = TestProxy::start_with_config(&cfg);

    // First request from untrusted loopback peer spoofs XFF 198.51.100.1 -> allowed (peer 127.0.0.1).
    let req1 = Request::builder()
        .method("GET")
        .uri("/limited")
        .header(header::HOST, "localhost")
        .header("x-forwarded-for", "198.51.100.1")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp1 = send_http1(proxy.addr, req1).await;
    assert_eq!(resp1.status(), StatusCode::OK);

    // Second request immediately after spoofs a DIFFERENT XFF IP, but since 127.0.0.1 is
    // untrusted, the rate-limiter still keys by peer IP 127.0.0.1 and returns 429.
    let req2 = Request::builder()
        .method("GET")
        .uri("/limited")
        .header(header::HOST, "localhost")
        .header("x-forwarded-for", "203.0.113.99")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp2 = send_http1(proxy.addr, req2).await;
    assert_eq!(resp2.status(), StatusCode::TOO_MANY_REQUESTS);

    proxy.shutdown().await;
    backend.shutdown().await;
}

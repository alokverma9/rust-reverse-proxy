//! Security regression tests for HTTP request smuggling, header injection,
//! hop-by-hop stripping order, and upstream response header bounds.
//!
//! Covers SECURITY.md §7 catalog items: `T-SM-01`..`T-SM-04`, `T-HI-01`..`T-HI-02`,
//! `T-HB-01`, and `SEC-10`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test assertions"
)]

mod common;

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use common::{BackendMode, EchoPayload, TestBackend, TestProxy, base_proxy_config, send_http1};
use ferrogate::config::load::load_str;
use ferrogate::config::validate::{ValidationMode, validate};
use ferrogate::proxy::handler::sanitize_log_field;
use ferrogate::server::bind_tcp_listener;
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

struct CountingBackend {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    cancel: CancellationToken,
    tracker: TaskTracker,
}

impl CountingBackend {
    fn start() -> Self {
        let listener =
            bind_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let cancel = CancellationToken::new();
        let tracker = TaskTracker::new();

        let loop_hits = Arc::clone(&hits);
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
                let hits = Arc::clone(&loop_hits);
                loop_tracker.spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let is_health = req
                            .headers()
                            .get(header::USER_AGENT)
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|ua| ua.starts_with("ferrogate-health/"));
                        if !is_health {
                            hits.fetch_add(1, Ordering::SeqCst);
                        }
                        async move {
                            Ok::<_, Infallible>(http::Response::new(
                                Empty::<Bytes>::new()
                                    .map_err(|never| match never {})
                                    .boxed(),
                            ))
                        }
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        Self {
            addr,
            hits,
            cancel,
            tracker,
        }
    }

    fn count(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    async fn shutdown(self) {
        self.cancel.cancel();
        self.tracker.close();
        self.tracker.wait().await;
    }
}

async fn send_raw_bytes(addr: SocketAddr, raw: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(raw).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stream.read_to_end(&mut buf),
    )
    .await;
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn t_sm_01_cl_plus_te_never_forwards_both_and_closes_connection() {
    let backend = TestBackend::start(BackendMode::Echo);
    let proxy = TestProxy::start_with_backend(&backend.base_url(), false, false);

    // Send CL + TE followed by a smuggled second request on the same TCP stream.
    // Per RFC 9112 §6.3, hyper strips Content-Length, decodes strictly via chunked,
    // forces `Connection: close`, and Ferrogate strips `Transfer-Encoding` before forwarding.
    let smuggle_attempt = b"POST /first HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let resp = send_raw_bytes(proxy.addr, smuggle_attempt).await;
    assert!(
        resp.starts_with("HTTP/1.1 200 OK\r\n"),
        "expected first request response, got:\n{resp}"
    );
    let lower = resp.to_ascii_lowercase();
    assert!(
        lower.contains("connection: close\r\n"),
        "hyper must force Connection: close on CL+TE:\n{resp}"
    );
    assert_eq!(
        lower.matches("http/1.1 ").count(),
        1,
        "smuggled second request must never be processed:\n{resp}"
    );
    let body_start = resp.find("\r\n\r\n").unwrap() + 4;
    let echo: EchoPayload = serde_json::from_str(&resp[body_start..]).unwrap();
    assert_eq!(echo.path, "/first");
    assert_eq!(echo.body, "");
    assert!(
        !(echo.headers.contains_key("content-length")
            && echo.headers.contains_key("transfer-encoding")),
        "backend must never receive both Content-Length and Transfer-Encoding: {:?}",
        echo.headers
    );
    assert!(!echo.headers.contains_key("content-length"));

    proxy.shutdown().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn t_sm_02_to_04_rejects_ambiguous_framing_and_obs_fold_with_zero_backend_hits() {
    let backend = CountingBackend::start();
    let proxy = TestProxy::start_with_backend(&format!("http://{}", backend.addr), false, false);

    let cases: &[(&str, &[u8])] = &[
        (
            "T-SM-02 conflicting Content-Length",
            b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello",
        ),
        (
            "T-SM-03 TE chunked, identity",
            b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked, identity\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        ),
        (
            "T-SM-03 space before header colon",
            b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding : chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
        ),
        (
            "T-SM-04 obsolete line folding",
            b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Folded: foo\r\n bar\r\nConnection: close\r\n\r\n",
        ),
    ];

    for (name, payload) in cases {
        let resp = send_raw_bytes(proxy.addr, payload).await;
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "{name}: expected 400 Bad Request, got:\n{resp}"
        );
    }

    assert_eq!(
        backend.count(),
        0,
        "smuggled/ambiguous requests must never reach backend"
    );

    proxy.shutdown().await;
    backend.shutdown().await;
}

#[test]
fn t_hi_01_crlf_in_config_transform_rejected_by_validation() {
    let raw = r#"
[[upstreams]]
name = "app"
backends = [{ url = "http://127.0.0.1:3000" }]

[[routes]]
name = "api"
upstream = "app"
[routes.transform.request_headers]
set = { "X-Injected" = "ok\r\nEvil: injected" }
"#;
    let loaded = load_str(Path::new("crlf-transform.toml"), raw).unwrap();
    let report = validate(&loaded.config, ValidationMode::Check);
    assert!(report.has_errors());
    assert!(
        report.errors().any(|d| d.rule == "V-23"),
        "expected V-23 diagnostic for CRLF in transform header value"
    );
}

#[tokio::test]
async fn t_hi_02_crlf_in_inbound_request_rejected_and_log_sanitized() {
    let backend = CountingBackend::start();
    let proxy = TestProxy::start_with_backend(&format!("http://{}", backend.addr), false, false);

    let payloads: &[&[u8]] = &[
        b"GET /ok\r\nX-Injected:1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        b"GET /ok?a=1\n2 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Evil: a\r\rb\r\nConnection: close\r\n\r\n",
    ];

    for raw in payloads {
        let resp = send_raw_bytes(proxy.addr, raw).await;
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "expected 400 for CRLF payload, got:\n{resp}"
        );
    }
    assert_eq!(backend.count(), 0);

    let sanitized = sanitize_log_field("/path\r\n{\"forged\":true}\x00");
    assert!(!sanitized.contains('\r'));
    assert!(!sanitized.contains('\n'));
    assert!(!sanitized.contains('\0'));

    proxy.shutdown().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn t_hb_01_connection_nominated_forwarding_headers_cannot_erase_proxy_headers() {
    let backend = TestBackend::start(BackendMode::Echo);
    let proxy = TestProxy::start_with_backend(&backend.base_url(), false, false);

    let req = Request::builder()
        .method("GET")
        .uri("/check")
        .header(header::HOST, "api.example.com")
        .header(
            header::CONNECTION,
            "x-forwarded-for, x-request-id, x-forwarded-host, x-forwarded-proto, x-custom-hop",
        )
        .header("x-forwarded-for", "198.51.100.9")
        .header("x-request-id", "spoofed-hop-id")
        .header("x-custom-hop", "should-disappear")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp = send_http1(proxy.addr, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let echo: EchoPayload = serde_json::from_slice(&body).unwrap();

    assert!(
        !echo.headers.contains_key("x-custom-hop"),
        "Connection-nominated custom hop header must be stripped"
    );
    assert_eq!(
        echo.headers.get("x-forwarded-for"),
        Some(&vec!["127.0.0.1".to_owned()]),
        "proxy must still emit X-Forwarded-For after stripping Connection-nominated headers"
    );
    assert!(
        echo.headers.contains_key("x-request-id"),
        "proxy must still emit X-Request-Id"
    );
    assert_eq!(
        echo.headers.get("x-forwarded-host"),
        Some(&vec!["api.example.com".to_owned()])
    );
    assert_eq!(
        echo.headers.get("x-forwarded-proto"),
        Some(&vec!["http".to_owned()])
    );

    proxy.shutdown().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn sec_10_caps_oversized_upstream_response_headers_with_502() {
    let listener = bind_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    let backend_addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let loop_cancel = cancel.clone();

    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                () = loop_cancel.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((mut stream, _)) = accepted else {
                break;
            };
            tokio::spawn(async move {
                let mut req_buf = [0_u8; 1024];
                let _ = stream.read(&mut req_buf).await;
                let huge = "x".repeat(20 * 1024);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nX-Huge: {huge}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let cfg = base_proxy_config(&format!("http://{backend_addr}"));
    let proxy = TestProxy::start_with_config(&cfg);

    let req = Request::builder()
        .method("GET")
        .uri("/oversized-upstream-headers")
        .header(header::HOST, "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = send_http1(proxy.addr, req).await;
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

    proxy.shutdown().await;
    cancel.cancel();
}

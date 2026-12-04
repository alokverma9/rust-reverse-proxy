//! Integration tests for request body, URI, and header limits.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    missing_docs,
    reason = "integration test assertions"
)]

mod common;

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use common::{BackendMode, TestBackend, TestProxy, send_http1, send_request};
use ferrogate::config::Config;
use ferrogate::config::model::{
    BackendConfig, CircuitBreakerConfig, HealthCheckConfig, LbAlgorithm, PoolConfig, RetryConfig,
    RouteConfig, TimeoutOverrides, TransformConfig, UpstreamConfig,
};
use http::{Request, StatusCode};
use http_body::{Body, Frame};
use http_body_util::{BodyExt, Empty, Full};
use hyper_util::rt::TokioIo;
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

struct ChunkedVecBody {
    chunks: VecDeque<Bytes>,
}

impl Body for ChunkedVecBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.chunks.pop_front() {
            Some(chunk) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            None => Poll::Ready(None),
        }
    }
}

#[tokio::test]
async fn oversized_content_length_body_returns_413() {
    let backend = TestBackend::start(BackendMode::Echo);
    let mut cfg = base_config(backend.base_url());
    cfg.defaults.limits.max_request_body_bytes = 16;

    let proxy = TestProxy::start_with_config(&cfg);

    let req = Request::builder()
        .method("POST")
        .uri("/upload")
        .header("host", "localhost")
        .body(Full::new(Bytes::from(vec![b'a'; 64])))
        .unwrap();
    let resp = send_http1(proxy.addr, req).await;
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"]["code"], "payload_too_large");

    proxy.shutdown().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn oversized_chunked_body_returns_413() {
    let backend = TestBackend::start(BackendMode::Echo);
    let mut cfg = base_config(backend.base_url());
    cfg.defaults.limits.max_request_body_bytes = 10;

    let proxy = TestProxy::start_with_config(&cfg);

    let body = ChunkedVecBody {
        chunks: VecDeque::from([Bytes::from_static(b"123456"), Bytes::from_static(b"789012")]),
    };
    let req = Request::builder()
        .method("POST")
        .uri("/stream-upload")
        .header("host", "localhost")
        .body(body)
        .unwrap();

    let stream = TcpStream::connect(proxy.addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    proxy.shutdown().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn oversized_uri_returns_414_before_routing() {
    let backend = TestBackend::start(BackendMode::Echo);
    let mut cfg = base_config(backend.base_url());
    cfg.server.max_uri_bytes = 32;

    let proxy = TestProxy::start_with_config(&cfg);
    let long_path = format!("/{}", "a".repeat(64));
    let req = Request::builder()
        .method("GET")
        .uri(long_path)
        .header("host", "localhost")
        .body(Empty::<Bytes>::new())
        .unwrap();

    let (status, _headers, body) = send_request(proxy.addr, req).await;
    assert_eq!(status, StatusCode::URI_TOO_LONG);
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"]["code"], "uri_too_long");

    proxy.shutdown().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn oversized_headers_return_431() {
    let backend = TestBackend::start(BackendMode::Echo);
    let mut cfg = base_config(backend.base_url());
    cfg.server.max_header_bytes = 128;

    let proxy = TestProxy::start_with_config(&cfg);
    let req = Request::builder()
        .method("GET")
        .uri("/")
        .header("host", "localhost")
        .header("x-big-header", "x".repeat(256))
        .body(Empty::<Bytes>::new())
        .unwrap();

    let (status, _headers, _body) = send_request(proxy.addr, req).await;
    assert_eq!(status, StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);

    proxy.shutdown().await;
    backend.shutdown().await;
}

//! Shared integration test harness: configurable `TestBackend`, `TestProxy`,
//! and HTTP client helpers.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    missing_docs,
    reason = "integration test support helpers"
)]

pub mod certs;

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use ferrogate::config::Config;
use ferrogate::config::model::{
    BackendConfig, CircuitBreakerConfig, HealthCheckConfig, LbAlgorithm, PoolConfig, RetryConfig,
    RouteConfig, TimeoutOverrides, TransformConfig, UpstreamConfig,
};
use ferrogate::server::{RunningProxy, bind_tcp_listener, start_proxy};
use http::{Request, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

pub type TestBody = BoxBody<Bytes, std::io::Error>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EchoPayload {
    pub method: String,
    pub uri: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: BTreeMap<String, Vec<String>>,
    pub body: String,
}

#[derive(Clone)]
pub enum BackendMode {
    Echo,
    Status(StatusCode),
    Delay {
        delay: Duration,
        status: StatusCode,
        body: Bytes,
    },
    ChunkedGated {
        first: Bytes,
        second: Bytes,
        gate: Arc<tokio::sync::Notify>,
        first_sent: Arc<tokio::sync::Notify>,
    },
    Large {
        size: usize,
    },
    DropImmediately,
}

pub struct TestBackend {
    pub addr: SocketAddr,
    cancel: CancellationToken,
    tracker: TaskTracker,
}

impl TestBackend {
    pub fn start(mode: BackendMode) -> Self {
        let listener =
            bind_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let tracker = TaskTracker::new();

        let loop_cancel = cancel.clone();
        let loop_tracker = tracker.clone();
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    () = loop_cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let Ok((stream, _peer)) = accepted else {
                    break;
                };
                let mode = mode.clone();
                let conn_cancel = loop_cancel.clone();
                loop_tracker.spawn(async move {
                    if matches!(mode, BackendMode::DropImmediately) {
                        drop(stream);
                        return;
                    }
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let mode = mode.clone();
                        async move { Ok::<_, Infallible>(handle_backend_request(req, mode).await) }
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
                });
            }
        });

        Self {
            addr,
            cancel,
            tracker,
        }
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub async fn shutdown(self) {
        self.cancel.cancel();
        self.tracker.close();
        self.tracker.wait().await;
    }
}

async fn handle_backend_request(req: Request<Incoming>, mode: BackendMode) -> Response<TestBody> {
    match mode {
        BackendMode::Echo => echo_response(req).await,
        BackendMode::Status(status) => {
            let body = Empty::<Bytes>::new()
                .map_err(|never| match never {})
                .boxed();
            let mut resp = Response::new(body);
            *resp.status_mut() = status;
            resp
        }
        BackendMode::Delay {
            delay,
            status,
            body,
        } => {
            tokio::time::sleep(delay).await;
            let body = Full::new(body).map_err(|never| match never {}).boxed();
            let mut resp = Response::new(body);
            *resp.status_mut() = status;
            resp
        }
        BackendMode::ChunkedGated {
            first,
            second,
            gate,
            first_sent,
        } => {
            if req.uri().path() == "/healthz"
                && req
                    .headers()
                    .get(http::header::USER_AGENT)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|ua| ua.starts_with("ferrogate-health/"))
            {
                return Response::new(
                    Empty::<Bytes>::new()
                        .map_err(|never| match never {})
                        .boxed(),
                );
            }
            let (tx, rx) = mpsc::channel(4);
            tokio::spawn(async move {
                let _ = tx.send(Ok(Frame::data(first))).await;
                first_sent.notify_one();
                gate.notified().await;
                let _ = tx.send(Ok(Frame::data(second))).await;
            });
            Response::new(ChannelBody { rx }.boxed())
        }
        BackendMode::Large { size } => {
            let data = Bytes::from(vec![b'x'; size]);
            let body = Full::new(data).map_err(|never| match never {}).boxed();
            Response::new(body)
        }
        BackendMode::DropImmediately => {
            unreachable!("handled before hyper")
        }
    }
}

async fn echo_response(req: Request<Incoming>) -> Response<TestBody> {
    let method = req.method().to_string();
    let uri = req.uri().to_string();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);
    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, value) in req.headers() {
        headers
            .entry(name.as_str().to_owned())
            .or_default()
            .push(value.to_str().unwrap_or("<non-utf8>").to_owned());
    }
    let body_bytes = req
        .into_body()
        .collect()
        .await
        .map_or_default(http_body_util::Collected::to_bytes);
    let payload = EchoPayload {
        method,
        uri,
        path,
        query,
        headers,
        body: String::from_utf8_lossy(&body_bytes).into_owned(),
    };
    let json = serde_json::to_vec(&payload).unwrap();
    let body = Full::new(Bytes::from(json))
        .map_err(|never| match never {})
        .boxed();
    let mut resp = Response::new(body);
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    resp.headers_mut().insert(
        http::header::CONNECTION,
        http::HeaderValue::from_static("x-backend-hop"),
    );
    resp.headers_mut().insert(
        http::header::HeaderName::from_static("x-backend-hop"),
        http::HeaderValue::from_static("should-be-stripped"),
    );
    resp
}

struct ChannelBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

pub struct TestProxy {
    pub addr: SocketAddr,
    pub admin_addr: SocketAddr,
    cancel: CancellationToken,
    running: RunningProxy,
}

impl TestProxy {
    pub fn start_with_backend(backend_url: &str, preserve_host: bool, add_via: bool) -> Self {
        let mut cfg = Config::default();
        cfg.server.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        cfg.admin.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        cfg.server.preserve_host = preserve_host;
        cfg.server.add_via = add_via;
        cfg.logging.access_log = false;
        cfg.upstreams.push(UpstreamConfig {
            name: "test".to_owned(),
            algorithm: LbAlgorithm::default(),
            backends: vec![BackendConfig {
                url: backend_url.to_owned(),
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
            name: "default".to_owned(),
            host: None,
            path_prefix: "/".to_owned(),
            upstream: "test".to_owned(),
            strip_prefix: None,
            rewrite_prefix: None,
            max_request_body_bytes: None,
            timeouts: TimeoutOverrides::default(),
            rate_limit: None,
            auth: None,
            transform: TransformConfig::default(),
        });

        Self::start_with_config(&cfg)
    }

    pub fn start_with_config(cfg: &Config) -> Self {
        let mut cfg = cfg.clone();
        if cfg.admin.listen.port() == 9090 {
            cfg.admin.listen.set_port(0);
        }
        let cancel = CancellationToken::new();
        let running = start_proxy(&cfg, &cancel).unwrap();
        let addr = running.listen_addr;
        let admin_addr = running.admin_addr;
        Self {
            addr,
            admin_addr,
            cancel,
            running,
        }
    }

    pub async fn shutdown(self) {
        self.cancel.cancel();
        let _ = self.running.accept_task.await;
        if let Some(tls_task) = self.running.tls_accept_task {
            let _ = tls_task.await;
        }
        self.running.tracker.close();
        self.running.tracker.wait().await;
    }
}

pub fn base_proxy_config(backend_url: &str) -> Config {
    let mut cfg = Config::default();
    cfg.server.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.admin.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.logging.access_log = false;
    cfg.upstreams.push(UpstreamConfig {
        name: "test".to_owned(),
        algorithm: LbAlgorithm::default(),
        backends: vec![BackendConfig {
            url: backend_url.to_owned(),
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
        name: "default".to_owned(),
        host: None,
        path_prefix: "/".to_owned(),
        upstream: "test".to_owned(),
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

pub async fn shutdown_proxy(running: RunningProxy, cancel: CancellationToken) {
    cancel.cancel();
    let _ = running.accept_task.await;
    if let Some(tls_task) = running.tls_accept_task {
        let _ = tls_task.await;
    }
    running.tracker.close();
    running.tracker.wait().await;
}

pub async fn send_http1(addr: SocketAddr, mut req: Request<Full<Bytes>>) -> Response<Incoming> {
    req.headers_mut()
        .entry(http::header::HOST)
        .or_insert_with(|| http::HeaderValue::from_static("localhost"));
    let stream = TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender.send_request(req).await.unwrap()
}

pub async fn send_request(
    addr: SocketAddr,
    req: Request<Empty<Bytes>>,
) -> (StatusCode, http::HeaderMap, Bytes) {
    let req = req.map(|_| Full::new(Bytes::new()));
    let resp = send_http1(addr, req).await;
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, headers, body)
}

pub async fn send_raw(addr: SocketAddr, raw: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(raw).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

//! Hyper HTTP/1.1 and HTTP/2 connection serving via `auto::Builder`.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response};
use http_body::Body;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::Watcher;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::config::model::ServerConfig;
use crate::observability::metrics::{TlsVersionLabel, record_tls_handshake};

const DEFAULT_H2_MAX_PENDING_RESET_STREAMS: usize = 20;
const DEFAULT_H2_MAX_LOCAL_ERROR_RESET_STREAMS: usize = 256;

/// Build a configured `hyper_util` HTTP/1.1 + HTTP/2 connection builder
/// from [`ServerConfig`].
#[must_use]
pub fn build_http_builder(cfg: &ServerConfig) -> auto::Builder<TokioExecutor> {
    let mut builder = auto::Builder::new(TokioExecutor::new());

    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(cfg.header_read_timeout)
        // Allow up to 101 headers through hyper so `ProxyHandler` can return a
        // structured JSON `431` response at > 100 while bounding parser work.
        .max_headers(101)
        // hyper panics if `max_buf_size` is below its internal 8 KiB minimum;
        // `ProxyHandler` enforces smaller `max_header_bytes` limits explicitly.
        .max_buf_size(cfg.max_header_bytes.max(8 * 1024))
        .keep_alive(true);

    let max_header_list_size = u32::try_from(cfg.http2.max_header_list_size).unwrap_or(u32::MAX);
    let h2_keep_alive_interval =
        (cfg.keep_alive_timeout / 2).clamp(Duration::from_secs(1), Duration::from_secs(30));
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(cfg.http2.max_concurrent_streams)
        .max_header_list_size(max_header_list_size)
        .max_pending_accept_reset_streams(DEFAULT_H2_MAX_PENDING_RESET_STREAMS)
        .max_local_error_reset_streams(DEFAULT_H2_MAX_LOCAL_ERROR_RESET_STREAMS)
        .keep_alive_interval(Some(h2_keep_alive_interval))
        .keep_alive_timeout(cfg.keep_alive_timeout);

    builder
}

/// Serve HTTP/1.1 or HTTP/2 requests on a single accepted stream until the
/// connection closes or `cancel` triggers graceful shutdown.
pub async fn serve_connection<S, F, Fut, B>(
    builder: &auto::Builder<TokioExecutor>,
    stream: S,
    peer_addr: SocketAddr,
    cancel: CancellationToken,
    handler: F,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request<Incoming>, SocketAddr) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let io = TokioIo::new(stream);
    let svc = service_fn(move |req: Request<Incoming>| {
        let handler = handler.clone();
        async move { Ok::<_, Infallible>(handler(req, peer_addr).await) }
    });

    let conn = builder.serve_connection(io, svc);
    tokio::pin!(conn);

    tokio::select! {
        res = conn.as_mut() => {
            if let Err(err) = res {
                debug!(peer = %peer_addr, error = %err, "HTTP connection ended with error");
            }
        }
        () = cancel.cancelled() => {
            conn.as_mut().graceful_shutdown();
            if let Err(err) = conn.await {
                debug!(peer = %peer_addr, error = %err, "HTTP connection ended during graceful shutdown");
            }
        }
    }
}

/// Serve HTTP/1.1 or HTTP/2 requests on a single accepted stream watched by
/// [`hyper_util::server::graceful::Watcher`], aborting if `force_close` fires.
pub async fn serve_connection_watched<S, F, Fut, B>(
    builder: &auto::Builder<TokioExecutor>,
    stream: S,
    peer_addr: SocketAddr,
    watcher: Watcher,
    force_close: CancellationToken,
    handler: F,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request<Incoming>, SocketAddr) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let io = TokioIo::new(stream);
    let svc = service_fn(move |req: Request<Incoming>| {
        let handler = handler.clone();
        async move { Ok::<_, Infallible>(handler(req, peer_addr).await) }
    });

    let conn = builder.serve_connection(io, svc);
    let conn_fut = watcher.watch(conn);
    tokio::pin!(conn_fut);

    tokio::select! {
        biased;
        () = force_close.cancelled() => {
            debug!(peer = %peer_addr, "HTTP connection force-closed at shutdown deadline");
        }
        res = conn_fut.as_mut() => {
            if let Err(err) = res {
                debug!(peer = %peer_addr, error = %err, "HTTP connection ended with error");
            }
        }
    }
}

async fn accept_tls_stream(
    acceptor: TlsAcceptor,
    handshake_timeout: Duration,
    stream: TcpStream,
    peer_addr: SocketAddr,
    force_close: &CancellationToken,
) -> Option<tokio_rustls::server::TlsStream<TcpStream>> {
    let handshake = tokio::time::timeout(handshake_timeout, acceptor.accept(stream));
    let tls_stream = tokio::select! {
        biased;
        () = force_close.cancelled() => {
            debug!(peer = %peer_addr, "TLS handshake cancelled at shutdown deadline");
            return None;
        }
        res = handshake => match res {
            Ok(Ok(tls_stream)) => tls_stream,
            Ok(Err(err)) => {
                record_tls_handshake(false, TlsVersionLabel::Unknown);
                debug!(
                    event = "tls_handshake_failed",
                    peer = %peer_addr,
                    error = %err,
                    reason = "handshake_error",
                    "TLS handshake failed"
                );
                return None;
            }
            Err(_) => {
                record_tls_handshake(false, TlsVersionLabel::Unknown);
                warn!(
                    event = "tls_handshake_failed",
                    peer = %peer_addr,
                    reason = "handshake_timeout",
                    "TLS handshake failed"
                );
                return None;
            }
        }
    };

    let (_, session) = tls_stream.get_ref();
    let version = session.protocol_version();
    let version_label = match version {
        Some(rustls::ProtocolVersion::TLSv1_2) => TlsVersionLabel::V1_2,
        Some(rustls::ProtocolVersion::TLSv1_3) => TlsVersionLabel::V1_3,
        _ => TlsVersionLabel::Unknown,
    };
    record_tls_handshake(true, version_label);
    let alpn = session
        .alpn_protocol()
        .map(|proto| String::from_utf8_lossy(proto).into_owned());
    debug!(
        peer = %peer_addr,
        outcome = "ok",
        ?version,
        ?alpn,
        "TLS handshake completed"
    );

    Some(tls_stream)
}

/// Perform a TLS handshake within `handshake_timeout` and serve HTTP/1.1 or
/// ALPN-negotiated HTTP/2 requests on the resulting stream.
#[allow(clippy::too_many_arguments)] // reason: connection parameters mirror serve_connection plus TLS acceptor and timeout
pub async fn serve_tls_connection<F, Fut, B>(
    builder: &auto::Builder<TokioExecutor>,
    acceptor: TlsAcceptor,
    handshake_timeout: Duration,
    stream: TcpStream,
    peer_addr: SocketAddr,
    cancel: CancellationToken,
    handler: F,
) where
    F: Fn(Request<Incoming>, SocketAddr) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let Some(tls_stream) =
        accept_tls_stream(acceptor, handshake_timeout, stream, peer_addr, &cancel).await
    else {
        return;
    };

    serve_connection(builder, tls_stream, peer_addr, cancel, handler).await;
}

/// Perform a TLS handshake and serve HTTP/1.1 or HTTP/2 requests watched by
/// [`hyper_util::server::graceful::Watcher`], aborting if `force_close` fires.
#[allow(clippy::too_many_arguments)] // reason: connection parameters mirror serve_tls_connection plus graceful watcher
pub async fn serve_tls_connection_watched<F, Fut, B>(
    builder: &auto::Builder<TokioExecutor>,
    acceptor: TlsAcceptor,
    handshake_timeout: Duration,
    stream: TcpStream,
    peer_addr: SocketAddr,
    watcher: Watcher,
    force_close: CancellationToken,
    handler: F,
) where
    F: Fn(Request<Incoming>, SocketAddr) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let Some(tls_stream) =
        accept_tls_stream(acceptor, handshake_timeout, stream, peer_addr, &force_close).await
    else {
        return;
    };

    serve_connection_watched(
        builder,
        tls_stream,
        peer_addr,
        watcher,
        force_close,
        handler,
    )
    .await;
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    use http_body_util::Full;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_util::task::TaskTracker;

    use super::*;
    use crate::server::listener::{bind_tcp_listener, run_accept_loop};

    #[tokio::test]
    async fn serves_http1_request_via_auto_builder() {
        let cfg = ServerConfig::default();
        let builder = Arc::new(build_http_builder(&cfg));
        let listener =
            bind_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let bound = listener.local_addr().unwrap();

        let tracker = TaskTracker::new();
        let cancel = CancellationToken::new();

        let loop_tracker = tracker.clone();
        let loop_cancel = cancel.clone();
        let loop_task = tokio::spawn(async move {
            run_accept_loop(
                listener,
                16,
                loop_tracker,
                loop_cancel.clone(),
                move |stream, peer| {
                    let builder = Arc::clone(&builder);
                    let cancel = loop_cancel.clone();
                    async move {
                        serve_connection(&builder, stream, peer, cancel, |_req, _peer| async {
                            Response::new(Full::new(Bytes::from_static(b"hello ferrogate")))
                        })
                        .await;
                    }
                },
            )
            .await;
        });

        let mut client = TcpStream::connect(bound).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();

        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let response_text = String::from_utf8_lossy(&response);
        assert!(response_text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(response_text.ends_with("hello ferrogate"));

        cancel.cancel();
        loop_task.await.unwrap();
        tracker.close();
        tracker.wait().await;
    }
}

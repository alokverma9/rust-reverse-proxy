//! Deterministic HTTP/1.1 and HTTP/2 sample backend for load and soak testing.
//!
//! Binds a TCP listener with `TCP_NODELAY`, serves a pre-allocated response body
//! with zero per-request heap allocations for the payload, and exits cleanly on
//! `SIGINT` or `SIGTERM`.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use tokio::net::TcpListener;
use tokio::signal;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

#[derive(Clone)]
struct BackendState {
    body: Bytes,
    health_body: Bytes,
}

fn parse_args() -> Result<(SocketAddr, usize), String> {
    let mut listen: SocketAddr = "127.0.0.1:19001"
        .parse()
        .map_err(|err| format!("invalid default address: {err}"))?;
    let mut body_bytes: usize = 3;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--listen" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--listen requires a socket address".to_owned())?;
                listen = val
                    .parse()
                    .map_err(|err| format!("invalid --listen '{val}': {err}"))?;
            }
            "--body-bytes" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--body-bytes requires a byte count".to_owned())?;
                body_bytes = val
                    .parse()
                    .map_err(|err| format!("invalid --body-bytes '{val}': {err}"))?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    Ok((listen, body_bytes))
}

fn handle_request(req: &Request<Incoming>, state: &BackendState) -> Response<Full<Bytes>> {
    let payload = if req.uri().path() == "/health" {
        state.health_body.clone()
    } else {
        state.body.clone()
    };

    let mut resp = Response::new(Full::new(payload));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) = signal::unix::signal(signal::unix::SignalKind::terminate()) {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (listen_addr, body_bytes) = parse_args()?;
    let payload = if body_bytes == 3 {
        Bytes::from_static(b"ok\n")
    } else {
        Bytes::from(vec![b'x'; body_bytes])
    };

    let state = Arc::new(BackendState {
        body: payload,
        health_body: Bytes::from_static(b"ok\n"),
    });

    let listener = TcpListener::bind(listen_addr).await?;
    let cancel = CancellationToken::new();
    let tracker = TaskTracker::new();

    loop {
        tokio::select! {
            () = shutdown_signal() => {
                cancel.cancel();
                break;
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let _ = stream.set_nodelay(true);
                let state = Arc::clone(&state);
                let conn_cancel = cancel.clone();

                tracker.spawn(async move {
                    let io = TokioIo::new(stream);
                    let service = service_fn(move |req| {
                        std::future::ready(Ok::<_, Infallible>(handle_request(&req, &state)))
                    });
                    let builder = AutoBuilder::new(TokioExecutor::new());
                    let conn = builder.serve_connection_with_upgrades(io, service);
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
        }
    }

    tracker.close();
    tracker.wait().await;
    Ok(())
}

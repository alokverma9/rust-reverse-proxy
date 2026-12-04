//! High-level proxy server startup and shutdown wiring.

use std::net::SocketAddr;
use std::sync::Arc;

use thiserror::Error;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config::Config;
use crate::health::spawn_health_checkers;
use crate::policy::{DEFAULT_RATE_LIMIT_GC_INTERVAL, spawn_rate_limit_gc};
use crate::proxy::client::ClientError;
use crate::proxy::handler::ProxyHandler;
use crate::server::http::{build_http_builder, serve_connection};
use crate::server::listener::{ServerError, bind_tcp_listener, run_accept_loop};

/// Errors returned while starting the proxy server.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum StartupError {
    /// Failed to bind the data-plane TCP listener.
    #[error(transparent)]
    Listener(#[from] ServerError),

    /// Failed to initialize the upstream proxy handler.
    #[error(transparent)]
    Client(#[from] ClientError),
}

/// Running data-plane server handle.
#[derive(Debug)]
pub struct RunningProxy {
    /// Actual bound socket address (useful when listening on port `0`).
    pub listen_addr: SocketAddr,
    /// Task tracker covering all active connection tasks.
    pub tracker: TaskTracker,
    /// Accept-loop task handle.
    pub accept_task: JoinHandle<()>,
}

/// Bind the configured listener and spawn the data-plane accept loop.
///
/// # Errors
///
/// Returns [`StartupError`] if binding the socket or initializing the proxy
/// handler fails.
pub fn start_proxy(cfg: &Config, cancel: &CancellationToken) -> Result<RunningProxy, StartupError> {
    let listener = bind_tcp_listener(cfg.server.listen)?;
    let listen_addr = listener.local_addr().map_err(|source| ServerError::Bind {
        addr: cfg.server.listen,
        source,
    })?;

    let handler = Arc::new(ProxyHandler::from_config(cfg)?);
    let builder = Arc::new(build_http_builder(&cfg.server));
    let tracker = TaskTracker::new();

    {
        let state = handler.state().load();
        spawn_health_checkers(state.pools(), &tracker, cancel);
    }
    spawn_rate_limit_gc(
        Arc::clone(handler.state()),
        &tracker,
        cancel,
        DEFAULT_RATE_LIMIT_GC_INTERVAL,
    );

    let loop_tracker = tracker.clone();
    let loop_cancel = cancel.clone();
    let max_connections = cfg.server.max_connections;

    let accept_task = tokio::spawn(async move {
        run_accept_loop(
            listener,
            max_connections,
            loop_tracker,
            loop_cancel.clone(),
            move |stream, peer| {
                let builder = Arc::clone(&builder);
                let handler = Arc::clone(&handler);
                let cancel = loop_cancel.clone();
                async move {
                    serve_connection(&builder, stream, peer, cancel, move |req, peer_addr| {
                        let handler = Arc::clone(&handler);
                        async move { handler.handle(req, peer_addr).await }
                    })
                    .await;
                }
            },
        )
        .await;
    });

    Ok(RunningProxy {
        listen_addr,
        tracker,
        accept_task,
    })
}

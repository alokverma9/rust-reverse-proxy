//! High-level proxy server startup and shutdown wiring.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use arc_swap::ArcSwap;
use thiserror::Error;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::admin::{AdminError, AdminState, load_admin_token, start_admin_server};
use crate::config::Config;
use crate::health::spawn_health_checkers;
use crate::observability::metrics::{ListenerKind, init_metrics};
use crate::policy::{DEFAULT_RATE_LIMIT_GC_INTERVAL, spawn_rate_limit_gc};
use crate::proxy::client::ClientError;
use crate::proxy::handler::ProxyHandler;
use crate::server::http::{build_http_builder, serve_connection, serve_tls_connection};
use crate::server::listener::{ServerError, bind_tcp_listener, run_accept_loop_with_kind};
use crate::tls::{ReloadableTlsConfig, TlsError};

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

    /// Failed to load inbound TLS certificates or private key.
    #[error(transparent)]
    Tls(#[from] TlsError),

    /// Failed to configure or bind the admin-plane listener.
    #[error(transparent)]
    Admin(#[from] AdminError),
}

/// Running data-plane and admin-plane server handle.
#[derive(Debug)]
pub struct RunningProxy {
    /// Actual bound HTTP socket address (useful when listening on port `0`).
    pub listen_addr: SocketAddr,
    /// Actual bound HTTPS socket address, if `[tls]` is configured.
    pub tls_listen_addr: Option<SocketAddr>,
    /// Actual bound admin-plane socket address.
    pub admin_addr: SocketAddr,
    /// Shared admin-plane state (readiness, draining, metrics, reload).
    pub admin_state: AdminState,
    /// Hot-reloadable TLS configuration handle, if `[tls]` is configured.
    pub tls_config: Option<ReloadableTlsConfig>,
    /// Task tracker covering all active connection tasks.
    pub tracker: TaskTracker,
    /// HTTP accept-loop task handle.
    pub accept_task: JoinHandle<()>,
    /// HTTPS accept-loop task handle, if `[tls]` is configured.
    pub tls_accept_task: Option<JoinHandle<()>>,
}

/// Bind the configured listener(s) and spawn the data-plane and admin-plane servers.
///
/// # Errors
///
/// Returns [`StartupError`] if binding a socket, loading TLS certificates,
/// configuring admin auth, or initializing the proxy handler fails.
pub fn start_proxy(cfg: &Config, cancel: &CancellationToken) -> Result<RunningProxy, StartupError> {
    start_proxy_with_path(cfg, None, cancel)
}

type TlsSetup = (
    ReloadableTlsConfig,
    tokio::net::TcpListener,
    SocketAddr,
    std::time::Duration,
);

fn prepare_tls_setup(cfg: &Config) -> Result<Option<TlsSetup>, StartupError> {
    let Some(tls_cfg) = &cfg.tls else {
        return Ok(None);
    };
    let reloadable = ReloadableTlsConfig::new(tls_cfg)?;
    let tls_listener = bind_tcp_listener(tls_cfg.listen)?;
    let tls_addr = tls_listener
        .local_addr()
        .map_err(|source| ServerError::Bind {
            addr: tls_cfg.listen,
            source,
        })?;
    Ok(Some((
        reloadable,
        tls_listener,
        tls_addr,
        tls_cfg.handshake_timeout,
    )))
}

/// Bind the configured listener(s) with an optional on-disk `config_path`
/// used by `POST /admin/v1/config/reload`.
///
/// # Errors
///
/// Returns [`StartupError`] if binding a socket, loading TLS certificates,
/// configuring admin auth, or initializing the proxy handler fails.
pub fn start_proxy_with_path(
    cfg: &Config,
    config_path: Option<PathBuf>,
    cancel: &CancellationToken,
) -> Result<RunningProxy, StartupError> {
    let prometheus = init_metrics();
    let admin_token = load_admin_token(&cfg.admin)?.map(Arc::<str>::from);

    let listener = bind_tcp_listener(cfg.server.listen)?;
    let listen_addr = listener.local_addr().map_err(|source| ServerError::Bind {
        addr: cfg.server.listen,
        source,
    })?;
    let tls_setup = prepare_tls_setup(cfg)?;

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

    let max_connections = cfg.server.max_connections;
    let accept_task = spawn_http_accept_loop(
        listener,
        max_connections,
        &tracker,
        cancel,
        Arc::clone(&builder),
        Arc::clone(&handler),
    );

    let (tls_listen_addr, tls_config, tls_accept_task) =
        if let Some((reloadable, tls_listener, tls_addr, handshake_timeout)) = tls_setup {
            let tls_task = spawn_tls_accept_loop(
                tls_listener,
                max_connections,
                &tracker,
                cancel,
                builder,
                Arc::clone(&handler),
                reloadable.clone(),
                handshake_timeout,
            );
            (Some(tls_addr), Some(reloadable), Some(tls_task))
        } else {
            (None, None, None)
        };

    let admin_state = AdminState {
        shared_state: Arc::clone(handler.state()),
        config: Arc::new(ArcSwap::from_pointee(cfg.clone())),
        config_path,
        tls_config: tls_config.clone(),
        prometheus,
        token: admin_token,
        is_loopback: cfg.admin.listen.ip().is_loopback(),
        started: Arc::new(AtomicBool::new(false)),
        draining: Arc::new(AtomicBool::new(false)),
        reload_in_progress: Arc::new(AtomicBool::new(false)),
        generation: Arc::new(AtomicU64::new(1)),
    };
    let admin_addr = start_admin_server(&cfg.admin, admin_state.clone(), &tracker, cancel)?;
    admin_state.started.store(true, Ordering::Release);

    Ok(RunningProxy {
        listen_addr,
        tls_listen_addr,
        admin_addr,
        admin_state,
        tls_config,
        tracker,
        accept_task,
        tls_accept_task,
    })
}

fn spawn_http_accept_loop(
    listener: tokio::net::TcpListener,
    max_connections: u32,
    tracker: &TaskTracker,
    cancel: &CancellationToken,
    builder: Arc<hyper_util::server::conn::auto::Builder<hyper_util::rt::TokioExecutor>>,
    handler: Arc<ProxyHandler>,
) -> JoinHandle<()> {
    let loop_tracker = tracker.clone();
    let loop_cancel = cancel.clone();
    tokio::spawn(async move {
        run_accept_loop_with_kind(
            listener,
            ListenerKind::Http,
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
    })
}

#[allow(clippy::too_many_arguments)] // reason: accept loop wiring requires listener, limits, TLS handle, and shared server state
fn spawn_tls_accept_loop(
    listener: tokio::net::TcpListener,
    max_connections: u32,
    tracker: &TaskTracker,
    cancel: &CancellationToken,
    builder: Arc<hyper_util::server::conn::auto::Builder<hyper_util::rt::TokioExecutor>>,
    handler: Arc<ProxyHandler>,
    tls_handle: ReloadableTlsConfig,
    handshake_timeout: std::time::Duration,
) -> JoinHandle<()> {
    let tls_tracker = tracker.clone();
    let tls_cancel = cancel.clone();
    tokio::spawn(async move {
        run_accept_loop_with_kind(
            listener,
            ListenerKind::Https,
            max_connections,
            tls_tracker,
            tls_cancel.clone(),
            move |stream, peer| {
                let builder = Arc::clone(&builder);
                let handler = Arc::clone(&handler);
                let acceptor = tls_handle.acceptor();
                let cancel = tls_cancel.clone();
                async move {
                    serve_tls_connection(
                        &builder,
                        acceptor,
                        handshake_timeout,
                        stream,
                        peer,
                        cancel,
                        move |req, peer_addr| {
                            let handler = Arc::clone(&handler);
                            async move { handler.handle_with_proto(req, peer_addr, "https").await }
                        },
                    )
                    .await;
                }
            },
        )
        .await;
    })
}

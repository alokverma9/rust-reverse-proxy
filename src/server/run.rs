//! High-level proxy server startup and shutdown wiring.

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use hyper_util::server::graceful::GracefulShutdown;
use thiserror::Error;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::admin::{AdminError, AdminState, load_admin_token, start_admin_server};
use crate::config::{Config, Secret};
use crate::health::HealthCheckerSupervisor;
use crate::observability::logging::RateLimitedLogGate;
use crate::observability::metrics::{ListenerKind, init_metrics, spawn_metrics_upkeep};
use crate::policy::{DEFAULT_RATE_LIMIT_GC_INTERVAL, spawn_rate_limit_gc};
use crate::proxy::client::ClientError;
use crate::proxy::handler::ProxyHandler;
use crate::server::http::{
    build_http_builder, serve_connection_watched, serve_tls_connection_watched,
};
use crate::server::listener::{ServerError, bind_tcp_listener, run_accept_loop_managed};
use crate::server::reload::ConfigReloader;
use crate::server::shutdown::{ShutdownOutcome, drain_and_shutdown};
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
    /// Shared configuration reload coordinator (`SIGHUP` + `/admin/v1/config/reload`).
    pub reloader: Arc<ConfigReloader>,
    /// Hot-reloadable TLS configuration handle, if `[tls]` is configured.
    pub tls_config: Option<ReloadableTlsConfig>,
    /// Task tracker covering all active connection tasks.
    pub tracker: TaskTracker,
    /// HTTP accept-loop task handle.
    pub accept_task: JoinHandle<()>,
    /// HTTPS accept-loop task handle, if `[tls]` is configured.
    pub tls_accept_task: Option<JoinHandle<()>>,
    pub(crate) root_cancel: CancellationToken,
    pub(crate) accept_cancel: CancellationToken,
    pub(crate) force_close_cancel: CancellationToken,
    pub(crate) graceful: Arc<GracefulShutdown>,
    pub(crate) active_data_conns: Arc<AtomicUsize>,
}

impl RunningProxy {
    /// Drain in-flight connections gracefully up to `drain_timeout`, or exit
    /// immediately if `second_signal` resolves during draining.
    pub async fn shutdown_gracefully<F>(
        self,
        signal: &'static str,
        drain_timeout: Duration,
        second_signal: F,
    ) -> ShutdownOutcome
    where
        F: Future<Output = &'static str>,
    {
        drain_and_shutdown(self, signal, drain_timeout, second_signal).await
    }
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

fn init_health_and_gc(
    handler: &ProxyHandler,
    tracker: &TaskTracker,
    root_cancel: &CancellationToken,
) -> Arc<HealthCheckerSupervisor> {
    let health_supervisor = Arc::new(HealthCheckerSupervisor::new(
        tracker.clone(),
        root_cancel.clone(),
    ));
    {
        let state = handler.state().load();
        health_supervisor.start_initial(state.pools());
    }
    spawn_rate_limit_gc(
        Arc::clone(handler.state()),
        tracker,
        root_cancel,
        DEFAULT_RATE_LIMIT_GC_INTERVAL,
    );
    health_supervisor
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
    let admin_token =
        load_admin_token(&cfg.admin)?.map(|s| Secret::new(Arc::<str>::from(s.expose().as_str())));

    let listener = bind_tcp_listener(cfg.server.listen)?;
    let listen_addr = listener.local_addr().map_err(|source| ServerError::Bind {
        addr: cfg.server.listen,
        source,
    })?;
    let tls_setup = prepare_tls_setup(cfg)?;

    let handler = Arc::new(ProxyHandler::from_config(cfg)?);
    let builder = Arc::new(build_http_builder(&cfg.server));
    let tracker = TaskTracker::new();
    let root_cancel = cancel.clone();
    let accept_cancel = root_cancel.child_token();
    let force_close_cancel = root_cancel.child_token();
    let graceful = Arc::new(GracefulShutdown::new());
    let active_data_conns = Arc::new(AtomicUsize::new(0));
    let health_supervisor = init_health_and_gc(&handler, &tracker, &root_cancel);

    let max_connections = cfg.server.max_connections;
    let accept_task = spawn_http_accept_loop(
        listener,
        max_connections,
        &tracker,
        &accept_cancel,
        &force_close_cancel,
        Arc::clone(&graceful),
        Arc::clone(&active_data_conns),
        Arc::clone(&builder),
        Arc::clone(&handler),
    );

    let (tls_listen_addr, tls_config, tls_accept_task) = spawn_tls_if_configured(
        tls_setup,
        max_connections,
        &tracker,
        &accept_cancel,
        &force_close_cancel,
        &graceful,
        &active_data_conns,
        builder,
        &handler,
    );

    spawn_metrics_upkeep(prometheus.clone(), &tracker, &root_cancel);

    let (admin_addr, admin_state, reloader) = start_admin_and_reloader(
        cfg,
        &handler,
        config_path,
        tls_config.clone(),
        Some(health_supervisor),
        prometheus,
        admin_token,
        &tracker,
        &root_cancel,
    )?;

    Ok(RunningProxy {
        listen_addr,
        tls_listen_addr,
        admin_addr,
        admin_state,
        reloader,
        tls_config,
        tracker,
        accept_task,
        tls_accept_task,
        root_cancel,
        accept_cancel,
        force_close_cancel,
        graceful,
        active_data_conns,
    })
}

#[allow(clippy::too_many_arguments)] // reason: helper bundles admin server startup and reloader initialization
fn start_admin_and_reloader(
    cfg: &Config,
    handler: &Arc<ProxyHandler>,
    config_path: Option<PathBuf>,
    tls_config: Option<ReloadableTlsConfig>,
    health_supervisor: Option<Arc<HealthCheckerSupervisor>>,
    prometheus: metrics_exporter_prometheus::PrometheusHandle,
    token: Option<Secret<Arc<str>>>,
    tracker: &TaskTracker,
    root_cancel: &CancellationToken,
) -> Result<(SocketAddr, AdminState, Arc<ConfigReloader>), StartupError> {
    let shared_config = Arc::new(ArcSwap::from_pointee(cfg.clone()));
    let reloader = Arc::new(ConfigReloader::new(
        Arc::clone(handler.state()),
        Arc::clone(&shared_config),
        config_path,
        tls_config,
        health_supervisor,
        Arc::new(AtomicU64::new(1)),
    ));
    let admin_state = AdminState {
        shared_state: Arc::clone(handler.state()),
        config: shared_config,
        reloader: Arc::clone(&reloader),
        prometheus,
        token,
        auth_log_gate: Arc::new(RateLimitedLogGate::new()),
        is_loopback: cfg.admin.listen.ip().is_loopback(),
        started: Arc::new(AtomicBool::new(false)),
        draining: Arc::new(AtomicBool::new(false)),
    };
    let admin_addr = start_admin_server(&cfg.admin, admin_state.clone(), tracker, root_cancel)?;
    admin_state.started.store(true, Ordering::Release);
    Ok((admin_addr, admin_state, reloader))
}

#[allow(clippy::too_many_arguments)] // reason: TLS setup helper wires listener, limits, and graceful shutdown tokens
fn spawn_tls_if_configured(
    tls_setup: Option<TlsSetup>,
    max_connections: u32,
    tracker: &TaskTracker,
    accept_cancel: &CancellationToken,
    force_close_cancel: &CancellationToken,
    graceful: &Arc<GracefulShutdown>,
    active_data_conns: &Arc<AtomicUsize>,
    builder: Arc<hyper_util::server::conn::auto::Builder<hyper_util::rt::TokioExecutor>>,
    handler: &Arc<ProxyHandler>,
) -> (
    Option<SocketAddr>,
    Option<ReloadableTlsConfig>,
    Option<JoinHandle<()>>,
) {
    let Some((reloadable, tls_listener, tls_addr, handshake_timeout)) = tls_setup else {
        return (None, None, None);
    };
    let tls_task = spawn_tls_accept_loop(
        tls_listener,
        max_connections,
        tracker,
        accept_cancel,
        force_close_cancel,
        Arc::clone(graceful),
        Arc::clone(active_data_conns),
        builder,
        Arc::clone(handler),
        reloadable.clone(),
        handshake_timeout,
    );
    (Some(tls_addr), Some(reloadable), Some(tls_task))
}

#[allow(clippy::too_many_arguments)] // reason: accept loop wiring requires listener, limits, graceful tracker, and shared handler
fn spawn_http_accept_loop(
    listener: tokio::net::TcpListener,
    max_connections: u32,
    tracker: &TaskTracker,
    accept_cancel: &CancellationToken,
    force_close: &CancellationToken,
    graceful: Arc<GracefulShutdown>,
    active_conns: Arc<AtomicUsize>,
    builder: Arc<hyper_util::server::conn::auto::Builder<hyper_util::rt::TokioExecutor>>,
    handler: Arc<ProxyHandler>,
) -> JoinHandle<()> {
    let loop_tracker = tracker.clone();
    let loop_cancel = accept_cancel.clone();
    let loop_force_close = force_close.clone();
    tokio::spawn(async move {
        run_accept_loop_managed(
            listener,
            ListenerKind::Http,
            max_connections,
            loop_tracker,
            loop_cancel,
            graceful,
            active_conns,
            move |stream, peer, watcher| {
                let builder = Arc::clone(&builder);
                let handler = Arc::clone(&handler);
                let force_close = loop_force_close.clone();
                async move {
                    serve_connection_watched(
                        &builder,
                        stream,
                        peer,
                        watcher,
                        force_close,
                        move |req, peer_addr| {
                            let handler = Arc::clone(&handler);
                            async move { handler.handle(req, peer_addr).await }
                        },
                    )
                    .await;
                }
            },
        )
        .await;
    })
}

#[allow(clippy::too_many_arguments)] // reason: accept loop wiring requires listener, limits, TLS handle, graceful tracker, and shared server state
fn spawn_tls_accept_loop(
    listener: tokio::net::TcpListener,
    max_connections: u32,
    tracker: &TaskTracker,
    accept_cancel: &CancellationToken,
    force_close: &CancellationToken,
    graceful: Arc<GracefulShutdown>,
    active_conns: Arc<AtomicUsize>,
    builder: Arc<hyper_util::server::conn::auto::Builder<hyper_util::rt::TokioExecutor>>,
    handler: Arc<ProxyHandler>,
    tls_handle: ReloadableTlsConfig,
    handshake_timeout: std::time::Duration,
) -> JoinHandle<()> {
    let tls_tracker = tracker.clone();
    let tls_cancel = accept_cancel.clone();
    let tls_force_close = force_close.clone();
    tokio::spawn(async move {
        run_accept_loop_managed(
            listener,
            ListenerKind::Https,
            max_connections,
            tls_tracker,
            tls_cancel,
            graceful,
            active_conns,
            move |stream, peer, watcher| {
                let builder = Arc::clone(&builder);
                let handler = Arc::clone(&handler);
                let acceptor = tls_handle.acceptor();
                let force_close = tls_force_close.clone();
                async move {
                    serve_tls_connection_watched(
                        &builder,
                        acceptor,
                        handshake_timeout,
                        stream,
                        peer,
                        watcher,
                        force_close,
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

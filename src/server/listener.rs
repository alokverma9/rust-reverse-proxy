//! Data-plane TCP listener with socket tuning and bounded concurrency.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hyper_util::server::graceful::{GracefulShutdown, Watcher};
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, error, info, warn};

use crate::observability::metrics::{
    ListenerKind, record_connection_accepted, record_connection_closed,
    record_connection_rejected_limit,
};

const LISTEN_BACKLOG: i32 = 1024;
const KEEPALIVE_TIME: Duration = Duration::from_secs(60);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Errors produced while binding or running the data-plane TCP listener.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ServerError {
    /// Failed to create, configure, bind, or listen on the TCP socket.
    #[error("failed to bind TCP listener on {addr}: {source}")]
    Bind {
        /// Address the listener attempted to bind.
        addr: SocketAddr,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },
}

/// Bind a non-blocking TCP listener with `SO_REUSEADDR`, `TCP_NODELAY`,
/// TCP keepalive, and a 1024-entry listen backlog.
///
/// # Errors
///
/// Returns [`ServerError::Bind`] if socket creation, configuration, binding,
/// or conversion to [`TcpListener`] fails.
pub fn bind_tcp_listener(addr: SocketAddr) -> Result<TcpListener, ServerError> {
    let domain = Domain::for_address(addr);
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .map_err(|source| ServerError::Bind { addr, source })?;

    socket
        .set_reuse_address(true)
        .map_err(|source| ServerError::Bind { addr, source })?;
    socket
        .set_nonblocking(true)
        .map_err(|source| ServerError::Bind { addr, source })?;
    socket
        .set_tcp_nodelay(true)
        .map_err(|source| ServerError::Bind { addr, source })?;

    let keepalive = TcpKeepalive::new()
        .with_time(KEEPALIVE_TIME)
        .with_interval(KEEPALIVE_INTERVAL);
    socket
        .set_tcp_keepalive(&keepalive)
        .map_err(|source| ServerError::Bind { addr, source })?;

    socket
        .bind(&addr.into())
        .map_err(|source| ServerError::Bind { addr, source })?;
    socket
        .listen(LISTEN_BACKLOG)
        .map_err(|source| ServerError::Bind { addr, source })?;

    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener).map_err(|source| ServerError::Bind { addr, source })
}

/// Run the accept loop for a plain HTTP listener until `cancel` is triggered.
///
/// A connection permit from `semaphore` is acquired **before** calling
/// `listener.accept()`, bounding both accepted sockets and spawned connection
/// tasks to `max_connections`.
pub async fn run_accept_loop<H, Fut>(
    listener: TcpListener,
    max_connections: u32,
    tracker: TaskTracker,
    cancel: CancellationToken,
    handler: H,
) where
    H: Fn(TcpStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    run_accept_loop_with_kind(
        listener,
        ListenerKind::Http,
        max_connections,
        tracker,
        cancel,
        handler,
    )
    .await;
}

struct ActiveConnectionGuard {
    kind: ListenerKind,
    _permit: OwnedSemaphorePermit,
    active_conns: Option<Arc<AtomicUsize>>,
}

impl ActiveConnectionGuard {
    fn new(
        kind: ListenerKind,
        permit: OwnedSemaphorePermit,
        active_conns: Option<Arc<AtomicUsize>>,
    ) -> Self {
        if let Some(ref counter) = active_conns {
            counter.fetch_add(1, Ordering::AcqRel);
        }
        Self {
            kind,
            _permit: permit,
            active_conns,
        }
    }
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        if let Some(ref counter) = self.active_conns {
            counter.fetch_sub(1, Ordering::AcqRel);
        }
        record_connection_closed(self.kind);
    }
}

/// Run the accept loop for a specific [`ListenerKind`] until `cancel` is triggered.
pub async fn run_accept_loop_with_kind<H, Fut>(
    listener: TcpListener,
    kind: ListenerKind,
    max_connections: u32,
    tracker: TaskTracker,
    cancel: CancellationToken,
    handler: H,
) where
    H: Fn(TcpStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let semaphore = Arc::new(Semaphore::new(max_connections.max(1) as usize));
    let handler = Arc::new(handler);

    log_listener_bound(&listener, kind, max_connections);

    loop {
        let Some(permit) = acquire_permit(&semaphore, kind, &cancel).await else {
            break;
        };

        let accepted = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            res = listener.accept() => res,
        };

        match accepted {
            Ok((stream, peer_addr)) => {
                if let Err(err) = stream.set_nodelay(true) {
                    debug!(peer = %peer_addr, error = %err, "failed to set TCP_NODELAY on accepted stream");
                }
                record_connection_accepted(kind);
                let handler = Arc::clone(&handler);
                let guard = ActiveConnectionGuard::new(kind, permit, None);
                tracker.spawn(async move {
                    let _guard = guard;
                    handler(stream, peer_addr).await;
                });
            }
            Err(err) => {
                drop(permit);
                if handle_accept_error(&err, &cancel).await {
                    break;
                }
            }
        }
    }
}

/// Run an accept loop tracked by [`GracefulShutdown`] and `active_conns` until `cancel` fires.
#[allow(clippy::too_many_arguments)] // reason: accept loop requires listener, limits, tracker, cancel, graceful shutdown, counter, and handler
pub(crate) async fn run_accept_loop_managed<H, Fut>(
    listener: TcpListener,
    kind: ListenerKind,
    max_connections: u32,
    tracker: TaskTracker,
    cancel: CancellationToken,
    graceful: Arc<GracefulShutdown>,
    active_conns: Arc<AtomicUsize>,
    handler: H,
) where
    H: Fn(TcpStream, SocketAddr, Watcher) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let semaphore = Arc::new(Semaphore::new(max_connections.max(1) as usize));
    let handler = Arc::new(handler);

    log_listener_bound(&listener, kind, max_connections);

    loop {
        let Some(permit) = acquire_permit(&semaphore, kind, &cancel).await else {
            break;
        };

        let accepted = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            res = listener.accept() => res,
        };

        match accepted {
            Ok((stream, peer_addr)) => {
                if let Err(err) = stream.set_nodelay(true) {
                    debug!(peer = %peer_addr, error = %err, "failed to set TCP_NODELAY on accepted stream");
                }
                record_connection_accepted(kind);
                let handler = Arc::clone(&handler);
                let watcher = graceful.watcher();
                let guard =
                    ActiveConnectionGuard::new(kind, permit, Some(Arc::clone(&active_conns)));
                tracker.spawn(async move {
                    let _guard = guard;
                    handler(stream, peer_addr, watcher).await;
                });
            }
            Err(err) => {
                drop(permit);
                if handle_accept_error(&err, &cancel).await {
                    break;
                }
            }
        }
    }
}

fn log_listener_bound(listener: &TcpListener, kind: ListenerKind, max_connections: u32) {
    if let Ok(local_addr) = listener.local_addr() {
        info!(
            event = "listener_bound",
            listener = kind.as_str(),
            addr = %local_addr,
            max_connections,
            "listening"
        );
    }
}

async fn handle_accept_error(err: &std::io::Error, cancel: &CancellationToken) -> bool {
    if is_transient_accept_error(err) {
        warn!(error = %err, "transient accept error; backing off briefly");
        tokio::select! {
            biased;
            () = cancel.cancelled() => true,
            () = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => false,
        }
    } else {
        error!(error = %err, "accept error");
        false
    }
}

async fn acquire_permit(
    semaphore: &Arc<Semaphore>,
    kind: ListenerKind,
    cancel: &CancellationToken,
) -> Option<OwnedSemaphorePermit> {
    if let Ok(permit) = Arc::clone(semaphore).try_acquire_owned() {
        return Some(permit);
    }
    record_connection_rejected_limit(kind);
    tokio::select! {
        biased;
        () = cancel.cancelled() => None,
        res = Arc::clone(semaphore).acquire_owned() => res.ok(),
    }
}

fn is_transient_accept_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
    ) || matches!(err.raw_os_error(), Some(libc_err) if libc_err == 24 || libc_err == 23)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::AsyncReadExt;

    use super::*;

    #[tokio::test]
    async fn binds_ephemeral_loopback_with_nodelay() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let listener = bind_tcp_listener(addr).unwrap();
        let bound = listener.local_addr().unwrap();
        assert_ne!(bound.port(), 0);

        let socket_ref = socket2::SockRef::from(&listener);
        assert!(socket_ref.tcp_nodelay().unwrap());
    }

    #[tokio::test]
    async fn bounds_concurrent_connections_and_drains_on_cancel() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let listener = bind_tcp_listener(addr).unwrap();
        let bound = listener.local_addr().unwrap();

        let tracker = TaskTracker::new();
        let cancel = CancellationToken::new();
        let active = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));

        let active_clone = Arc::clone(&active);
        let max_seen_clone = Arc::clone(&max_seen);
        let loop_tracker = tracker.clone();
        let loop_cancel = cancel.clone();

        let loop_task = tokio::spawn(async move {
            run_accept_loop(
                listener,
                2,
                loop_tracker,
                loop_cancel,
                move |mut stream, _| {
                    let active = Arc::clone(&active_clone);
                    let max_seen = Arc::clone(&max_seen_clone);
                    async move {
                        let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                        max_seen.fetch_max(current, Ordering::SeqCst);
                        let mut buf = [0_u8; 16];
                        let _ = stream.read(&mut buf).await;
                        active.fetch_sub(1, Ordering::SeqCst);
                    }
                },
            )
            .await;
        });

        let c1 = TcpStream::connect(bound).await.unwrap();
        let c2 = TcpStream::connect(bound).await.unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            while active.load(Ordering::SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        // A 3rd connection can complete TCP handshake in the kernel backlog,
        // but must not be accepted into a handler task while 2 permits are held.
        let c3 = TcpStream::connect(bound).await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(active.load(Ordering::SeqCst), 2);
        assert_eq!(max_seen.load(Ordering::SeqCst), 2);

        drop(c1);
        tokio::time::timeout(Duration::from_secs(2), async {
            while max_seen.load(Ordering::SeqCst) > 2 || active.load(Ordering::SeqCst) != 2 {
                // c3 should now be accepted into the freed slot
                if active.load(Ordering::SeqCst) == 2 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        drop(c2);
        drop(c3);
        cancel.cancel();
        loop_task.await.unwrap();
        tracker.close();
        tracker.wait().await;
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }
}

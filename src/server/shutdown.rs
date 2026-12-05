//! Graceful shutdown coordination, connection draining, and forced-close accounting.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use hyper_util::server::graceful::GracefulShutdown;

use crate::observability::metrics::record_shutdown_forced_closes;
use crate::server::run::RunningProxy;

/// Summary of a completed shutdown sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownOutcome {
    /// Signal or trigger name that initiated shutdown (e.g., `"SIGTERM"`, `"SIGINT"`).
    pub signal: &'static str,
    /// Number of data-plane connections open when drain ended forcibly.
    pub forced_closes: u64,
    /// Whether a second termination signal aborted draining early.
    pub immediate_exit: bool,
    /// Total shutdown duration in milliseconds.
    pub duration_ms: u64,
}

enum DrainResult {
    Clean,
    Deadline,
    SecondSignal(&'static str),
}

async fn await_drain<F>(
    graceful: Option<GracefulShutdown>,
    drain_timeout: Duration,
    second_signal: F,
) -> DrainResult
where
    F: Future<Output = &'static str>,
{
    let Some(g) = graceful else {
        return DrainResult::Deadline;
    };

    tokio::pin!(second_signal);
    let drain_fut = g.shutdown();
    tokio::pin!(drain_fut);
    let deadline_fut = tokio::time::sleep(drain_timeout);
    tokio::pin!(deadline_fut);

    tokio::select! {
        biased;
        sig2 = &mut second_signal => DrainResult::SecondSignal(sig2),
        () = &mut drain_fut => DrainResult::Clean,
        () = &mut deadline_fut => DrainResult::Deadline,
    }
}

/// Flip readiness to `503`, stop accepting new connections, drain in-flight
/// HTTP/1.1 and HTTP/2 connections via [`GracefulShutdown`], and enforce
/// `drain_timeout` or immediate exit on a second termination signal.
pub async fn drain_and_shutdown<F>(
    running: RunningProxy,
    signal: &'static str,
    drain_timeout: Duration,
    second_signal: F,
) -> ShutdownOutcome
where
    F: Future<Output = &'static str>,
{
    let started = Instant::now();

    // Flip readiness probe to 503 immediately before stopping accept loops.
    running.admin_state.draining.store(true, Ordering::Release);
    running.accept_cancel.cancel();

    let _ = running.accept_task.await;
    if let Some(tls_task) = running.tls_accept_task {
        let _ = tls_task.await;
    }

    let graceful = Arc::into_inner(running.graceful);
    let in_flight = graceful.as_ref().map_or_else(
        || running.active_data_conns.load(Ordering::Acquire),
        GracefulShutdown::count,
    );

    tracing::info!(
        event = "shutdown_draining",
        in_flight,
        deadline_s = drain_timeout.as_secs_f64(),
        "draining connections"
    );

    let stop = await_drain(graceful, drain_timeout, second_signal).await;
    let active_count =
        || u64::try_from(running.active_data_conns.load(Ordering::Acquire)).unwrap_or(u64::MAX);

    let (forced_closes, immediate_exit) = match stop {
        DrainResult::Clean => {
            running.root_cancel.cancel();
            running.tracker.close();
            running.tracker.wait().await;
            (0, false)
        }
        DrainResult::Deadline => {
            let count = active_count();
            running.force_close_cancel.cancel();
            if count > 0 {
                record_shutdown_forced_closes(count);
                tracing::warn!(
                    event = "shutdown_forced_close",
                    count,
                    "closing connections at drain deadline"
                );
            }
            running.root_cancel.cancel();
            running.tracker.close();
            running.tracker.wait().await;
            (count, false)
        }
        DrainResult::SecondSignal(sig2) => {
            let count = active_count();
            running.force_close_cancel.cancel();
            if count > 0 {
                record_shutdown_forced_closes(count);
            }
            tracing::warn!(
                event = "shutdown_forced_close",
                count,
                signal = sig2,
                "second termination signal received during drain; exiting immediately"
            );
            running.root_cancel.cancel();
            running.tracker.close();
            (count, true)
        }
    };

    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    tracing::info!(
        event = "shutdown_complete",
        duration_ms,
        forced_closes,
        immediate_exit,
        "shutdown complete"
    );

    ShutdownOutcome {
        signal,
        forced_closes,
        immediate_exit,
        duration_ms,
    }
}

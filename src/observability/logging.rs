//! Structured `tracing` subscriber initialization.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime as StdSystemTime, UNIX_EPOCH};

use thiserror::Error;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::time::SystemTime;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::config::model::LogFormat;

/// Errors returned while initializing the global logging subscriber.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LoggingError {
    /// The configured filter directive is invalid.
    #[error("invalid log filter directive: {0}")]
    InvalidFilter(#[from] tracing_subscriber::filter::ParseError),

    /// A global tracing subscriber was already installed.
    #[error("failed to install global tracing subscriber: {0}")]
    Init(#[from] tracing_subscriber::util::TryInitError),
}

/// Build an [`EnvFilter`] preferring `RUST_LOG` over the configured `fallback_level`.
///
/// # Errors
///
/// Returns [`LoggingError::InvalidFilter`] if neither `RUST_LOG` nor
/// `fallback_level` is a valid filter directive.
pub fn build_env_filter(fallback_level: &str) -> Result<EnvFilter, LoggingError> {
    if let Ok(env_filter) = EnvFilter::try_from_default_env() {
        return Ok(env_filter);
    }
    Ok(EnvFilter::try_new(fallback_level)?)
}

/// Return `true` if `NO_COLOR` is set and non-empty.
#[must_use]
pub fn is_no_color() -> bool {
    std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty())
}

/// Initialize global `tracing` subscriber with UTC RFC 3339 timestamps.
///
/// # Errors
///
/// Returns [`LoggingError`] if the filter directive is invalid or a global
/// subscriber is already set.
pub fn init_logging(format: LogFormat, fallback_level: &str) -> Result<(), LoggingError> {
    let filter = build_env_filter(fallback_level)?;
    let use_ansi = !is_no_color();

    let registry = tracing_subscriber::registry().with(filter);

    match format {
        LogFormat::Json => {
            let layer = tracing_subscriber::fmt::layer()
                .json()
                .with_timer(SystemTime)
                .with_current_span(false)
                .with_span_list(false);
            registry.with(layer).try_init()?;
        }
        LogFormat::Pretty => {
            let layer = tracing_subscriber::fmt::layer()
                .pretty()
                .with_ansi(use_ansi)
                .with_timer(SystemTime);
            registry.with(layer).try_init()?;
        }
    }

    Ok(())
}

/// Lock-free per-second gate for warning logs that could be triggered by
/// unauthenticated client floods (`SEC-27`).
#[derive(Debug, Default)]
pub struct RateLimitedLogGate {
    last_logged_sec: AtomicU64,
    suppressed: AtomicU64,
}

impl RateLimitedLogGate {
    /// Create a new log rate-limit gate.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last_logged_sec: AtomicU64::new(0),
            suppressed: AtomicU64::new(0),
        }
    }

    /// Check whether a warning log should be emitted now.
    ///
    /// Returns `Some(suppressed_since_last_log)` at most once per second, or
    /// `None` if suppressed within the current 1-second window.
    pub fn try_acquire(&self) -> Option<u64> {
        let now_sec = StdSystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1, |d| d.as_secs().max(1));
        let prev = self.last_logged_sec.load(Ordering::Relaxed);
        if now_sec > prev
            && self
                .last_logged_sec
                .compare_exchange(prev, now_sec, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            let skipped = self.suppressed.swap(0, Ordering::AcqRel);
            return Some(skipped);
        }
        self.suppressed.fetch_add(1, Ordering::Relaxed);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_env_filter_from_fallback_level() {
        let filter = build_env_filter("info,ferrogate=debug");
        assert!(filter.is_ok());
    }

    #[test]
    fn rejects_invalid_filter_directive() {
        let filter = build_env_filter("invalid[[[");
        assert!(matches!(filter, Err(LoggingError::InvalidFilter(_))));
    }

    #[test]
    fn rate_limited_log_gate_bounds_bursts_in_same_second() {
        let gate = RateLimitedLogGate::new();
        assert_eq!(gate.try_acquire(), Some(0));
        // Immediate subsequent calls within the same second are suppressed.
        let mut suppressed = 0;
        for _ in 0..10 {
            if gate.try_acquire().is_none() {
                suppressed += 1;
            }
        }
        assert!(suppressed >= 9);
    }
}

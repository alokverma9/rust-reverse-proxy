//! Structured `tracing` subscriber initialization.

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
}

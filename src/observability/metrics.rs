//! Typed Prometheus metrics helpers with bounded label cardinality.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use metrics::{SharedString, counter, gauge, histogram};
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::proxy::outcome::Outcome;
use crate::resilience::BreakerState;

/// Histogram buckets (in seconds) shared across request and upstream latency metrics.
pub const DURATION_BUCKETS: [f64; 14] = [
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

static PROMETHEUS_HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();

/// Listener surface label for connection metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ListenerKind {
    /// Plain HTTP data-plane listener.
    Http,
    /// TLS-terminated HTTPS data-plane listener.
    Https,
    /// Admin-plane HTTP listener.
    Admin,
}

impl ListenerKind {
    /// Return the static metric label value for this listener.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Admin => "admin",
        }
    }
}

/// Outcome of a single active health-check probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HealthCheckResult {
    /// Probe succeeded with an expected status code.
    Ok,
    /// Probe failed due to connection error or unexpected status.
    Fail,
    /// Probe timed out.
    Timeout,
}

impl HealthCheckResult {
    /// Return the static metric label value for this probe outcome.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Fail => "fail",
            Self::Timeout => "timeout",
        }
    }
}

/// Negotiated TLS protocol version label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsVersionLabel {
    /// TLS 1.2.
    V1_2,
    /// TLS 1.3.
    V1_3,
    /// Unknown or failed before negotiation.
    Unknown,
}

impl TlsVersionLabel {
    /// Return the static metric label value for this TLS version.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1_2 => "1.2",
            Self::V1_3 => "1.3",
            Self::Unknown => "unknown",
        }
    }
}

/// Install the global Prometheus metrics recorder (idempotent across calls)
/// and return a clone of its [`PrometheusHandle`].
///
/// Subsequent calls return the existing handle without reinstalling.
#[must_use]
pub fn init_metrics() -> PrometheusHandle {
    PROMETHEUS_HANDLE
        .get_or_init(|| {
            let builder = PrometheusBuilder::new()
                .set_buckets_for_metric(
                    Matcher::Full("ferrogate_http_request_duration_seconds".to_owned()),
                    &DURATION_BUCKETS,
                )
                .unwrap_or_else(|_| PrometheusBuilder::new())
                .set_buckets_for_metric(
                    Matcher::Full("ferrogate_upstream_request_duration_seconds".to_owned()),
                    &DURATION_BUCKETS,
                )
                .unwrap_or_else(|_| PrometheusBuilder::new());

            let recorder = builder.build_recorder();
            let handle = recorder.handle();
            // If another recorder was already installed (e.g., in tests), keep going.
            let _ = metrics::set_global_recorder(recorder);
            record_build_info();
            handle
        })
        .clone()
}

/// Default interval for draining buffered histogram samples into Prometheus buckets.
pub const METRICS_UPKEEP_INTERVAL: Duration = Duration::from_secs(2);

/// Spawn a tracked background task that periodically runs [`PrometheusHandle::run_upkeep`]
/// so buffered histogram samples are drained even when `/metrics` is not scraped.
pub fn spawn_metrics_upkeep(
    handle: PrometheusHandle,
    tracker: &TaskTracker,
    cancel: &CancellationToken,
) {
    let cancel = cancel.clone();
    tracker.spawn(async move {
        let mut interval = tokio::time::interval(METRICS_UPKEEP_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                _ = interval.tick() => {
                    handle.run_upkeep();
                }
            }
        }
    });
}

/// Record static build metadata on `ferrogate_build_info`.
pub fn record_build_info() {
    let version = env!("CARGO_PKG_VERSION");
    let git_sha = option_env!("FERROGATE_GIT_SHA").unwrap_or("unknown");
    let rustc = option_env!("FERROGATE_RUSTC_VERSION").unwrap_or(env!("CARGO_PKG_RUST_VERSION"));
    gauge!(
        "ferrogate_build_info",
        "version" => version,
        "git_sha" => git_sha,
        "rustc" => rustc
    )
    .set(1.0);
}

/// Normalize an HTTP method into a bounded static label.
#[must_use]
pub fn method_label(method: &http::Method) -> &'static str {
    match *method {
        http::Method::GET => "GET",
        http::Method::HEAD => "HEAD",
        http::Method::POST => "POST",
        http::Method::PUT => "PUT",
        http::Method::DELETE => "DELETE",
        http::Method::PATCH => "PATCH",
        http::Method::OPTIONS => "OPTIONS",
        http::Method::TRACE => "TRACE",
        _ => "OTHER",
    }
}

/// Map an HTTP status code to a bounded status-class label.
#[must_use]
pub const fn status_class_label(status: u16) -> &'static str {
    match status {
        100..=199 => "1xx",
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    }
}

/// Record a completed HTTP request count and end-to-end duration.
pub fn record_http_request(
    route: &Arc<str>,
    method: &http::Method,
    status: u16,
    duration_secs: f64,
) {
    let route_shared = SharedString::from(Arc::clone(route));
    let method_str = method_label(method);
    let status_class = status_class_label(status);
    counter!(
        "ferrogate_http_requests_total",
        "route" => route_shared.clone(),
        "method" => method_str,
        "status_class" => status_class
    )
    .increment(1);
    histogram!(
        "ferrogate_http_request_duration_seconds",
        "route" => route_shared
    )
    .record(duration_secs);
}

/// Record the terminal outcome classification for a request.
pub fn record_http_outcome(route: &Arc<str>, outcome: Outcome) {
    counter!(
        "ferrogate_http_request_outcomes_total",
        "route" => SharedString::from(Arc::clone(route)),
        "outcome" => outcome.as_str()
    )
    .increment(1);
}

/// Record inbound and outbound bytes proxied for a route.
#[allow(clippy::cast_precision_loss)] // reason: byte counters fit comfortably in u64; metrics crate takes u64
pub fn record_http_bytes(route: &Arc<str>, bytes_in: u64, bytes_out: u64) {
    if bytes_in > 0 {
        counter!(
            "ferrogate_http_request_bytes_total",
            "route" => SharedString::from(Arc::clone(route))
        )
        .increment(bytes_in);
    }
    if bytes_out > 0 {
        counter!(
            "ferrogate_http_response_bytes_total",
            "route" => SharedString::from(Arc::clone(route))
        )
        .increment(bytes_out);
    }
}

/// Record an upstream request attempt and its time-to-response-headers latency.
pub fn record_upstream_request(
    upstream: &Arc<str>,
    backend: &Arc<str>,
    success: bool,
    duration_secs: f64,
) {
    let result = if success { "success" } else { "failure" };
    let upstream_shared = SharedString::from(Arc::clone(upstream));
    counter!(
        "ferrogate_upstream_requests_total",
        "upstream" => upstream_shared.clone(),
        "backend" => SharedString::from(Arc::clone(backend)),
        "result" => result
    )
    .increment(1);
    histogram!(
        "ferrogate_upstream_request_duration_seconds",
        "upstream" => upstream_shared
    )
    .record(duration_secs);
}

/// Record an upstream retry attempt.
pub fn record_upstream_retry(upstream: &Arc<str>) {
    counter!(
        "ferrogate_upstream_retries_total",
        "upstream" => SharedString::from(Arc::clone(upstream))
    )
    .increment(1);
}

/// Update the current in-flight request gauge for a backend.
#[allow(clippy::cast_precision_loss)] // reason: in-flight counts fit well within f64 mantissa
pub fn set_backend_inflight(upstream: &Arc<str>, backend: &Arc<str>, count: usize) {
    gauge!(
        "ferrogate_backend_inflight",
        "upstream" => SharedString::from(Arc::clone(upstream)),
        "backend" => SharedString::from(Arc::clone(backend))
    )
    .set(count as f64);
}

/// Update the backend health gauge (`1` = healthy, `0` = not healthy).
pub fn set_backend_healthy(upstream: &str, backend: &str, healthy: bool) {
    gauge!(
        "ferrogate_backend_healthy",
        "upstream" => upstream.to_owned(),
        "backend" => backend.to_owned()
    )
    .set(if healthy { 1.0 } else { 0.0 });
}

/// Record the result of an active health-check probe.
pub fn record_health_check(upstream: &str, backend: &str, result: HealthCheckResult) {
    counter!(
        "ferrogate_health_checks_total",
        "upstream" => upstream.to_owned(),
        "backend" => backend.to_owned(),
        "result" => result.as_str()
    )
    .increment(1);
}

/// Map a [`BreakerState`] to its static numeric gauge encoding (`0`/`1`/`2`).
#[must_use]
pub const fn breaker_state_value(state: BreakerState) -> f64 {
    match state {
        BreakerState::Closed => 0.0,
        BreakerState::HalfOpen => 1.0,
        BreakerState::Open => 2.0,
    }
}

/// Map a [`BreakerState`] to its static string label.
#[must_use]
pub const fn breaker_state_label(state: BreakerState) -> &'static str {
    match state {
        BreakerState::Closed => "closed",
        BreakerState::HalfOpen => "half_open",
        BreakerState::Open => "open",
    }
}

/// Update the circuit-breaker state gauge (`0` = closed, `1` = `half_open`, `2` = open).
pub fn set_circuit_breaker_state(upstream: &str, backend: &str, state: BreakerState) {
    gauge!(
        "ferrogate_circuit_breaker_state",
        "upstream" => upstream.to_owned(),
        "backend" => backend.to_owned()
    )
    .set(breaker_state_value(state));
}

/// Record a circuit-breaker state transition.
pub fn record_circuit_breaker_transition(upstream: &str, backend: &str, to: BreakerState) {
    counter!(
        "ferrogate_circuit_breaker_transitions_total",
        "upstream" => upstream.to_owned(),
        "backend" => backend.to_owned(),
        "to" => breaker_state_label(to)
    )
    .increment(1);
}

/// Record a rate-limited (`429`) response for a route.
pub fn record_rate_limited(route: &str) {
    counter!(
        "ferrogate_rate_limited_total",
        "route" => route.to_owned()
    )
    .increment(1);
}

/// Update the tracked-key count gauge for a route's rate limiter.
#[allow(clippy::cast_precision_loss)] // reason: tracked key count fits well within f64 mantissa
pub fn set_rate_limiter_tracked_keys(route: &str, count: usize) {
    gauge!(
        "ferrogate_rate_limiter_tracked_keys",
        "route" => route.to_owned()
    )
    .set(count as f64);
}

/// Increment the active-connections gauge and accepted-connections counter.
pub fn record_connection_accepted(listener: ListenerKind) {
    let label = listener.as_str();
    gauge!("ferrogate_connections_active", "listener" => label).increment(1.0);
    counter!(
        "ferrogate_connections_total",
        "listener" => label,
        "result" => "accepted"
    )
    .increment(1);
}

/// Decrement the active-connections gauge when a connection closes.
pub fn record_connection_closed(listener: ListenerKind) {
    gauge!("ferrogate_connections_active", "listener" => listener.as_str()).decrement(1.0);
}

/// Record a connection rejected due to `max_connections`.
pub fn record_connection_rejected_limit(listener: ListenerKind) {
    counter!(
        "ferrogate_connections_total",
        "listener" => listener.as_str(),
        "result" => "rejected_limit"
    )
    .increment(1);
}

/// Record an inbound TLS handshake outcome and negotiated protocol version.
pub fn record_tls_handshake(ok: bool, version: TlsVersionLabel) {
    counter!(
        "ferrogate_tls_handshakes_total",
        "result" => if ok { "ok" } else { "failed" },
        "version" => version.as_str()
    )
    .increment(1);
}

/// Record the result of a configuration reload attempt.
pub fn record_config_reload(applied: bool) {
    counter!(
        "ferrogate_config_reloads_total",
        "result" => if applied { "applied" } else { "rejected" }
    )
    .increment(1);
}

/// Record connections forcibly closed at shutdown drain deadline.
pub fn record_shutdown_forced_closes(count: u64) {
    if count > 0 {
        counter!("ferrogate_shutdown_forced_closes_total").increment(count);
    }
}

/// Record an isolated background task panic.
pub fn record_task_panic(task: &str) {
    counter!(
        "ferrogate_task_panics_total",
        "task" => task.to_owned()
    )
    .increment(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_and_status_labels_are_bounded() {
        assert_eq!(method_label(&http::Method::GET), "GET");
        assert_eq!(method_label(&http::Method::POST), "POST");
        let custom = http::Method::from_bytes(b"MKCOL").unwrap();
        assert_eq!(method_label(&custom), "OTHER");

        assert_eq!(status_class_label(200), "2xx");
        assert_eq!(status_class_label(429), "4xx");
        assert_eq!(status_class_label(503), "5xx");
        assert_eq!(status_class_label(0), "other");
    }

    #[test]
    fn init_metrics_renders_build_info() {
        let handle = init_metrics();
        record_build_info();
        let rendered = handle.render();
        assert!(rendered.contains("ferrogate_build_info"));
    }
}

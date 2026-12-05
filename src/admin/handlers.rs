//! HTTP handlers and shared state for the Ferrogate admin plane.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use arc_swap::ArcSwap;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use metrics_exporter_prometheus::PrometheusHandle;
use serde::Serialize;
use tokio::time::Instant;

use crate::config::{Config, ReloadErrorDetail, Secret, redacted_config};
use crate::health::HealthStatus;
use crate::observability::logging::RateLimitedLogGate;
use crate::observability::metrics::breaker_state_label;
use crate::observability::request_id::RequestId;
use crate::resilience::BreakerState;
use crate::server::reload::{ConfigReloader, ReloadOutcome};
use crate::upstream::{Pool, SharedState};

/// Shared state accessible by all admin-plane handlers and auth middleware.
#[derive(Clone)]
pub struct AdminState {
    /// Lock-free handle to the active data-plane runtime state.
    pub shared_state: SharedState,
    /// Lock-free handle to the active configuration.
    pub config: Arc<ArcSwap<Config>>,
    /// Unified reload coordinator for `/admin/v1/config/reload` and `SIGHUP`.
    pub reloader: Arc<ConfigReloader>,
    /// Prometheus metrics exporter handle.
    pub prometheus: PrometheusHandle,
    /// Expected bearer token (if configured).
    pub token: Option<Secret<Arc<str>>>,
    /// Rate limiter for admin auth-failure warning logs (`SEC-27`).
    pub auth_log_gate: Arc<RateLimitedLogGate>,
    /// Whether the admin listener is bound to a loopback address.
    pub is_loopback: bool,
    /// Set to `true` once startup has completed.
    pub started: Arc<AtomicBool>,
    /// Set to `true` once graceful shutdown draining has begun.
    pub draining: Arc<AtomicBool>,
}

impl std::fmt::Debug for AdminState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminState")
            .field("is_loopback", &self.is_loopback)
            .field("started", &self.started.load(Ordering::Relaxed))
            .field("draining", &self.draining.load(Ordering::Relaxed))
            .field("generation", &self.reloader.generation())
            .finish_non_exhaustive()
    }
}

/// JSON error envelope matching the data-plane error format (`API_SPEC.md` §1.4 / §2).
#[derive(Debug, Serialize)]
pub(crate) struct AdminErrorEnvelope<'a> {
    pub error: AdminErrorDetail<'a>,
}

#[derive(Debug, Serialize)]
pub(crate) struct AdminErrorDetail<'a> {
    pub code: &'a str,
    pub message: &'a str,
    pub request_id: String,
}

pub(crate) fn admin_error_response(
    status: StatusCode,
    code: &'static str,
    message: &'static str,
) -> Response {
    let body = AdminErrorEnvelope {
        error: AdminErrorDetail {
            code,
            message,
            request_id: RequestId::generate().as_str().to_owned(),
        },
    };
    (status, Json(body)).into_response()
}

#[derive(Serialize)]
struct HealthzResponse {
    status: &'static str,
}

/// `GET /healthz` — process liveness probe.
pub async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(HealthzResponse { status: "ok" }))
}

#[derive(Serialize)]
struct ReadyzResponse {
    status: &'static str,
    draining: bool,
    degraded_upstreams: Vec<String>,
}

/// `GET /readyz` — readiness probe (`not draining && started`).
pub async fn readyz(State(state): State<AdminState>) -> Response {
    let started = state.started.load(Ordering::Acquire);
    let draining = state.draining.load(Ordering::Acquire);

    let runtime = state.shared_state.load();
    let mut degraded_upstreams: Vec<String> = runtime
        .pools()
        .filter(|pool| !pool.has_eligible_backend())
        .map(|pool| pool.name().to_string())
        .collect();
    degraded_upstreams.sort();

    let (code, status_label) = if draining {
        (StatusCode::SERVICE_UNAVAILABLE, "draining")
    } else if !started {
        (StatusCode::SERVICE_UNAVAILABLE, "starting")
    } else {
        (StatusCode::OK, "ready")
    };

    (
        code,
        Json(ReadyzResponse {
            status: status_label,
            draining,
            degraded_upstreams,
        }),
    )
        .into_response()
}

/// `GET /metrics` — Prometheus text exposition format.
pub async fn metrics_handler(State(state): State<AdminState>) -> Response {
    let body = state.prometheus.render();
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    resp
}

#[derive(Serialize)]
struct VersionResponse {
    version: &'static str,
    git_sha: &'static str,
    built_at: &'static str,
    rustc: &'static str,
}

/// `GET /admin/v1/version` — build metadata.
pub async fn version() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(VersionResponse {
            version: env!("CARGO_PKG_VERSION"),
            git_sha: option_env!("FERROGATE_GIT_SHA").unwrap_or("unknown"),
            built_at: option_env!("FERROGATE_BUILT_AT").unwrap_or("unknown"),
            rustc: option_env!("FERROGATE_RUSTC_VERSION").unwrap_or(env!("CARGO_PKG_RUST_VERSION")),
        }),
    )
}

/// `GET /admin/v1/config` — redacted effective configuration as JSON.
pub async fn get_config(State(state): State<AdminState>) -> impl IntoResponse {
    let cfg = state.config.load();
    let redacted = redacted_config(&cfg);
    (StatusCode::OK, Json(redacted))
}

#[derive(Serialize)]
struct UpstreamsListResponse {
    upstreams: Vec<UpstreamView>,
}

#[derive(Serialize)]
struct UpstreamView {
    name: String,
    algorithm: &'static str,
    backends: Vec<BackendView>,
}

#[derive(Serialize)]
struct BackendView {
    id: String,
    url: String,
    weight: u32,
    health: &'static str,
    breaker: &'static str,
    inflight: usize,
}

fn health_label(status: HealthStatus) -> &'static str {
    match status {
        HealthStatus::Unknown => "unknown",
        HealthStatus::Healthy => "healthy",
        HealthStatus::Unhealthy => "unhealthy",
    }
}

fn build_upstream_view(name: &str, pool: &Pool, now: Instant) -> UpstreamView {
    let backends = pool
        .backends()
        .iter()
        .enumerate()
        .map(|(idx, backend)| {
            let health = backend.shared.health_status();
            let breaker: BreakerState = backend.shared.breaker.state(now);
            BackendView {
                id: format!("{name}-{idx}"),
                url: backend.url.to_string(),
                weight: backend.weight.get(),
                health: health_label(health),
                breaker: breaker_state_label(breaker),
                inflight: backend.shared.inflight_count(),
            }
        })
        .collect();

    UpstreamView {
        name: name.to_owned(),
        algorithm: pool.algorithm_name(),
        backends,
    }
}

/// `GET /admin/v1/upstreams` — all upstreams and their live backend states.
pub async fn list_upstreams(State(state): State<AdminState>) -> impl IntoResponse {
    let runtime = state.shared_state.load();
    let now = Instant::now();
    let mut pools: Vec<_> = runtime.pools().collect();
    pools.sort_by(|a, b| a.name().cmp(b.name()));

    let upstreams = pools
        .into_iter()
        .map(|pool| build_upstream_view(pool.name(), pool, now))
        .collect();

    (StatusCode::OK, Json(UpstreamsListResponse { upstreams }))
}

/// `GET /admin/v1/upstreams/{name}` — single upstream and its backend states.
pub async fn get_upstream(State(state): State<AdminState>, Path(name): Path<String>) -> Response {
    let runtime = state.shared_state.load();
    let Some(pool) = runtime.pool(&name) else {
        return admin_error_response(StatusCode::NOT_FOUND, "not_found", "upstream not found");
    };
    let view = build_upstream_view(&name, pool, Instant::now());
    (StatusCode::OK, Json(view)).into_response()
}

#[derive(Serialize)]
struct ReloadAppliedResponse {
    result: &'static str,
    changed: Vec<&'static str>,
    restart_required: Vec<&'static str>,
    duration_ms: u64,
}

#[derive(Serialize)]
struct ReloadRejectedResponse {
    result: &'static str,
    errors: Vec<ReloadErrorDetail>,
}

/// `POST /admin/v1/config/reload` — validate and apply configuration from disk.
pub async fn reload_config(State(state): State<AdminState>) -> Response {
    match state.reloader.reload(false).await {
        ReloadOutcome::InProgress => admin_error_response(
            StatusCode::CONFLICT,
            "reload_in_progress",
            "A reload is already running.",
        ),
        ReloadOutcome::Rejected(errors) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(ReloadRejectedResponse {
                result: "rejected",
                errors,
            }),
        )
            .into_response(),
        ReloadOutcome::Applied(applied) => (
            StatusCode::OK,
            Json(ReloadAppliedResponse {
                result: "applied",
                changed: applied.changed,
                restart_required: applied.restart_required,
                duration_ms: applied.duration_ms,
            }),
        )
            .into_response(),
    }
}

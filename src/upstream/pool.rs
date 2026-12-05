//! Upstream backend pool and load-balanced selection.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use thiserror::Error;

use crate::config::model::{
    CircuitBreakerConfig, HealthCheckConfig, TimeoutDefaults, TimeoutOverrides, UpstreamConfig,
    UpstreamTlsConfig,
};
use crate::lb::Balancer;
use crate::proxy::client::{ClientError, UpstreamClient};
use crate::resilience::{BreakerPermit, RetryPolicy};
use crate::upstream::backend::{Backend, Weight};
use crate::upstream::inflight::InflightGuard;

/// Errors returned when selecting a backend from an upstream [`Pool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SelectError {
    /// No backend in the pool is currently eligible for selection.
    #[error("no eligible backend available in upstream pool")]
    NoEligibleBackend,
    /// At least one healthy backend exists, but all circuit breakers are open or saturated.
    #[error("all healthy upstream circuit breakers are open")]
    AllBreakersOpen,
}

/// Selected backend together with its RAII in-flight guard and circuit-breaker permit.
#[derive(Debug)]
pub struct Selection {
    /// Selected backend instance.
    pub backend: Arc<Backend>,
    /// Index of the selected backend within the pool.
    pub index: usize,
    /// RAII guard keeping the backend's in-flight counter incremented until response completion.
    pub inflight: InflightGuard,
    /// RAII circuit-breaker permit tracking the outcome of this backend attempt.
    pub breaker: BreakerPermit,
}

/// Pool of backends sharing a load-balancing strategy and pooled HTTP client.
#[derive(Debug)]
pub struct Pool {
    name: Arc<str>,
    backends: Vec<Arc<Backend>>,
    balancer: Balancer,
    client: UpstreamClient,
    timeouts: TimeoutOverrides,
    retry: RetryPolicy,
    health_check: HealthCheckConfig,
    circuit_breaker: CircuitBreakerConfig,
    tls: Option<UpstreamTlsConfig>,
    all_unhealthy_logged: Arc<AtomicBool>,
}

impl Pool {
    /// Construct a [`Pool`] from [`UpstreamConfig`] and global [`TimeoutDefaults`].
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidBackendUrl`] if any backend URL is invalid.
    pub fn from_config(
        cfg: &UpstreamConfig,
        defaults: &TimeoutDefaults,
    ) -> Result<Self, ClientError> {
        Self::from_config_with_previous(cfg, defaults, None)
    }

    /// Construct a [`Pool`] from [`UpstreamConfig`], reusing shared atomic state
    /// (`health`, `breaker`, `inflight`) from `previous` for matching backend URLs.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidBackendUrl`] if any backend URL is invalid.
    pub fn from_config_with_previous(
        cfg: &UpstreamConfig,
        defaults: &TimeoutDefaults,
        previous: Option<&Self>,
    ) -> Result<Self, ClientError> {
        let prev_by_url: HashMap<&str, &Arc<Backend>> = previous.map_or_default(|pool| {
            pool.backends
                .iter()
                .map(|backend| (backend.url.as_ref(), backend))
                .collect()
        });

        let mut backends = Vec::with_capacity(cfg.backends.len());
        let mut weights = Vec::with_capacity(cfg.backends.len());

        let upstream_name: Arc<str> = Arc::from(cfg.name.as_str());
        for b_cfg in &cfg.backends {
            let shared = prev_by_url
                .get(b_cfg.url.as_str())
                .map(|prev| Arc::clone(&prev.shared));
            let backend = Arc::new(Backend::from_config_with_labels(
                b_cfg,
                &cfg.circuit_breaker,
                Some(Arc::clone(&upstream_name)),
                shared,
            )?);
            weights.push(backend.weight);
            backends.push(backend);
        }

        let balancer = Balancer::from_algorithm(cfg.algorithm, &weights);
        let connect_timeout = cfg.timeouts.connect.unwrap_or(defaults.connect);
        let client = UpstreamClient::new(&cfg.pool, cfg.tls.as_ref(), connect_timeout)?;
        let all_unhealthy_logged = previous.map_or_else(
            || Arc::new(AtomicBool::new(false)),
            |pool| Arc::clone(&pool.all_unhealthy_logged),
        );

        Ok(Self {
            name: upstream_name,
            backends,
            balancer,
            client,
            timeouts: cfg.timeouts.clone(),
            retry: RetryPolicy::from_config(&cfg.retry),
            health_check: cfg.health_check.clone(),
            circuit_breaker: cfg.circuit_breaker.clone(),
            tls: cfg.tls.clone(),
            all_unhealthy_logged,
        })
    }

    /// Construct a [`Pool`] directly from backends and a [`Balancer`] (useful in unit tests).
    #[must_use]
    pub fn from_parts(
        name: impl Into<Arc<str>>,
        backends: Vec<Arc<Backend>>,
        balancer: Balancer,
        client: UpstreamClient,
    ) -> Self {
        Self {
            name: name.into(),
            backends,
            balancer,
            client,
            timeouts: TimeoutOverrides::default(),
            retry: RetryPolicy::default(),
            health_check: HealthCheckConfig::default(),
            circuit_breaker: CircuitBreakerConfig::default(),
            tls: None,
            all_unhealthy_logged: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Pool name.
    #[must_use]
    pub fn name(&self) -> &Arc<str> {
        &self.name
    }

    /// Per-upstream timeout overrides.
    #[must_use]
    pub const fn timeouts(&self) -> &TimeoutOverrides {
        &self.timeouts
    }

    /// Compiled idempotent retry policy for this upstream pool.
    #[must_use]
    pub const fn retry(&self) -> &RetryPolicy {
        &self.retry
    }

    /// Active health-check configuration for this upstream pool.
    #[must_use]
    pub const fn health_check(&self) -> &HealthCheckConfig {
        &self.health_check
    }

    /// Circuit-breaker configuration for this upstream pool.
    #[must_use]
    pub const fn circuit_breaker(&self) -> &CircuitBreakerConfig {
        &self.circuit_breaker
    }

    /// Returns `true` if an upstream HTTP status code counts as a circuit-breaker failure.
    #[must_use]
    pub fn is_breaker_failure_status(&self, status: u16) -> bool {
        self.circuit_breaker.failure_statuses.contains(&status)
    }

    /// Configured backends in pool order.
    #[must_use]
    pub fn backends(&self) -> &[Arc<Backend>] {
        &self.backends
    }

    /// Pooled HTTP client for forwarding to backends in this pool.
    #[must_use]
    pub fn client(&self) -> &UpstreamClient {
        &self.client
    }

    /// Configured weights of all backends in this pool.
    #[must_use]
    pub fn weights(&self) -> Vec<Weight> {
        self.backends.iter().map(|b| b.weight).collect()
    }

    /// Select an eligible backend not in `exclude` and acquire an [`InflightGuard`]
    /// and [`BreakerPermit`].
    ///
    /// # Errors
    ///
    /// Returns [`SelectError::NoEligibleBackend`] if no healthy backend is available,
    /// or [`SelectError::AllBreakersOpen`] if all healthy backends have open or
    /// saturated circuit breakers.
    pub fn select(&self, exclude: &[usize]) -> Result<Selection, SelectError> {
        let start_healthy = self.health_check.start_healthy;
        let healthy: Vec<usize> = (0..self.backends.len())
            .filter(|idx| {
                !exclude.contains(idx)
                    && self
                        .backends
                        .get(*idx)
                        .is_some_and(|b| b.is_healthy(start_healthy))
            })
            .collect();

        if healthy.is_empty() {
            return Err(SelectError::NoEligibleBackend);
        }

        let now = tokio::time::Instant::now();
        let mut local_exclude: Vec<usize> = Vec::new();
        loop {
            let eligible: Vec<usize> = healthy
                .iter()
                .copied()
                .filter(|idx| {
                    !local_exclude.contains(idx)
                        && self
                            .backends
                            .get(*idx)
                            .is_some_and(|b| b.breaker().is_available(now))
                })
                .collect();

            let Some(idx) = self.balancer.pick(&self.backends, &eligible) else {
                return Err(SelectError::AllBreakersOpen);
            };

            let Some(backend) = self.backends.get(idx) else {
                return Err(SelectError::NoEligibleBackend);
            };

            let Some(breaker) = backend.breaker().try_acquire(now) else {
                local_exclude.push(idx);
                continue;
            };

            self.all_unhealthy_logged.store(false, Ordering::Release);
            let inflight = backend.acquire_inflight();
            return Ok(Selection {
                backend: Arc::clone(backend),
                index: idx,
                inflight,
                breaker,
            });
        }
    }

    /// Mark that the all-unhealthy transition has been logged; returns `true`
    /// only on the first call since the pool last had a healthy backend.
    pub fn mark_all_unhealthy_logged(&self) -> bool {
        !self.all_unhealthy_logged.swap(true, Ordering::AcqRel)
    }

    /// Reset the all-unhealthy log deduplication flag when a backend recovers.
    pub fn clear_all_unhealthy_logged(&self) {
        self.all_unhealthy_logged.store(false, Ordering::Release);
    }

    /// Return `true` if at least one backend in this pool is currently healthy
    /// and has an available circuit breaker.
    #[must_use]
    pub fn has_eligible_backend(&self) -> bool {
        let start_healthy = self.health_check.start_healthy;
        let now = tokio::time::Instant::now();
        self.backends
            .iter()
            .any(|b| b.is_healthy(start_healthy) && b.breaker().is_available(now))
    }

    /// Return the static load-balancing algorithm name for this pool.
    #[must_use]
    pub const fn algorithm_name(&self) -> &'static str {
        self.balancer.algorithm_name()
    }

    /// Returns the pool's optional upstream TLS configuration.
    #[must_use]
    pub fn tls(&self) -> Option<&UpstreamTlsConfig> {
        self.tls.as_ref()
    }
}

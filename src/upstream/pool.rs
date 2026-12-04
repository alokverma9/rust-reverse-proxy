//! Upstream backend pool and load-balanced selection.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use thiserror::Error;

use crate::config::model::{HealthCheckConfig, TimeoutDefaults, TimeoutOverrides, UpstreamConfig};
use crate::lb::Balancer;
use crate::proxy::client::{ClientError, UpstreamClient};
use crate::resilience::RetryPolicy;
use crate::upstream::backend::{Backend, Weight};
use crate::upstream::inflight::InflightGuard;

/// Errors returned when selecting a backend from an upstream [`Pool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SelectError {
    /// No backend in the pool is currently eligible for selection.
    #[error("no eligible backend available in upstream pool")]
    NoEligibleBackend,
}

/// Selected backend together with its RAII in-flight guard.
#[derive(Debug)]
pub struct Selection {
    /// Selected backend instance.
    pub backend: Arc<Backend>,
    /// Index of the selected backend within the pool.
    pub index: usize,
    /// RAII guard keeping the backend's in-flight counter incremented until response completion.
    pub inflight: InflightGuard,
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
    all_unhealthy_logged: AtomicBool,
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
        let mut backends = Vec::with_capacity(cfg.backends.len());
        let mut weights = Vec::with_capacity(cfg.backends.len());

        for b_cfg in &cfg.backends {
            let backend = Arc::new(Backend::from_config(b_cfg, None)?);
            weights.push(backend.weight);
            backends.push(backend);
        }

        let balancer = Balancer::from_algorithm(cfg.algorithm, &weights);
        let connect_timeout = cfg.timeouts.connect.unwrap_or(defaults.connect);
        let client = UpstreamClient::new(&cfg.pool, connect_timeout);

        Ok(Self {
            name: Arc::from(cfg.name.as_str()),
            backends,
            balancer,
            client,
            timeouts: cfg.timeouts.clone(),
            retry: RetryPolicy::from_config(&cfg.retry),
            health_check: cfg.health_check.clone(),
            all_unhealthy_logged: AtomicBool::new(false),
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
            all_unhealthy_logged: AtomicBool::new(false),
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

    /// Select an eligible backend not in `exclude` and acquire an [`InflightGuard`].
    ///
    /// # Errors
    ///
    /// Returns [`SelectError::NoEligibleBackend`] if no backend is eligible.
    pub fn select(&self, exclude: &[usize]) -> Result<Selection, SelectError> {
        let start_healthy = self.health_check.start_healthy;
        let eligible: Vec<usize> = (0..self.backends.len())
            .filter(|idx| {
                !exclude.contains(idx)
                    && self
                        .backends
                        .get(*idx)
                        .is_some_and(|b| b.is_healthy(start_healthy))
            })
            .collect();

        let Some(idx) = self.balancer.pick(&self.backends, &eligible) else {
            return Err(SelectError::NoEligibleBackend);
        };

        let Some(backend) = self.backends.get(idx) else {
            return Err(SelectError::NoEligibleBackend);
        };

        self.all_unhealthy_logged.store(false, Ordering::Release);
        let inflight = backend.acquire_inflight();
        Ok(Selection {
            backend: Arc::clone(backend),
            index: idx,
            inflight,
        })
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
}

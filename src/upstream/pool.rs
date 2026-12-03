//! Upstream backend pool and load-balanced selection.

use std::sync::Arc;

use thiserror::Error;

use crate::config::model::UpstreamConfig;
use crate::lb::Balancer;
use crate::proxy::client::{ClientError, UpstreamClient};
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
}

impl Pool {
    /// Construct a [`Pool`] from [`UpstreamConfig`].
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidBackendUrl`] if any backend URL is invalid.
    pub fn from_config(cfg: &UpstreamConfig) -> Result<Self, ClientError> {
        let mut backends = Vec::with_capacity(cfg.backends.len());
        let mut weights = Vec::with_capacity(cfg.backends.len());

        for b_cfg in &cfg.backends {
            let backend = Arc::new(Backend::from_config(b_cfg, None)?);
            weights.push(backend.weight);
            backends.push(backend);
        }

        let balancer = Balancer::from_algorithm(cfg.algorithm, &weights);
        let client = UpstreamClient::new(&cfg.pool);

        Ok(Self {
            name: Arc::from(cfg.name.as_str()),
            backends,
            balancer,
            client,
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
        }
    }

    /// Pool name.
    #[must_use]
    pub fn name(&self) -> &Arc<str> {
        &self.name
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
        let eligible: Vec<usize> = (0..self.backends.len())
            .filter(|idx| !exclude.contains(idx))
            .collect();

        let Some(idx) = self.balancer.pick(&self.backends, &eligible) else {
            return Err(SelectError::NoEligibleBackend);
        };

        let Some(backend) = self.backends.get(idx) else {
            return Err(SelectError::NoEligibleBackend);
        };

        let inflight = backend.acquire_inflight();
        Ok(Selection {
            backend: Arc::clone(backend),
            index: idx,
            inflight,
        })
    }
}

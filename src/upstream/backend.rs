//! Backend model and shared atomic runtime counters.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

use crate::config::model::{BackendConfig, CircuitBreakerConfig};
use crate::health::HealthStatus;
use crate::proxy::client::{BackendTarget, ClientError};
use crate::resilience::CircuitBreaker;
use crate::upstream::inflight::InflightGuard;

/// Configured load-balancing weight (`1..=1000`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Weight(u32);

impl Weight {
    /// Construct a [`Weight`], clamping `0` to `1`.
    #[must_use]
    pub const fn new(raw: u32) -> Self {
        if raw == 0 { Self(1) } else { Self(raw) }
    }

    /// Return the underlying integer weight.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl Default for Weight {
    fn default() -> Self {
        Self(1)
    }
}

/// Mutable atomic state shared across reloads for the same `(upstream, url)`.
#[derive(Debug)]
pub struct BackendShared {
    pub(crate) inflight: AtomicUsize,
    pub(crate) health: AtomicU8,
    pub(crate) breaker: Arc<CircuitBreaker>,
}

impl Default for BackendShared {
    fn default() -> Self {
        Self::new()
    }
}

impl BackendShared {
    /// Create a fresh [`BackendShared`] with zero in-flight requests, `Unknown` health,
    /// and a default [`CircuitBreaker`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_breaker_config(&CircuitBreakerConfig::default())
    }

    /// Create a fresh [`BackendShared`] with a [`CircuitBreaker`] configured from `breaker_cfg`.
    #[must_use]
    pub fn with_breaker_config(breaker_cfg: &CircuitBreakerConfig) -> Self {
        Self {
            inflight: AtomicUsize::new(0),
            health: AtomicU8::new(HealthStatus::Unknown as u8),
            breaker: Arc::new(CircuitBreaker::new(breaker_cfg)),
        }
    }

    /// Current number of active in-flight requests on this backend.
    #[must_use]
    pub fn inflight_count(&self) -> usize {
        self.inflight.load(Ordering::Acquire)
    }

    /// Current observed health status of this backend.
    #[must_use]
    pub fn health_status(&self) -> HealthStatus {
        HealthStatus::from_u8(self.health.load(Ordering::Acquire))
    }

    /// Update the observed health status of this backend.
    pub fn set_health_status(&self, status: HealthStatus) {
        self.health.store(status as u8, Ordering::Release);
    }
}

/// Runtime representation of a single upstream backend server.
#[derive(Debug)]
pub struct Backend {
    /// Configured backend URL string.
    pub url: Arc<str>,
    /// Parsed scheme + authority for fast request URI construction.
    pub target: BackendTarget,
    /// Load-balancing weight.
    pub weight: Weight,
    /// Shared atomic counters (preserved across config reloads).
    pub shared: Arc<BackendShared>,
}

impl Backend {
    /// Build a [`Backend`] from [`BackendConfig`] with default circuit-breaker settings.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidBackendUrl`] if `cfg.url` cannot be parsed.
    pub fn from_config(
        cfg: &BackendConfig,
        shared: Option<Arc<BackendShared>>,
    ) -> Result<Self, ClientError> {
        Self::from_config_with_breaker(cfg, &CircuitBreakerConfig::default(), shared)
    }

    /// Build a [`Backend`] from [`BackendConfig`] and [`CircuitBreakerConfig`],
    /// reusing `shared` if provided.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidBackendUrl`] if `cfg.url` cannot be parsed.
    pub fn from_config_with_breaker(
        cfg: &BackendConfig,
        breaker_cfg: &CircuitBreakerConfig,
        shared: Option<Arc<BackendShared>>,
    ) -> Result<Self, ClientError> {
        let target = BackendTarget::parse(&cfg.url)?;
        Ok(Self {
            url: Arc::from(cfg.url.as_str()),
            target,
            weight: Weight::new(cfg.effective_weight()),
            shared: shared
                .unwrap_or_else(|| Arc::new(BackendShared::with_breaker_config(breaker_cfg))),
        })
    }

    /// Return the current number of active in-flight requests.
    #[must_use]
    pub fn inflight_count(&self) -> usize {
        self.shared.inflight_count()
    }

    /// Acquire an [`InflightGuard`] for this backend.
    #[must_use]
    pub fn acquire_inflight(&self) -> InflightGuard {
        InflightGuard::acquire(Arc::clone(&self.shared))
    }

    /// Current observed health status.
    #[must_use]
    pub fn health_status(&self) -> HealthStatus {
        self.shared.health_status()
    }

    /// Returns `true` if this backend is eligible for traffic given `start_healthy`.
    #[must_use]
    pub fn is_healthy(&self, start_healthy: bool) -> bool {
        self.shared.health_status().is_eligible(start_healthy)
    }

    /// Per-backend [`CircuitBreaker`] handle.
    #[must_use]
    pub fn breaker(&self) -> &Arc<CircuitBreaker> {
        &self.shared.breaker
    }
}

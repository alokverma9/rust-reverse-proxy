//! Per-backend circuit breaker state machine and RAII permit.
//!
//! Protects failing backends from cascading overload by failing fast once
//! consecutive failures reach a threshold, then probing recovery after an open
//! cooldown period.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use crate::config::model::CircuitBreakerConfig;

/// Current state of a [`CircuitBreaker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BreakerState {
    /// Normal operation: all requests are admitted.
    Closed,
    /// Tripped: requests fail fast without touching the backend until `open_duration` elapses.
    Open,
    /// Probing recovery: up to `half_open_max_probes` concurrent requests are admitted.
    HalfOpen,
}

impl fmt::Display for BreakerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("closed"),
            Self::Open => f.write_str("open"),
            Self::HalfOpen => f.write_str("half_open"),
        }
    }
}

#[derive(Debug)]
struct BreakerInner {
    state: BreakerState,
    consecutive_failures: u32,
    consecutive_successes: u32,
    opened_at: Option<Instant>,
    half_open_in_flight: u32,
    generation: u64,
}

/// Per-backend circuit breaker implementing `Closed -> Open -> HalfOpen` transitions.
#[derive(Debug)]
pub struct CircuitBreaker {
    failure_threshold: u32,
    open_duration: Duration,
    success_threshold: u32,
    half_open_max_probes: u32,
    inner: Mutex<BreakerInner>,
}

impl Default for CircuitBreaker {
    fn default() -> Self {
        Self::new(&CircuitBreakerConfig::default())
    }
}

impl CircuitBreaker {
    /// Construct a [`CircuitBreaker`] from [`CircuitBreakerConfig`].
    #[must_use]
    pub fn new(cfg: &CircuitBreakerConfig) -> Self {
        Self {
            failure_threshold: cfg.failure_threshold.max(1),
            open_duration: cfg.open_duration,
            success_threshold: cfg.success_threshold.max(1),
            half_open_max_probes: cfg.half_open_max_probes.max(1),
            inner: Mutex::new(BreakerInner {
                state: BreakerState::Closed,
                consecutive_failures: 0,
                consecutive_successes: 0,
                opened_at: None,
                half_open_in_flight: 0,
                generation: 0,
            }),
        }
    }

    /// Configured cooldown duration before an open breaker allows half-open probes.
    #[must_use]
    pub const fn open_duration(&self) -> Duration {
        self.open_duration
    }

    /// Observe the effective [`BreakerState`] at `now`.
    ///
    /// If the breaker is `Open` and `open_duration` has elapsed by `now`, this
    /// reports [`BreakerState::HalfOpen`].
    #[must_use]
    pub fn state(&self, now: Instant) -> BreakerState {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match inner.state {
            BreakerState::Open
                if inner.opened_at.is_some_and(|opened| {
                    now.saturating_duration_since(opened) >= self.open_duration
                }) =>
            {
                BreakerState::HalfOpen
            }
            other => other,
        }
    }

    /// Non-mutating check of whether `try_acquire(now)` can currently admit a request.
    #[must_use]
    pub fn is_available(&self, now: Instant) -> bool {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match inner.state {
            BreakerState::Closed => true,
            BreakerState::Open => inner
                .opened_at
                .is_some_and(|opened| now.saturating_duration_since(opened) >= self.open_duration),
            BreakerState::HalfOpen => inner.half_open_in_flight < self.half_open_max_probes,
        }
    }

    /// Attempt to acquire a [`BreakerPermit`] at `now`.
    ///
    /// Returns `None` if the breaker is `Open` (and `open_duration` has not elapsed)
    /// or `HalfOpen` with `half_open_max_probes` already in flight.
    #[must_use]
    pub fn try_acquire(self: &Arc<Self>, now: Instant) -> Option<BreakerPermit> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);

        if inner.state == BreakerState::Open {
            let elapsed = inner
                .opened_at
                .is_some_and(|opened| now.saturating_duration_since(opened) >= self.open_duration);
            if !elapsed {
                return None;
            }
            inner.state = BreakerState::HalfOpen;
            inner.consecutive_failures = 0;
            inner.consecutive_successes = 0;
            inner.opened_at = None;
            inner.half_open_in_flight = 0;
            inner.generation = inner.generation.wrapping_add(1);
        }

        match inner.state {
            BreakerState::Closed => Some(BreakerPermit::new(Arc::clone(self), inner.generation)),
            BreakerState::HalfOpen => {
                if inner.half_open_in_flight < self.half_open_max_probes {
                    inner.half_open_in_flight = inner.half_open_in_flight.saturating_add(1);
                    Some(BreakerPermit::new(Arc::clone(self), inner.generation))
                } else {
                    None
                }
            }
            BreakerState::Open => None,
        }
    }

    fn record_success(&self, generation: u64) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.generation != generation {
            return;
        }

        match inner.state {
            BreakerState::Closed => {
                inner.consecutive_failures = 0;
            }
            BreakerState::HalfOpen => {
                inner.half_open_in_flight = inner.half_open_in_flight.saturating_sub(1);
                inner.consecutive_successes = inner.consecutive_successes.saturating_add(1);
                if inner.consecutive_successes >= self.success_threshold {
                    inner.state = BreakerState::Closed;
                    inner.consecutive_failures = 0;
                    inner.consecutive_successes = 0;
                    inner.opened_at = None;
                    inner.half_open_in_flight = 0;
                    inner.generation = inner.generation.wrapping_add(1);
                }
            }
            BreakerState::Open => {}
        }
    }

    fn record_failure(&self, generation: u64, now: Instant) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.generation != generation {
            return;
        }

        match inner.state {
            BreakerState::Closed => {
                inner.consecutive_failures = inner.consecutive_failures.saturating_add(1);
                if inner.consecutive_failures >= self.failure_threshold {
                    inner.state = BreakerState::Open;
                    inner.consecutive_failures = 0;
                    inner.consecutive_successes = 0;
                    inner.opened_at = Some(now);
                    inner.half_open_in_flight = 0;
                    inner.generation = inner.generation.wrapping_add(1);
                }
            }
            BreakerState::HalfOpen => {
                inner.state = BreakerState::Open;
                inner.consecutive_failures = 0;
                inner.consecutive_successes = 0;
                inner.opened_at = Some(now);
                inner.half_open_in_flight = 0;
                inner.generation = inner.generation.wrapping_add(1);
            }
            BreakerState::Open => {}
        }
    }
}

/// RAII permit guarding a single request admitted by a [`CircuitBreaker`].
///
/// Dropping a [`BreakerPermit`] without calling [`BreakerPermit::success`] (or
/// [`BreakerPermit::success_at`]) records a failure so cancelled requests never
/// leak half-open probe slots or hide backend failures.
#[derive(Debug)]
pub struct BreakerPermit {
    breaker: Arc<CircuitBreaker>,
    generation: u64,
    completed: bool,
}

impl BreakerPermit {
    const fn new(breaker: Arc<CircuitBreaker>, generation: u64) -> Self {
        Self {
            breaker,
            generation,
            completed: false,
        }
    }

    /// Record a successful backend outcome and consume the permit.
    pub fn success(mut self) {
        self.completed = true;
        self.breaker.record_success(self.generation);
    }

    /// Record a successful backend outcome at `now` and consume the permit.
    pub fn success_at(self, _now: Instant) {
        self.success();
    }

    /// Record a failed backend outcome and consume the permit.
    pub fn failure(self) {
        self.failure_at(Instant::now());
    }

    /// Record a failed backend outcome at `now` and consume the permit.
    pub fn failure_at(mut self, now: Instant) {
        self.completed = true;
        self.breaker.record_failure(self.generation, now);
    }
}

impl Drop for BreakerPermit {
    fn drop(&mut self) {
        if !self.completed {
            self.completed = true;
            self.breaker.record_failure(self.generation, Instant::now());
        }
    }
}

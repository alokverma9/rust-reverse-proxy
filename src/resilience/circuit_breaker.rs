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
use crate::observability::metrics::{record_circuit_breaker_transition, set_circuit_breaker_state};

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
    labels: Option<(Arc<str>, Arc<str>)>,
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
        Self::build(cfg, None)
    }

    /// Construct a [`CircuitBreaker`] with static `(upstream, backend)` metric labels.
    #[must_use]
    pub fn with_labels(cfg: &CircuitBreakerConfig, upstream: Arc<str>, backend: Arc<str>) -> Self {
        set_circuit_breaker_state(&upstream, &backend, BreakerState::Closed);
        Self::build(cfg, Some((upstream, backend)))
    }

    fn build(cfg: &CircuitBreakerConfig, labels: Option<(Arc<str>, Arc<str>)>) -> Self {
        Self {
            failure_threshold: cfg.failure_threshold.max(1),
            open_duration: cfg.open_duration,
            success_threshold: cfg.success_threshold.max(1),
            half_open_max_probes: cfg.half_open_max_probes.max(1),
            labels,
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

    fn emit_transition(&self, to: BreakerState) {
        if let Some((ref upstream, ref backend)) = self.labels {
            set_circuit_breaker_state(upstream, backend, to);
            record_circuit_breaker_transition(upstream, backend, to);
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
            self.emit_transition(BreakerState::HalfOpen);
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
                    self.emit_transition(BreakerState::Closed);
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
                    self.emit_transition(BreakerState::Open);
                }
            }
            BreakerState::HalfOpen => {
                inner.state = BreakerState::Open;
                inner.consecutive_failures = 0;
                inner.consecutive_successes = 0;
                inner.opened_at = Some(now);
                inner.half_open_in_flight = 0;
                inner.generation = inner.generation.wrapping_add(1);
                self.emit_transition(BreakerState::Open);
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

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn test_breaker(
        failure_threshold: u32,
        open_duration: Duration,
        success_threshold: u32,
        half_open_max_probes: u32,
    ) -> Arc<CircuitBreaker> {
        Arc::new(CircuitBreaker::new(&CircuitBreakerConfig {
            failure_threshold,
            open_duration,
            success_threshold,
            half_open_max_probes,
            failure_statuses: vec![502, 503, 504],
        }))
    }

    #[test]
    fn table_driven_transitions_and_thresholds() {
        let start = Instant::now();
        let open_dur = Duration::from_secs(30);
        let cb = test_breaker(3, open_dur, 2, 1);

        assert_eq!(cb.state(start), BreakerState::Closed);

        // Two failures stay Closed; one success resets consecutive failures.
        cb.try_acquire(start).unwrap().failure_at(start);
        cb.try_acquire(start).unwrap().failure_at(start);
        assert_eq!(cb.state(start), BreakerState::Closed);
        cb.try_acquire(start).unwrap().success_at(start);
        assert_eq!(cb.state(start), BreakerState::Closed);

        // Three consecutive failures trip Closed -> Open.
        for _ in 0..3 {
            cb.try_acquire(start).unwrap().failure_at(start);
        }
        assert_eq!(cb.state(start), BreakerState::Open);
        assert!(cb.try_acquire(start).is_none());

        // Before open_duration elapses, still Open.
        let before = start + Duration::from_secs(29);
        assert_eq!(cb.state(before), BreakerState::Open);
        assert!(cb.try_acquire(before).is_none());

        // At open_duration, transitions Open -> HalfOpen and admits 1 probe.
        let at_open = start + open_dur;
        assert_eq!(cb.state(at_open), BreakerState::HalfOpen);
        let probe1 = cb.try_acquire(at_open).expect("first half-open probe");
        assert!(
            cb.try_acquire(at_open).is_none(),
            "half_open_max_probes=1 must block second concurrent probe"
        );

        // Failure in HalfOpen immediately re-opens and resets open_duration.
        let fail_at = at_open + Duration::from_secs(1);
        probe1.failure_at(fail_at);
        assert_eq!(cb.state(fail_at), BreakerState::Open);
        assert!(cb.try_acquire(fail_at + Duration::from_secs(29)).is_none());

        // After new open_duration, 2 consecutive successes close the breaker.
        let probe_time = fail_at + open_dur;
        let p1 = cb.try_acquire(probe_time).unwrap();
        p1.success_at(probe_time);
        assert_eq!(cb.state(probe_time), BreakerState::HalfOpen);

        let p2 = cb.try_acquire(probe_time).unwrap();
        p2.success_at(probe_time);
        assert_eq!(cb.state(probe_time), BreakerState::Closed);
    }

    #[test]
    fn dropping_permit_without_outcome_counts_as_failure() {
        let start = Instant::now();
        let cb = test_breaker(2, Duration::from_secs(10), 1, 1);

        let p1 = cb.try_acquire(start).unwrap();
        drop(p1);
        assert_eq!(cb.state(start), BreakerState::Closed);

        let p2 = cb.try_acquire(start).unwrap();
        drop(p2);
        assert_eq!(cb.state(start), BreakerState::Open);
    }

    #[test]
    fn stale_generation_permit_does_not_corrupt_new_state() {
        let start = Instant::now();
        let cb = test_breaker(2, Duration::from_secs(10), 1, 2);

        // Acquire a permit while Closed (gen 0), then trip the breaker with 2 other failures.
        let stale = cb.try_acquire(start).unwrap();
        cb.try_acquire(start).unwrap().failure_at(start);
        cb.try_acquire(start).unwrap().failure_at(start);
        assert_eq!(cb.state(start), BreakerState::Open);

        // Advance to HalfOpen and acquire 1 probe.
        let later = start + Duration::from_secs(10);
        let probe = cb.try_acquire(later).unwrap();

        // Completing or dropping the stale gen-0 permit must not close or re-open HalfOpen.
        stale.success_at(later);
        assert_eq!(cb.state(later), BreakerState::HalfOpen);

        probe.success_at(later);
        assert_eq!(cb.state(later), BreakerState::Closed);
    }

    #[tokio::test(start_paused = true)]
    async fn paused_time_open_to_half_open_and_half_open_cancel_no_leak() {
        let cb = test_breaker(2, Duration::from_secs(15), 2, 1);
        let t0 = Instant::now();

        cb.try_acquire(t0).unwrap().failure();
        cb.try_acquire(t0).unwrap().failure();
        assert_eq!(cb.state(Instant::now()), BreakerState::Open);

        tokio::time::advance(Duration::from_secs(14)).await;
        assert!(cb.try_acquire(Instant::now()).is_none());

        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(cb.state(Instant::now()), BreakerState::HalfOpen);

        // Dropping a HalfOpen probe without outcome re-opens and leaks zero probe slots.
        let probe = cb.try_acquire(Instant::now()).unwrap();
        drop(probe);
        assert_eq!(cb.state(Instant::now()), BreakerState::Open);
        assert_eq!(cb.inner.lock().unwrap().half_open_in_flight, 0);

        tokio::time::advance(Duration::from_secs(15)).await;
        cb.try_acquire(Instant::now()).unwrap().success();
        cb.try_acquire(Instant::now()).unwrap().success();
        assert_eq!(cb.state(Instant::now()), BreakerState::Closed);
    }

    #[derive(Debug, Clone)]
    enum Op {
        Acquire,
        Success(usize),
        Failure(usize),
        AdvanceMs(u64),
    }

    fn op_strategy() -> impl Strategy<Value = Op> {
        prop_oneof![
            4 => Just(Op::Acquire),
            3 => any::<usize>().prop_map(Op::Success),
            3 => any::<usize>().prop_map(Op::Failure),
            2 => (0u64..=12_000).prop_map(Op::AdvanceMs),
        ]
    }

    fn is_legal_transition(from: BreakerState, to: BreakerState) -> bool {
        matches!(
            (from, to),
            (
                BreakerState::Closed,
                BreakerState::Closed | BreakerState::Open
            ) | (
                BreakerState::Open,
                BreakerState::Open | BreakerState::HalfOpen
            ) | (
                BreakerState::HalfOpen,
                BreakerState::HalfOpen | BreakerState::Closed | BreakerState::Open
            )
        )
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(10_000))]
        #[test]
        fn state_machine_invariants_hold_over_random_sequences(
            failure_threshold in 1u32..=5,
            success_threshold in 1u32..=5,
            half_open_max_probes in 1u32..=4,
            open_secs in 1u64..=10,
            ops in prop::collection::vec(op_strategy(), 0..100),
        ) {
            let open_duration = Duration::from_secs(open_secs);
            let cb = test_breaker(
                failure_threshold,
                open_duration,
                success_threshold,
                half_open_max_probes,
            );
            let mut now = Instant::now();
            let mut held: Vec<BreakerPermit> = Vec::new();
            let mut prev_state = cb.state(now);

            for op in ops {
                match op {
                    Op::Acquire => {
                        let st = cb.state(now);
                        let permit = cb.try_acquire(now);
                        if st == BreakerState::Open {
                            prop_assert!(permit.is_none(), "Open must never admit");
                        }
                        if let Some(p) = permit {
                            held.push(p);
                        }
                    }
                    Op::Success(idx) => {
                        if !held.is_empty() {
                            let p = held.swap_remove(idx % held.len());
                            p.success_at(now);
                        }
                    }
                    Op::Failure(idx) => {
                        if !held.is_empty() {
                            let p = held.swap_remove(idx % held.len());
                            p.failure_at(now);
                        }
                    }
                    Op::AdvanceMs(ms) => {
                        now += Duration::from_millis(ms);
                    }
                }

                let next_state = cb.state(now);
                prop_assert!(
                    is_legal_transition(prev_state, next_state),
                    "illegal transition {prev_state:?} -> {next_state:?}"
                );
                let in_flight = cb.inner.lock().unwrap().half_open_in_flight;
                prop_assert!(
                    in_flight <= half_open_max_probes,
                    "half_open_in_flight ({in_flight}) exceeded limit ({half_open_max_probes})"
                );
                prev_state = next_state;
            }

            // Dropping all remaining permits must leave zero half-open probe slots leaked.
            held.clear();
            let in_flight = cb.inner.lock().unwrap().half_open_in_flight;
            prop_assert_eq!(in_flight, 0);
        }
    }
}

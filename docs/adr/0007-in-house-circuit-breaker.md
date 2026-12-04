# ADR-0007: In-house circuit breaker

- **Status:** Accepted (Phase 6)
- **Date:** 2026-12-04
- **Module:** `src/resilience/circuit_breaker.rs`

## Context

Ferrogate needs a per-backend circuit breaker that:
- supports injectable `tokio::time::Instant` so paused-time tests and property tests are deterministic,
- bounds concurrent recovery probes in `HalfOpen` without leaking slots on client abort or task cancellation,
- integrates directly with `Pool::select`, `ObservedBody`, and idempotent retry exclusion without extra crate overhead.

## Decision

Implement a small, purpose-built state machine (`CircuitBreaker`) and RAII permit (`BreakerPermit`) in `src/resilience/circuit_breaker.rs`:

- **States:** `Closed -> Open` after `failure_threshold` consecutive failures; `Open -> HalfOpen` once `open_duration` has elapsed; `HalfOpen -> Closed` after `success_threshold` consecutive successes; `HalfOpen -> Open` on any failure (resetting `open_duration`).
- **Generation epoch:** Each state transition increments an internal `generation` counter so stale in-flight permits from an earlier state cannot underflow `half_open_in_flight` or trigger spurious transitions.
- **Cancellation safety:** `BreakerPermit` records a failure on `Drop` if dropped without calling `success()` (or `success_at()`), ensuring cancelled streaming responses and retried attempts release half-open probe slots and count toward failure thresholds.
- **Failure classification:** Connection errors, timeouts, stream errors/cancellations, and configured `failure_statuses` (default `[502, 503, 504]`) count as breaker failures; `4xx` and `500` do not trip the breaker by default.

## Alternatives considered

- **`tower` retry/limit layers:** Do not model per-backend `HalfOpen` probe limits or integrate with `Pool::select` exclusion.
- **`failsafe` crate:** Adds an external dependency with less direct control over `tokio::time::Instant` injection, generation-guarded RAII permits, and future metrics hooks.

## Consequences

- More code to maintain and test in-house, mitigated by table-driven unit tests, paused-time tests, and a 10,000-case `proptest` state-graph invariant suite.
- Easy to reason about and extend (e.g., future rolling-window or failure-rate modes).

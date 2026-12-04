//! Request resilience primitives: timeouts, retries, and circuit breakers.

pub mod circuit_breaker;
pub mod retry;
pub mod timeouts;

pub use circuit_breaker::{BreakerPermit, BreakerState, CircuitBreaker};
pub use retry::{RetryPolicy, headers_indicate_body};
pub use timeouts::{EffectiveTimeouts, IdleTimeoutBody, TimeoutBodyError};

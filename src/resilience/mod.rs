//! Request resilience primitives: timeouts, retries, and future protection mechanisms.

pub mod retry;
pub mod timeouts;

pub use retry::{RetryPolicy, headers_indicate_body};
pub use timeouts::{EffectiveTimeouts, IdleTimeoutBody, TimeoutBodyError};

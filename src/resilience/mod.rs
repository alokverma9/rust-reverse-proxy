//! Request resilience primitives: timeouts, retries, and future protection mechanisms.

pub mod timeouts;

pub use timeouts::{EffectiveTimeouts, IdleTimeoutBody, TimeoutBodyError};

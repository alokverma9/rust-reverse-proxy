//! Active health checking and backend health state machine.

pub mod checker;
pub mod state;

pub use checker::{HealthChecker, spawn_health_checkers};
pub use state::{HealthStateMachine, HealthStatus, HealthTransition, StatusMatcher};

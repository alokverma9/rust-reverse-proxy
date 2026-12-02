//! Ferrogate — a production-grade reverse proxy and API gateway.
//!
//! This crate is currently in Phase 0 (repository bootstrap). Product features
//! will be added in subsequent phases.

#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    // reason: test assertions may unwrap/expect for concise failure reporting
    allow(clippy::unwrap_used, clippy::expect_used)
)]

pub mod cli;
pub mod config;
pub mod error;
pub mod observability;

pub use config::Config;
pub use error::Error;

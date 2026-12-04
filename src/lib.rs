//! Ferrogate — a production-grade reverse proxy and API gateway.

#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    // reason: test assertions may unwrap/expect for concise failure reporting
    allow(clippy::unwrap_used, clippy::expect_used)
)]

pub mod admin;
pub mod cli;
pub mod config;
pub mod error;
pub mod health;
pub mod lb;
pub mod observability;
pub mod policy;
pub mod proxy;
pub mod resilience;
pub mod routing;
pub mod server;
pub mod tls;
pub mod upstream;

pub use config::Config;
pub use error::Error;

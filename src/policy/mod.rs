//! Gateway policy enforcement: client-IP resolution, authentication, rate limiting,
//! and request/response transformations.

pub mod client_ip;

pub use client_ip::{normalize_rate_limit_ip, resolve_client_ip};

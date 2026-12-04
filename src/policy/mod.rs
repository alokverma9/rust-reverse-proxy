//! Gateway policy enforcement: client-IP resolution, authentication, rate limiting,
//! and request/response transformations.

pub mod auth;
pub mod client_ip;
pub mod rate_limit;
pub mod transform;

pub use auth::{ApiKeyStore, AuthenticatedKey};
pub use client_ip::{normalize_rate_limit_ip, resolve_client_ip};
pub use rate_limit::{
    DEFAULT_RATE_LIMIT_GC_INTERVAL, RateLimitExceeded, RateLimitKey, RateLimitKeyExtractor,
    RouteRateLimiter, spawn_rate_limit_gc,
};
pub use transform::CompiledTransforms;

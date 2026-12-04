//! Immutable runtime state snapshot swapped atomically via `ArcSwap`.

use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use ipnet::IpNet;

use crate::config::Config;
use crate::config::model::TimeoutDefaults;
use crate::policy::{ApiKeyStore, CompiledTransforms, RouteRateLimiter};
use crate::proxy::client::ClientError;
use crate::routing::{CompiledRoute, Router};
use crate::upstream::pool::Pool;

/// Shared lock-free handle to the active [`RuntimeState`] snapshot.
pub type SharedState = Arc<ArcSwap<RuntimeState>>;

/// Immutable snapshot of compiled routing and upstream pools for a single config generation.
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)] // reason: independent boolean config flags from ServerConfig/LoggingConfig
pub struct RuntimeState {
    router: Router,
    upstreams: HashMap<Arc<str>, Arc<Pool>>,
    rate_limiters: HashMap<Arc<str>, Arc<RouteRateLimiter>>,
    auth_stores: HashMap<Arc<str>, Arc<ApiKeyStore>>,
    transforms: HashMap<Arc<str>, Arc<CompiledTransforms>>,
    /// Forward the inbound `Host` header instead of rewriting to the backend authority.
    pub preserve_host: bool,
    /// Append a `Via` header on forwarded requests and responses.
    pub add_via: bool,
    /// Emit structured access log events.
    pub access_log: bool,
    /// Include query strings in structured access logs.
    pub log_query: bool,
    /// Global default timeouts.
    pub default_timeouts: TimeoutDefaults,
    /// Maximum request URI length in bytes before returning `414`.
    pub max_uri_bytes: usize,
    /// Maximum total request header bytes before returning `431`.
    pub max_header_bytes: usize,
    /// Default maximum request body size in bytes before returning `413`.
    pub default_max_request_body_bytes: u64,
    /// Peer CIDRs trusted to supply `X-Forwarded-*` headers.
    pub trusted_proxies: Vec<IpNet>,
}

impl RuntimeState {
    /// Build a [`RuntimeState`] from a validated [`Config`].
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidBackendUrl`] if any backend URL cannot be parsed.
    pub fn from_config(cfg: &Config) -> Result<Self, ClientError> {
        let router = Router::from_routes(&cfg.routes);
        let mut upstreams = HashMap::with_capacity(cfg.upstreams.len());

        for u_cfg in &cfg.upstreams {
            let pool = Arc::new(Pool::from_config(u_cfg, &cfg.defaults.timeouts)?);
            upstreams.insert(Arc::clone(pool.name()), pool);
        }

        let mut rate_limiters = HashMap::new();
        let mut auth_stores = HashMap::new();
        let mut transforms = HashMap::new();
        for r_cfg in &cfg.routes {
            let route_key: Arc<str> = Arc::from(r_cfg.name.as_str());
            if let Some(rl_cfg) = &r_cfg.rate_limit {
                rate_limiters.insert(
                    Arc::clone(&route_key),
                    Arc::new(RouteRateLimiter::from_config(rl_cfg)),
                );
            }
            if let Some(auth_cfg) = &r_cfg.auth {
                auth_stores.insert(
                    Arc::clone(&route_key),
                    Arc::new(ApiKeyStore::from_config(auth_cfg)),
                );
            }
            let compiled_tx = CompiledTransforms::from_route(r_cfg);
            transforms.insert(route_key, Arc::new(compiled_tx));
        }

        Ok(Self {
            router,
            upstreams,
            rate_limiters,
            auth_stores,
            transforms,
            preserve_host: cfg.server.preserve_host,
            add_via: cfg.server.add_via,
            access_log: cfg.logging.access_log,
            log_query: cfg.logging.log_query,
            default_timeouts: cfg.defaults.timeouts.clone(),
            max_uri_bytes: cfg.server.max_uri_bytes,
            max_header_bytes: cfg.server.max_header_bytes,
            default_max_request_body_bytes: cfg.defaults.limits.max_request_body_bytes,
            trusted_proxies: cfg.server.trusted_proxies.clone(),
        })
    }

    /// Match an inbound request's host and normalized path against the routing table.
    #[must_use]
    pub fn match_route(&self, host: Option<&str>, normalized_path: &str) -> Option<&CompiledRoute> {
        self.router.match_request(host, normalized_path)
    }

    /// Look up an upstream [`Pool`] by name.
    #[must_use]
    pub fn pool(&self, name: &str) -> Option<&Arc<Pool>> {
        self.upstreams.get(name)
    }

    /// Iterate over all configured upstream [`Pool`]s.
    pub fn pools(&self) -> impl Iterator<Item = &Arc<Pool>> {
        self.upstreams.values()
    }

    /// Look up the [`RouteRateLimiter`] for a route by name, if configured.
    #[must_use]
    pub fn rate_limiter(&self, route_name: &str) -> Option<&Arc<RouteRateLimiter>> {
        self.rate_limiters.get(route_name)
    }

    /// Iterate over all active `(route_name, RouteRateLimiter)` pairs.
    pub fn rate_limiters_with_routes(
        &self,
    ) -> impl Iterator<Item = (&Arc<str>, &Arc<RouteRateLimiter>)> {
        self.rate_limiters.iter()
    }

    /// Look up the [`ApiKeyStore`] for a route by name, if configured.
    #[must_use]
    pub fn auth_store(&self, route_name: &str) -> Option<&Arc<ApiKeyStore>> {
        self.auth_stores.get(route_name)
    }

    /// Look up the [`CompiledTransforms`] for a route by name, if configured.
    #[must_use]
    pub fn transforms(&self, route_name: &str) -> Option<&Arc<CompiledTransforms>> {
        self.transforms.get(route_name)
    }
}

/// Build a [`SharedState`] initialized from `cfg`.
///
/// # Errors
///
/// Returns [`ClientError`] if constructing [`RuntimeState`] fails.
pub fn new_shared_state(cfg: &Config) -> Result<SharedState, ClientError> {
    let state = RuntimeState::from_config(cfg)?;
    Ok(Arc::new(ArcSwap::from_pointee(state)))
}

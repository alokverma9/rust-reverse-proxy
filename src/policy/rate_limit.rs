//! Keyed GCRA rate limiter with bounded key tracking and shared-bucket fallback.

use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use governor::Quota;
use governor::RateLimiter;
use governor::clock::{Clock, DefaultClock};
use governor::middleware::NoOpMiddleware;
use governor::state::keyed::DashMapStateStore;
use governor::state::{InMemoryState, NotKeyed};
use http::{HeaderMap, HeaderName};
use ipnet::IpNet;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config::model::RateLimitConfig;
use crate::observability::metrics::set_rate_limiter_tracked_keys;
use crate::policy::client_ip::{normalize_rate_limit_ip, resolve_client_ip};
use crate::upstream::SharedState;

/// Extracted key used to partition rate-limit buckets.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RateLimitKey {
    /// Client IP address (with IPv6 `/64` aggregation).
    Ip(IpAddr),
    /// Value of a configured request header.
    Header(String),
    /// Shared fallback bucket (used when header is missing or key table is full).
    Fallback,
}

/// Strategy for extracting a [`RateLimitKey`] from an inbound request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateLimitKeyExtractor {
    /// Use the trusted-proxy-resolved client IP (IPv6 aggregated to `/64`).
    ClientIp,
    /// Use the value of a specific request header.
    Header(HeaderName),
}

impl RateLimitKeyExtractor {
    /// Parse a validated config key string (`"client_ip"` or `"header:<Name>"`).
    ///
    /// Falls back to [`Self::ClientIp`] if the header name is invalid (validation
    /// rejects invalid configs before runtime).
    #[must_use]
    pub fn from_config_key(raw: &str) -> Self {
        if let Some(name) = raw.strip_prefix("header:")
            && let Ok(header_name) = HeaderName::from_bytes(name.as_bytes())
        {
            return Self::Header(header_name);
        }
        Self::ClientIp
    }

    /// Extract the rate-limit key from the request's peer IP and headers.
    #[must_use]
    pub fn extract(
        &self,
        peer_ip: IpAddr,
        headers: &HeaderMap,
        trusted_proxies: &[IpNet],
    ) -> RateLimitKey {
        match self {
            Self::ClientIp => {
                let ip = resolve_client_ip(peer_ip, headers, trusted_proxies);
                RateLimitKey::Ip(normalize_rate_limit_ip(ip))
            }
            Self::Header(name) => headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map_or(RateLimitKey::Fallback, |v| {
                    RateLimitKey::Header(v.to_owned())
                }),
        }
    }
}

/// Returned when a request exceeds the route's rate limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitExceeded {
    /// Whole seconds to advertise in the `Retry-After` response header (at least 1).
    pub retry_after_secs: u64,
}

type KeyedLimiter<C> = RateLimiter<
    RateLimitKey,
    DashMapStateStore<RateLimitKey>,
    C,
    NoOpMiddleware<<C as Clock>::Instant>,
>;
type FallbackLimiter<C> =
    RateLimiter<NotKeyed, InMemoryState, C, NoOpMiddleware<<C as Clock>::Instant>>;

/// Per-route GCRA rate limiter with bounded tracked keys and a shared fallback bucket.
pub struct RouteRateLimiter<C: Clock = DefaultClock> {
    keyed: Arc<KeyedLimiter<C>>,
    fallback: Arc<FallbackLimiter<C>>,
    clock: C,
    extractor: RateLimitKeyExtractor,
    max_tracked_keys: usize,
}

impl<C: Clock> fmt::Debug for RouteRateLimiter<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouteRateLimiter")
            .field("extractor", &self.extractor)
            .field("max_tracked_keys", &self.max_tracked_keys)
            .field("tracked_keys", &self.keyed.len())
            .finish_non_exhaustive()
    }
}

impl RouteRateLimiter<DefaultClock> {
    /// Construct a [`RouteRateLimiter`] from validated route config using the system clock.
    #[must_use]
    pub fn from_config(cfg: &RateLimitConfig) -> Self {
        Self::with_clock(cfg, DefaultClock::default())
    }
}

impl<C: Clock + Clone> RouteRateLimiter<C> {
    /// Construct a [`RouteRateLimiter`] with an explicit `governor` clock (for tests).
    #[must_use]
    pub fn with_clock(cfg: &RateLimitConfig, clock: C) -> Self {
        let rps = NonZeroU32::new(cfg.requests_per_second.max(1)).unwrap_or(NonZeroU32::MIN);
        let burst = NonZeroU32::new(cfg.effective_burst().max(1)).unwrap_or(NonZeroU32::MIN);
        let quota = Quota::per_second(rps).allow_burst(burst);

        let keyed = Arc::new(RateLimiter::dashmap_with_clock(quota, clock.clone()));
        let fallback = Arc::new(RateLimiter::direct_with_clock(quota, clock.clone()));

        Self {
            keyed,
            fallback,
            clock,
            extractor: RateLimitKeyExtractor::from_config_key(&cfg.key),
            max_tracked_keys: cfg.max_tracked_keys as usize,
        }
    }

    /// Check whether a request is permitted under the rate limit.
    ///
    /// When the tracked-key table reaches `max_tracked_keys`, new keys fall back
    /// to a shared bucket so memory remains strictly bounded.
    ///
    /// # Errors
    ///
    /// Returns [`RateLimitExceeded`] with a `Retry-After` delay in seconds if
    /// the bucket is exhausted.
    pub fn check(
        &self,
        peer_ip: IpAddr,
        headers: &HeaderMap,
        trusted_proxies: &[IpNet],
    ) -> Result<(), RateLimitExceeded> {
        let key = self.extractor.extract(peer_ip, headers, trusted_proxies);

        if self.keyed.len() >= self.max_tracked_keys {
            return self.fallback.check().map_err(|not_until| {
                let wait = not_until.wait_time_from(self.clock.now());
                RateLimitExceeded {
                    retry_after_secs: ceil_secs(wait),
                }
            });
        }

        self.keyed.check_key(&key).map_err(|not_until| {
            let wait = not_until.wait_time_from(self.clock.now());
            RateLimitExceeded {
                retry_after_secs: ceil_secs(wait),
            }
        })
    }

    /// Reclaim idle entries from the keyed state store and shrink excess capacity.
    pub fn gc_tick(&self) {
        self.keyed.retain_recent();
        self.keyed.shrink_to_fit();
    }

    /// Current number of tracked keys in the keyed state store.
    #[must_use]
    pub fn tracked_keys(&self) -> usize {
        self.keyed.len()
    }

    /// Configured maximum number of tracked keys before shared-bucket fallback.
    #[must_use]
    pub const fn max_tracked_keys(&self) -> usize {
        self.max_tracked_keys
    }
}

const fn ceil_secs(d: Duration) -> u64 {
    let secs = d.as_secs() + if d.subsec_nanos() > 0 { 1 } else { 0 };
    if secs == 0 { 1 } else { secs }
}

/// Default interval between periodic rate-limiter key-store GC sweeps.
pub const DEFAULT_RATE_LIMIT_GC_INTERVAL: Duration = Duration::from_secs(60);

/// Spawn a background task that periodically runs [`RouteRateLimiter::gc_tick`]
/// on all active routes in `state` until `cancel` is triggered.
pub fn spawn_rate_limit_gc(
    state: SharedState,
    tracker: &TaskTracker,
    cancel: &CancellationToken,
    interval: Duration,
) {
    let cancel = cancel.clone();
    tracker.spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                _ = ticker.tick() => {
                    let snapshot = state.load();
                    for (route, rl) in snapshot.rate_limiters_with_routes() {
                        rl.gc_tick();
                        set_rate_limiter_tracked_keys(route, rl.tracked_keys());
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use governor::clock::FakeRelativeClock;
    use http::HeaderValue;

    use super::*;

    fn cfg(rps: u32, burst: u32, key: &str, max_tracked_keys: u32) -> RateLimitConfig {
        RateLimitConfig {
            requests_per_second: rps,
            burst: Some(burst),
            key: key.to_owned(),
            max_tracked_keys,
        }
    }

    #[test]
    fn enforces_burst_and_recovers_after_tick() {
        let clock = FakeRelativeClock::default();
        let limiter = RouteRateLimiter::with_clock(&cfg(2, 3, "client_ip", 1000), clock.clone());
        let headers = HeaderMap::new();
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));

        assert!(limiter.check(peer, &headers, &[]).is_ok());
        assert!(limiter.check(peer, &headers, &[]).is_ok());
        assert!(limiter.check(peer, &headers, &[]).is_ok());

        let err = limiter.check(peer, &headers, &[]).unwrap_err();
        assert!(err.retry_after_secs >= 1);

        // Advance 500ms -> 1 token replenished at 2 rps.
        clock.advance(Duration::from_millis(500));
        assert!(limiter.check(peer, &headers, &[]).is_ok());
    }

    #[test]
    fn ipv6_64_aggregation_shares_bucket() {
        let clock = FakeRelativeClock::default();
        let limiter = RouteRateLimiter::with_clock(&cfg(1, 2, "client_ip", 1000), clock);
        let headers = HeaderMap::new();
        let ip1: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let ip2: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let other_subnet: IpAddr = "2001:db8:1:3::1".parse().unwrap();

        assert!(limiter.check(ip1, &headers, &[]).is_ok());
        assert!(limiter.check(ip2, &headers, &[]).is_ok());
        assert!(limiter.check(ip1, &headers, &[]).is_err());

        // Different /64 still has its own full burst.
        assert!(limiter.check(other_subnet, &headers, &[]).is_ok());
    }

    #[test]
    fn header_key_partitions_by_header_value() {
        let clock = FakeRelativeClock::default();
        let limiter = RouteRateLimiter::with_clock(&cfg(1, 1, "header:X-Tenant-Id", 1000), clock);
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));

        let mut h_a = HeaderMap::new();
        h_a.insert("x-tenant-id", HeaderValue::from_static("tenant-a"));
        let mut h_b = HeaderMap::new();
        h_b.insert("x-tenant-id", HeaderValue::from_static("tenant-b"));

        assert!(limiter.check(peer, &h_a, &[]).is_ok());
        assert!(limiter.check(peer, &h_a, &[]).is_err());
        assert!(limiter.check(peer, &h_b, &[]).is_ok());
    }

    #[test]
    fn key_churn_is_bounded_and_gc_reclaims_idle_entries() {
        let clock = FakeRelativeClock::default();
        let limiter = RouteRateLimiter::with_clock(&cfg(10, 10, "client_ip", 50), clock.clone());
        let headers = HeaderMap::new();

        for i in 0_u32..500 {
            let octets = i.to_be_bytes();
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, octets[2], octets[3]));
            let _ = limiter.check(ip, &headers, &[]);
        }

        assert!(limiter.tracked_keys() <= 50);

        // Advance past burst refill window so all keys become idle/stale, then GC.
        clock.advance(Duration::from_secs(60));
        limiter.gc_tick();
        assert_eq!(limiter.tracked_keys(), 0);
    }
}

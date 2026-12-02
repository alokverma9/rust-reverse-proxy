//! Strongly typed TOML configuration model for Ferrogate.
//!
//! Every struct uses `#[serde(deny_unknown_fields)]` so typos and unknown keys
//! are caught at parse time rather than silently ignored.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// Top-level Ferrogate configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Data-plane HTTP listener and connection settings.
    pub server: ServerConfig,
    /// Optional TLS termination settings.
    pub tls: Option<TlsConfig>,
    /// Admin-plane HTTP listener and authentication settings.
    pub admin: AdminConfig,
    /// Structured logging settings.
    pub logging: LoggingConfig,
    /// Inherited default timeouts and request limits.
    pub defaults: DefaultsConfig,
    /// Upstream backend pools.
    pub upstreams: Vec<UpstreamConfig>,
    /// Routing rules mapping requests to upstreams.
    pub routes: Vec<RouteConfig>,
}

/// `[server]` data-plane listener configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ServerConfig {
    /// Plain HTTP data-plane listen address.
    pub listen: SocketAddr,
    /// Maximum concurrent data-plane connections.
    pub max_connections: u32,
    /// Maximum time to read request headers (Slowloris defense).
    #[serde(with = "humantime_serde")]
    pub header_read_timeout: Duration,
    /// Idle keep-alive timeout on client connections.
    #[serde(with = "humantime_serde")]
    pub keep_alive_timeout: Duration,
    /// Maximum total request header bytes before returning `431`.
    pub max_header_bytes: usize,
    /// Maximum request URI bytes before returning `414`.
    pub max_uri_bytes: usize,
    /// Peer CIDRs trusted to supply `X-Forwarded-*` headers.
    pub trusted_proxies: Vec<IpNet>,
    /// Forward the client `Host` header instead of the backend authority.
    pub preserve_host: bool,
    /// Add `Via: 1.1 ferrogate` to proxied requests/responses.
    pub add_via: bool,
    /// Graceful shutdown drain deadline.
    #[serde(with = "humantime_serde")]
    pub drain_timeout: Duration,
    /// HTTP/2 connection limits.
    pub http2: Http2Config,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080),
            max_connections: 10_000,
            header_read_timeout: Duration::from_secs(10),
            keep_alive_timeout: Duration::from_secs(60),
            max_header_bytes: 16_384,
            max_uri_bytes: 8_192,
            trusted_proxies: Vec::new(),
            preserve_host: false,
            add_via: false,
            drain_timeout: Duration::from_secs(30),
            http2: Http2Config::default(),
        }
    }
}

/// `[server.http2]` HTTP/2 protocol limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Http2Config {
    /// Maximum concurrent streams per HTTP/2 connection.
    pub max_concurrent_streams: u32,
    /// Maximum header list size in bytes.
    pub max_header_list_size: usize,
}

impl Default for Http2Config {
    fn default() -> Self {
        Self {
            max_concurrent_streams: 128,
            max_header_list_size: 16_384,
        }
    }
}

/// Minimum supported TLS protocol version.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum TlsMinVersion {
    /// TLS 1.2
    #[default]
    #[serde(rename = "1.2")]
    V1_2,
    /// TLS 1.3
    #[serde(rename = "1.3")]
    V1_3,
}

/// `[tls]` inbound HTTPS listener configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// HTTPS data-plane listen address.
    #[serde(default = "default_tls_listen")]
    pub listen: SocketAddr,
    /// Path to PEM certificate chain.
    pub cert_file: PathBuf,
    /// Path to PEM private key.
    pub key_file: PathBuf,
    /// Minimum TLS protocol version.
    #[serde(default)]
    pub min_version: TlsMinVersion,
    /// TLS handshake timeout.
    #[serde(default = "default_tls_handshake_timeout", with = "humantime_serde")]
    pub handshake_timeout: Duration,
    /// Reload certificates on `SIGHUP`.
    #[serde(default = "default_true")]
    pub reload_on_sighup: bool,
}

fn default_tls_listen() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8443)
}

fn default_tls_handshake_timeout() -> Duration {
    Duration::from_secs(10)
}

const fn default_true() -> bool {
    true
}

/// `[admin]` admin-plane configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AdminConfig {
    /// Admin HTTP listen address (defaults to loopback).
    pub listen: SocketAddr,
    /// Name of environment variable containing the admin bearer token.
    pub auth_token_env: Option<String>,
    /// Path to file containing the admin bearer token.
    pub auth_token_file: Option<PathBuf>,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9090),
            auth_token_env: None,
            auth_token_file: None,
        }
    }
}

/// Log output format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum LogFormat {
    /// Structured JSON lines.
    #[default]
    Json,
    /// Human-readable pretty output for local development.
    Pretty,
}

/// `[logging]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LoggingConfig {
    /// Output format (`json` or `pretty`).
    pub format: LogFormat,
    /// `tracing_subscriber::EnvFilter` directive string.
    pub level: String,
    /// Emit one structured access log event per request.
    pub access_log: bool,
    /// Include query strings in access logs (off by default to avoid secret leakage).
    pub log_query: bool,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            format: LogFormat::Json,
            level: "info".to_owned(),
            access_log: true,
            log_query: false,
        }
    }
}

/// `[defaults]` inherited configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DefaultsConfig {
    /// Default request/upstream timeouts.
    pub timeouts: TimeoutDefaults,
    /// Default request size limits.
    pub limits: LimitsDefaults,
}

/// `[defaults.timeouts]` default timeout values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TimeoutDefaults {
    /// TCP/TLS connect timeout.
    #[serde(with = "humantime_serde")]
    pub connect: Duration,
    /// Time to wait for upstream response headers.
    #[serde(with = "humantime_serde")]
    pub response_header: Duration,
    /// Maximum idle time between body frames.
    #[serde(with = "humantime_serde")]
    pub idle: Duration,
    /// Optional overall request deadline.
    #[serde(with = "humantime_serde")]
    pub total: Option<Duration>,
}

impl Default for TimeoutDefaults {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(3),
            response_header: Duration::from_secs(30),
            idle: Duration::from_secs(60),
            total: None,
        }
    }
}

/// `[defaults.limits]` default size limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsDefaults {
    /// Maximum request body size in bytes (10 MiB by default).
    pub max_request_body_bytes: u64,
}

impl Default for LimitsDefaults {
    fn default() -> Self {
        Self {
            max_request_body_bytes: 10 * 1024 * 1024,
        }
    }
}

/// Optional per-upstream or per-route timeout overrides.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TimeoutOverrides {
    /// Override connect timeout.
    #[serde(with = "humantime_serde")]
    pub connect: Option<Duration>,
    /// Override response-header timeout.
    #[serde(with = "humantime_serde")]
    pub response_header: Option<Duration>,
    /// Override idle body-frame timeout.
    #[serde(with = "humantime_serde")]
    pub idle: Option<Duration>,
    /// Override total request timeout.
    #[serde(with = "humantime_serde")]
    pub total: Option<Duration>,
}

/// Load-balancing algorithm for an upstream pool.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum LbAlgorithm {
    /// Cycle through eligible backends in order.
    #[default]
    RoundRobin,
    /// Pick the eligible backend with the fewest active requests.
    LeastConnections,
    /// Smooth weighted round-robin based on backend weights.
    WeightedRoundRobin,
}

/// `[[upstreams]]` backend pool configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    /// Unique upstream name (`^[a-z0-9][a-z0-9_-]{0,62}$`).
    pub name: String,
    /// Load-balancing algorithm.
    #[serde(default)]
    pub algorithm: LbAlgorithm,
    /// Backend servers belonging to this pool.
    pub backends: Vec<BackendConfig>,
    /// Per-upstream timeout overrides.
    #[serde(default)]
    pub timeouts: TimeoutOverrides,
    /// Connection pool settings.
    #[serde(default)]
    pub pool: PoolConfig,
    /// Optional upstream HTTPS client settings.
    pub tls: Option<UpstreamTlsConfig>,
    /// Active health check settings.
    #[serde(default)]
    pub health_check: HealthCheckConfig,
    /// Per-backend circuit breaker settings.
    #[serde(default)]
    pub circuit_breaker: CircuitBreakerConfig,
    /// Idempotent retry policy.
    #[serde(default)]
    pub retry: RetryConfig,
}

/// Single backend server within an upstream pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendConfig {
    /// Backend base URL (`http://host:port` or `https://host:port`).
    pub url: String,
    /// Optional weight for `weighted_round_robin` (`1..=1000`).
    pub weight: Option<u32>,
}

impl BackendConfig {
    /// Returns the configured weight or `1` if unset.
    #[must_use]
    pub fn effective_weight(&self) -> u32 {
        self.weight.unwrap_or(1)
    }
}

/// `[upstreams.pool]` upstream connection pool settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PoolConfig {
    /// Maximum idle connections kept per backend host.
    pub idle_per_host: u32,
    /// Maximum idle duration before closing a pooled connection.
    #[serde(with = "humantime_serde")]
    pub idle_timeout: Duration,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            idle_per_host: 32,
            idle_timeout: Duration::from_secs(90),
        }
    }
}

/// `[upstreams.tls]` upstream HTTPS verification settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct UpstreamTlsConfig {
    /// Optional extra CA bundle path for verifying backend certificates.
    pub ca_file: Option<PathBuf>,
    /// Optional SNI / certificate verification hostname override.
    pub server_name: Option<String>,
}

/// `[upstreams.health_check]` active health-check configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HealthCheckConfig {
    /// Probe request path.
    pub path: String,
    /// Probe interval (jittered ±20 % at runtime).
    #[serde(with = "humantime_serde")]
    pub interval: Duration,
    /// Per-probe timeout (must be less than `interval`).
    #[serde(with = "humantime_serde")]
    pub timeout: Duration,
    /// Consecutive successes required to mark a backend healthy.
    pub rise: u8,
    /// Consecutive failures required to mark a backend unhealthy.
    pub fall: u8,
    /// Expected HTTP status codes (e.g. `"200"`, `"200-299"`, or `"200,204"`).
    pub expected_status: String,
    /// Treat `Unknown` backends as eligible before the first probe completes.
    pub start_healthy: bool,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            path: "/healthz".to_owned(),
            interval: Duration::from_secs(5),
            timeout: Duration::from_secs(2),
            rise: 2,
            fall: 3,
            expected_status: "200-299".to_owned(),
            start_healthy: true,
        }
    }
}

/// `[upstreams.circuit_breaker]` circuit breaker configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CircuitBreakerConfig {
    /// Consecutive failures before tripping open.
    pub failure_threshold: u32,
    /// Duration the breaker stays open before transitioning to half-open.
    #[serde(with = "humantime_serde")]
    pub open_duration: Duration,
    /// Consecutive half-open successes required to close the breaker.
    pub success_threshold: u32,
    /// Maximum concurrent probes allowed while half-open.
    pub half_open_max_probes: u32,
    /// Upstream HTTP status codes counted as breaker failures.
    pub failure_statuses: Vec<u16>,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            open_duration: Duration::from_secs(30),
            success_threshold: 2,
            half_open_max_probes: 1,
            failure_statuses: vec![502, 503, 504],
        }
    }
}

/// `[upstreams.retry]` retry configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RetryConfig {
    /// Total attempts including the initial request (`1..=3`).
    pub max_attempts: u8,
    /// HTTP methods eligible for pre-response retry.
    pub methods: Vec<String>,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_attempts: 2,
            methods: vec!["GET".to_owned(), "HEAD".to_owned(), "OPTIONS".to_owned()],
        }
    }
}

/// `[[routes]]` routing rule configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    /// Unique route name (`^[a-z0-9][a-z0-9_-]{0,62}$`).
    pub name: String,
    /// Optional host match (exact or leading `*.` wildcard).
    pub host: Option<String>,
    /// Segment-boundary path prefix (defaults to `"/"`).
    #[serde(default = "default_path_prefix")]
    pub path_prefix: String,
    /// Target upstream pool name.
    pub upstream: String,
    /// Optional prefix to strip before forwarding.
    pub strip_prefix: Option<String>,
    /// Optional prefix to prepend after stripping.
    pub rewrite_prefix: Option<String>,
    /// Optional per-route request body size limit override.
    pub max_request_body_bytes: Option<u64>,
    /// Per-route timeout overrides.
    #[serde(default)]
    pub timeouts: TimeoutOverrides,
    /// Optional per-route rate limiter.
    pub rate_limit: Option<RateLimitConfig>,
    /// Optional per-route authentication.
    pub auth: Option<AuthConfig>,
    /// Optional header transformations.
    #[serde(default)]
    pub transform: TransformConfig,
}

fn default_path_prefix() -> String {
    "/".to_owned()
}

/// `[routes.rate_limit]` GCRA rate-limiting configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    /// Sustained requests per second per key.
    pub requests_per_second: u32,
    /// Burst capacity (defaults to `requests_per_second`).
    pub burst: Option<u32>,
    /// Key extraction strategy (`"client_ip"` or `"header:<Name>"`).
    #[serde(default = "default_rate_limit_key")]
    pub key: String,
    /// Maximum tracked keys before falling back to a shared bucket.
    #[serde(default = "default_max_tracked_keys")]
    pub max_tracked_keys: u32,
}

impl RateLimitConfig {
    /// Returns the configured burst or falls back to `requests_per_second`.
    #[must_use]
    pub fn effective_burst(&self) -> u32 {
        self.burst.unwrap_or(self.requests_per_second)
    }
}

fn default_rate_limit_key() -> String {
    "client_ip".to_owned()
}

const fn default_max_tracked_keys() -> u32 {
    100_000
}

/// Authentication mechanism for a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AuthType {
    /// Static API key validated via SHA-256 digest.
    ApiKey,
}

/// `[routes.auth]` route authentication configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    /// Authentication mechanism (`api_key`).
    #[serde(rename = "type")]
    pub kind: AuthType,
    /// Header carrying the credential (defaults to `"X-Api-Key"`).
    #[serde(default = "default_auth_header")]
    pub header: String,
    /// Authorized API keys.
    pub keys: Vec<ApiKeyEntry>,
}

fn default_auth_header() -> String {
    "X-Api-Key".to_owned()
}

/// Single API key entry in `[routes.auth]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKeyEntry {
    /// Human-readable label for logs and metrics (never the secret key).
    pub name: String,
    /// Lowercase 64-character hex SHA-256 digest of the raw key.
    pub sha256: String,
}

/// `[routes.transform]` request/response header transformations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TransformConfig {
    /// Request header mutations.
    pub request_headers: RequestHeaderTransform,
    /// Response header mutations.
    pub response_headers: ResponseHeaderTransform,
}

/// `[routes.transform.request_headers]` rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RequestHeaderTransform {
    /// Headers to set (overwriting existing values).
    pub set: BTreeMap<String, String>,
    /// Headers to append.
    pub add: BTreeMap<String, String>,
    /// Header names to remove.
    pub remove: Vec<String>,
}

/// `[routes.transform.response_headers]` rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ResponseHeaderTransform {
    /// Headers to set (overwriting existing values).
    pub set: BTreeMap<String, String>,
    /// Header names to remove.
    pub remove: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_matches_documented_defaults() {
        let cfg = Config::default();
        assert_eq!(cfg.server.listen.to_string(), "0.0.0.0:8080");
        assert_eq!(cfg.server.max_connections, 10_000);
        assert_eq!(cfg.server.header_read_timeout, Duration::from_secs(10));
        assert_eq!(cfg.server.keep_alive_timeout, Duration::from_secs(60));
        assert_eq!(cfg.server.max_header_bytes, 16_384);
        assert_eq!(cfg.server.max_uri_bytes, 8_192);
        assert_eq!(cfg.server.trusted_proxies, [] as [IpNet; 0]);
        assert!(!cfg.server.preserve_host);
        assert!(!cfg.server.add_via);
        assert_eq!(cfg.server.drain_timeout, Duration::from_secs(30));
        assert_eq!(cfg.server.http2.max_concurrent_streams, 128);
        assert_eq!(cfg.server.http2.max_header_list_size, 16_384);

        assert!(cfg.tls.is_none());
        assert_eq!(cfg.admin.listen.to_string(), "127.0.0.1:9090");
        assert_eq!(cfg.logging.format, LogFormat::Json);
        assert_eq!(cfg.logging.level, "info");
        assert!(cfg.logging.access_log);
        assert!(!cfg.logging.log_query);

        assert_eq!(cfg.defaults.timeouts.connect, Duration::from_secs(3));
        assert_eq!(
            cfg.defaults.timeouts.response_header,
            Duration::from_secs(30)
        );
        assert_eq!(cfg.defaults.timeouts.idle, Duration::from_secs(60));
        assert!(cfg.defaults.timeouts.total.is_none());
        assert_eq!(cfg.defaults.limits.max_request_body_bytes, 10 * 1024 * 1024);
    }
}

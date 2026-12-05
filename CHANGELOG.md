# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2026-12-06

### Added

- Inbound TLS termination with `rustls` (`ring` crypto provider), ALPN-negotiated HTTP/2 and HTTP/1.1, minimum protocol version enforcement (`1.2`/`1.3`), handshake timeouts, and hot certificate reload on `SIGHUP`.
- Verified HTTPS upstream connections via `hyper-rustls` with `webpki-roots`, optional custom CA bundles, and optional SNI/hostname overrides.
- Admin HTTP plane (`axum`) on loopback by default with constant-time bearer-token auth, `/healthz`, `/readyz` (draining + degraded-upstream status), `/metrics` (Prometheus text exposition), `/admin/v1/version`, `/admin/v1/config` (redacted), `/admin/v1/upstreams`, and `POST /admin/v1/config/reload`.
- Bounded-cardinality Prometheus metrics across the proxy pipeline, structured JSON access logs with control-character escaping, and Prometheus/Grafana deployment assets.
- Signal handling (`SIGTERM`, `SIGINT`, `SIGHUP`) with immediate exit on a second termination signal during drain.
- Graceful connection draining via `hyper-util` `GracefulShutdown`, `/readyz` `503` readiness flipping, listener closure during drain, `drain_timeout` enforcement, and forced-close accounting.
- Zero-downtime atomic config reload pipeline (`POST /admin/v1/config/reload` and `SIGHUP`) preserving per-backend health, circuit-breaker, and in-flight state across reloads and reconciling active health-checker tasks.
- Operations guide (`docs/operations.md`) covering signals, draining, hot reload, Kubernetes `preStop` / `terminationGracePeriodSeconds` guidance, and a `systemd` unit example.

## [0.2.0] - 2026-12-05

### Added

- Configurable connect, response-header, and idle timeouts, request size/URI/header limits (`413`/`414`/`431`), and idempotent pre-response retries.
- Active HTTP health checks with `rise`/`fall` thresholds, jittered probing, bounded probe concurrency, and automatic failover (`503` + `Retry-After`).
- Per-backend circuit breakers (`Closed`/`Open`/`HalfOpen`) with RAII `BreakerPermit` drop-as-failure protection.
- Gateway policies (`auth` → `rate_limit` → `transform`):
  - Constant-time SHA-256 API-key authentication (`401`).
  - Keyed GCRA rate limiting (`client_ip` with `trusted_proxies` right-to-left XFF resolution and IPv6 `/64` aggregation, or `header:<Name>`), bounded `max_tracked_keys` with periodic GC and shared-bucket fallback (`429` + `Retry-After`).
  - Request/response header `set`/`add`/`remove` transforms and `strip_prefix`/`rewrite_prefix` path rewriting.

## [0.1.0] - 2026-12-03

### Added

- Initial repository skeleton, toolchain pin, lint configuration, and documentation.
- Strict TOML configuration loader, semantic validation (`V-01`..`V-30`), secret redaction, and CLI (`run`, `check`, `print-config`, `version`).
- Core HTTP/1.1 reverse proxy with bounded connection acceptance, request IDs, hop-by-hop header sanitization, pooled upstream forwarding, streaming body observation, and structured JSON error responses.
- Path normalization, host/longest-prefix routing, atomic `ArcSwap` runtime state, and round-robin, least-connections, and smooth weighted round-robin load balancing.

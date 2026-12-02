# PRD — Ferrogate (Rust Reverse Proxy & API Gateway)

> **Visibility:** PRIVATE spec (lives in `.agent/`). **Audience:** coding agents + maintainer.
> **Feeds public docs:** `README.md` (Overview, Features), `docs/architecture.md`.
> **Working name:** `ferrogate` (placeholder — do a global rename if you pick another; check crates.io availability first).

---

## 1. Summary

Ferrogate is a lightweight, production-oriented **reverse proxy and API gateway** written in Rust. It sits in front of one or more backend services and provides:

- **Load balancing** (round-robin, least-connections)
- **Reverse-proxy duties** (single entry point, TLS termination, timeouts, limits)
- **API-gateway policies** (routing, rate limiting, API-key auth, request/response transformation)
- **Resilience** (health checks, failover, circuit breaker, graceful shutdown)
- **Observability** (Prometheus metrics, structured logs)

Conceptually similar to Nginx / Traefik / Envoy, but deliberately small, readable, and fully tested.

## 2. Problem & motivation

| Problem | How Ferrogate addresses it |
|---|---|
| A single backend is a single point of failure and a scaling ceiling | Distribute traffic across healthy instances; fail over automatically |
| Clients should not know about internal topology or terminate TLS per service | One public entry point, TLS terminated at the edge, internal routing by host/path |
| Misbehaving or overloaded backends cascade failures | Timeouts, circuit breaker, rate limiting protect backends and the proxy itself |
| Operators cannot fix what they cannot see | Prometheus metrics, structured JSON logs, health/readiness endpoints |
| Deployments drop in-flight requests | Graceful shutdown with connection draining; zero-downtime config reload |

**Portfolio goal (secondary but real):** demonstrate async Rust, concurrency, networking, error handling, performance work, security thinking, and production-oriented system design in a repository a reviewer can understand in minutes.

## 3. Users & personas

| ID | Persona | Needs |
|---|---|---|
| P1 | Platform engineer | Simple TOML config, safe defaults, one binary / one container |
| P2 | SRE / operator | Metrics, health endpoints, graceful behavior under failure, hot reload |
| P3 | Reviewer (recruiter / hiring engineer) | Clear README, `docker compose up` demo in < 5 min, readable code, green CI, honest benchmarks |
| P4 | Contributor | Clear architecture docs, fast tests, conventional commits |

## 4. Concept map (from the reference diagram)

| Concept | Role in Ferrogate | Requirements | Phases |
|---|---|---|---|
| **Load Balancer** — distribute traffic across healthy instances | Upstream pools + strategies + health | FR-02, FR-03, FR-04, FR-08, FR-09 | 3, 5, 6 |
| **Reverse Proxy** — single entry point, TLS, security, caching | Listener, TLS termination, limits, timeouts, forwarding | FR-01, FR-06, FR-10, FR-11 | 2, 4, 8, 10 |
| **API Gateway** — manage, route, transform API requests | Routing, auth, rate limiting, header/path transforms | FR-05, FR-07, FR-18, FR-19 | 3, 7 |

> Response **caching** appears in the reverse-proxy concept but is a *Could* (stretch S1), not v1.

## 5. Functional requirements

Priority: **M** = Must (v1.0 blocked without it), **S** = Should (target for v1.0), **C** = Could (stretch / post-v1).

| ID | Requirement | Pri | Phase | Acceptance criteria (testable) |
|---|---|---|---|---|
| FR-01 | Forward HTTP/1.1 requests to backends, **streaming** bodies (no full buffering), preserving method, path, query, body | M | 2 | Integration test: 100 MiB streamed upload/download completes with bounded RSS; headers/body byte-identical except documented rewrites |
| FR-02 | Multiple backends per upstream pool | M | 3 | Traffic observed on all configured backends |
| FR-03 | Round-robin strategy | M | 3 | Over N·k requests each healthy backend receives exactly k (±0 in single-thread test, ±1 under concurrency) |
| FR-04 | Least-connections strategy (counts in-flight **until response body completes**) | M | 3 | With one slow backend, ≥ 80 % of new requests go to the fast ones |
| FR-05 | Route by `Host` and longest `path_prefix` (segment-boundary aware) | M | 3 | `/api` matches `/api`, `/api/x`; not `/apix`. Property test |
| FR-06 | Timeouts: connect, response-header, idle-body, total (optional) | M | 4 | Slow backend → `504`; refused → `502`; no leaked tasks/connections |
| FR-07 | Per-route rate limiting (keyed by client IP or header), `429` + `Retry-After` | M | 7 | Burst honored; sustained rate bounded; memory bounded under key churn |
| FR-08 | Active health checks (rise/fall thresholds) + automatic failover | M | 5 | Kill a backend → traffic shifts ≤ `fall × interval` + 1 s; recovery restores it |
| FR-09 | Per-backend circuit breaker (closed → open → half-open) | M | 6 | State transitions exactly per spec, driven by paused-time tests |
| FR-10 | TLS termination with **rustls**; TLS 1.2/1.3 (1.3-only configurable); ALPN `h2`/`http/1.1` | M | 8 | `openssl s_client` / test client negotiates; weak protocols refused |
| FR-11 | Graceful shutdown: stop accepting, drain in-flight up to deadline, exit 0 | M | 10 | In-flight 5 s request completes after SIGTERM; new connections refused; exit code 0 |
| FR-12 | Prometheus metrics endpoint (bounded label cardinality) | M | 9 | `/metrics` parses with `promtool check metrics`; documented metric set present |
| FR-13 | Structured JSON logging + access log + request IDs | M | 9 | Every request has one access-log line with `request_id`; no secrets in logs |
| FR-14 | TOML config with strict validation and `ferrogate check` command | M | 1 | Unknown keys/invalid values rejected with file/line/column + hint |
| FR-15 | Admin plane (axum): `/healthz`, `/readyz`, `/metrics`, backend status | M | 9 | See `API_SPEC.md` |
| FR-16 | Zero-downtime config reload (SIGHUP + admin endpoint); invalid config keeps old one | S | 10 | In-flight requests unaffected; health state preserved for unchanged backends |
| FR-17 | Retries for idempotent methods on pre-response connection failures | S | 4 | Never retries after any response byte; never retries non-idempotent |
| FR-18 | API-key auth per route (hashed keys, constant-time compare) | S | 7 | Missing/invalid → `401`; valid passes; key never logged |
| FR-19 | Header add/remove/set and path prefix strip/rewrite | S | 7 | Table-driven tests |
| FR-20 | HTTPS upstreams (rustls client, verify certs) | S | 8 | Self-signed CA test passes; unknown CA fails |
| FR-21 | Weighted round-robin (smooth WRR) | C | 3+ | Distribution matches weights |
| FR-22 | WebSocket / `Upgrade` proxying | C | S2 | Echo test through proxy |
| FR-23 | In-memory response cache (GET, TTL, `Cache-Control` aware) | C | S1 | Hit/miss metrics; correctness tests |
| FR-24 | JWT validation | C | S3 | JWKS-based, algorithm allow-list |
| FR-25 | TLS certificate hot reload | C | 8+ | New cert served without restart |

## 6. Non-functional requirements

| ID | Category | Requirement |
|---|---|---|
| NFR-01 | Performance | Targets are **hypotheses to be measured in Phase 12**: p99 added latency ≤ 2 ms at 1k RPS vs direct-to-backend (local, loopback); ≥ 10k RPS on 4 vCPU to a trivial backend with 0 errors. **Publish measured numbers with hardware + method; never publish unmeasured claims.** |
| NFR-02 | Reliability | No `panic!`/`unwrap`/`expect` reachable from request path; a panic in one connection task never takes down the process; all queues/maps bounded |
| NFR-03 | Memory | Streaming everywhere; per-request memory bounded by header limits + buffer sizes, not body size |
| NFR-04 | Security | See `SECURITY.md`; `#![forbid(unsafe_code)]`; `cargo deny` + `cargo audit` clean at every phase gate |
| NFR-05 | Observability | Every failure mode has a metric **and** a log event (catalog in `CONTENT.md`) |
| NFR-06 | Operability | Single static-ish binary; container runs as non-root, read-only rootfs; config via file + env for secrets |
| NFR-07 | Portability | Linux x86_64 + aarch64 (primary); macOS for development |
| NFR-08 | Maintainability | Modules < ~400 lines; every pub item documented; `clippy -D warnings`; ADRs for non-obvious choices |
| NFR-09 | Testability | Time-dependent logic testable with paused Tokio time (no `sleep` in tests) |
| NFR-10 | Startup/shutdown | Cold start < 100 ms (excluding DNS); drain deadline configurable (default 30 s) |

## 7. Success criteria

**Functional:** every **Must** has passing automated tests mapped in `TESTING.md`.
**Quality gates (every phase):** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo nextest run`, `cargo deny check`, `cargo audit` all green.
**Demo:** `docker compose up` brings up proxy + 3 backends + Prometheus + Grafana; a documented 5-step script demonstrates LB, failover, breaker, rate limit.
**Portfolio:** README states only claims that are `VERIFIED` in the **Claims Ledger** in `TRACK.md`; benchmark page includes methodology; CI badge green; `git log` reads as a clean, conventional history.

## 8. Out of scope (v1.0)

- Acting as a **forward** proxy (`CONNECT` is explicitly rejected)
- Service discovery (Consul, Kubernetes, DNS SRV) — static config only
- HTTP/3 / QUIC
- WAF / content inspection, bot detection
- Distributed rate limiting (state is per-instance)
- A web UI / dashboard (Grafana dashboard JSON only)
- Persistent storage / database (stateless by design — ADR-0012)
- Multi-tenant config APIs; gRPC-specific features (gRPC over h2 should pass through, but is not a tested feature in v1)

## 9. Assumptions & constraints

- Solo maintainer; AI coding agents implement phases under human review.
- Public GitHub repo; history is read by reviewers (see `AGENTS.md` §7).
- Stack is fixed: Rust + Tokio + Hyper + Rustls + Axum + Prometheus (see `TECH_STACK.md`).

## 10. Risks & mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Scope creep (caching, WebSockets, JWT) | Never reaches v1.0 | Strict MoSCoW; stretch phases only after Phase 13 |
| HTTP smuggling / h2 abuse bugs | Security credibility | Rely on hyper's parsing; add regression + fuzz tests (Phase 11); keep `h2`/`hyper` current |
| Subtle async bugs (leaks, deadlocks, lost wakeups) | Flaky behavior | RAII guards, paused-time tests, no locks across `.await`, Phase 12 soak test |
| Agent drift across model switches | Inconsistent code/history | `AGENTS.md` conventions, `TRACK.md` handoff protocol, phase manifests |
| Over-claiming performance | Credibility loss | Claims Ledger + methodology page |
| Private files leak into public repo | Embarrassment / secrets | Local excludes + pre-commit guard + manifest check (AGENTS §7) |

## 11. Release plan

| Tag | After phase | Scope |
|---|---|---|
| `v0.1.0` | 3 | Config, forwarding, routing, RR + least-conn |
| `v0.2.0` | 7 | Timeouts, health, failover, breaker, rate limit, auth, transforms |
| `v0.3.0` | 10 | TLS, admin plane, metrics, graceful shutdown, hot reload |
| `v0.9.0` | 12 | Hardened + benchmarked |
| `v1.0.0` | 13 | Packaged (Docker, release binaries), docs complete |

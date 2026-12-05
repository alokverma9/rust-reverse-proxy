# DECISIONS — Architecture Decision Records (ADR log)

> **Visibility:** PRIVATE working log. When an ADR's phase ships, **promote** it to `docs/adr/NNNN-title.md` (public, neutral voice, same content minus agent chatter). Add an index `docs/adr/README.md` at Phase 13.
> **Process:** to change a decision or add a dependency → append a new ADR with `Status: Proposed`, mark the blocking task `[!]` in `TASKS.md`, and ask the maintainer. Never silently deviate. Superseded ADRs stay, marked `Superseded by ADR-xxxx`.

**Template**
```
## ADR-NNNN — Title
Status: Proposed | Accepted | Superseded by ADR-xxxx   · Date: YYYY-MM-DD · Phase: n
Context: why a decision is needed
Decision: what we do
Alternatives: considered options and why not
Consequences: trade-offs, follow-ups, how we'll know it was wrong
```

---

## ADR-0001 — Rust + Tokio as the implementation platform
Status: Accepted · 2026-12-03 · Phase 0
**Context:** The project goal is to demonstrate async systems programming and production design.
**Decision:** Rust (edition 2024, pinned stable toolchain) on the Tokio multi-thread runtime.
**Alternatives:** Go (simpler, less distinctive for this portfolio); async-std/smol (smaller ecosystem for this stack).
**Consequences:** Strong safety/perf story; steeper learning curve; ecosystem (hyper, rustls) is first-class.

## ADR-0002 — Data plane on raw hyper; axum only for the admin plane
Status: Accepted · Phase 2/9
**Context:** The proxy must stream bodies, control pooling/timeouts, and manipulate headers precisely.
**Decision:** Use `hyper` 1.x + `hyper-util` (server `auto` builder, legacy pooled client) for traffic; `axum` for the small admin API (health, metrics, status).
**Alternatives:** Everything in axum (hides connection-level control); pingora (different stack, not requested); `hyper` for both (admin routing/JSON would be verbose).
**Consequences:** More code in the data plane (intentional, showcases skill); two serving stacks share the Tokio runtime.

## ADR-0003 — rustls with the `ring` crypto provider
Status: Accepted · Phase 8
**Context:** rustls 0.23 needs a crypto provider; options are `aws-lc-rs` (default) and `ring`.
**Decision:** `ring`, configured **explicitly** via `builder_with_provider`.
**Alternatives:** `aws-lc-rs` (FIPS option, needs C/CMake toolchain, heavier builds); `native-tls`/OpenSSL (system dependency, not in stack).
**Consequences:** Simpler cross-compilation and CI; revisit if FIPS is ever required.

## ADR-0004 — `metrics` facade + `metrics-exporter-prometheus` (served via axum)
Status: Accepted · Phase 9
**Context:** Prometheus exposition is required; two idiomatic options exist.
**Decision:** Instrument with the `metrics` macros through typed helper functions; render text via `PrometheusBuilder::build_recorder()` handle in the axum `/metrics` handler (no second HTTP listener).
**Alternatives:** `prometheus` crate (explicit registry, more boilerplate, fine choice); OpenTelemetry metrics (heavier).
**Consequences:** Low-overhead lock-free recording; cardinality discipline enforced by our own helper API + test.

## ADR-0005 — TOML configuration, strict schema
Status: Accepted · Phase 1
**Decision:** TOML via `toml` + `serde` with `deny_unknown_fields`, size cap, spans for diagnostics. Secrets by indirection (`*_env`, `*_file`) only.
**Alternatives:** YAML (ecosystem churn, `serde_yaml` unmaintained, footguns); JSON (no comments); a custom DSL (scope).
**Consequences:** Readable config with good errors; no anchors/includes (acceptable).

## ADR-0006 — Shared state via `ArcSwap` snapshots + atomics; reload by SIGHUP/admin (no file watcher)
Status: Accepted · Phase 3/10
**Context:** Hot path must be lock-free; config must be reloadable without dropping requests.
**Decision:** `Arc<ArcSwap<RuntimeState>>`; per-request single `load_full()`; per-backend atomics for in-flight/health; reload builds and validates a full new state then swaps; unchanged backends reuse shared state.
**Alternatives:** `RwLock<State>` (contention, lock-across-await hazards); `notify` file watching (non-deterministic, extra dependency).
**Consequences:** Excellent read performance; reload is all-or-nothing; some config (listen addresses) requires restart.

## ADR-0007 — In-house circuit breaker
Status: Accepted · Phase 6
**Context:** Need per-backend breaker with injectable time and RAII permits.
**Decision:** Small purpose-built state machine (consecutive-failure trip, time-based open, bounded half-open probes, success threshold). Dropping a permit without an outcome counts as failure.
**Alternatives:** `tower` retry/limit layers (don't model half-open per backend), `failsafe` crate (extra dependency, less control over metrics/time).
**Consequences:** More code to test (mitigated by property tests); easy to explain in interviews. Failure-rate/rolling-window mode is a future option.

## ADR-0008 — `governor` (GCRA) for rate limiting with bounded keyed state
Status: Accepted · Phase 7
**Decision:** `governor` keyed limiter; IPv6 keyed by /64; periodic `retain_recent()`; `max_tracked_keys` cap with shared-bucket fallback.
**Alternatives:** Hand-rolled token bucket (more code, same maths); Redis-backed distributed limiter (out of scope).
**Consequences:** Per-instance limits only (documented). Behind N instances the effective limit is N×.

## ADR-0009 — Single package (lib + bin), not a workspace
Status: Accepted · Phase 0
**Decision:** One `ferrogate` package with `src/lib.rs` + `src/main.rs`, modules per concern; `fuzz/` is the only extra crate.
**Alternatives:** Workspace of 6–8 crates (more ceremony, slower reviewer comprehension).
**Consequences:** Faster builds/reviews; split later if a component becomes reusable.

## ADR-0010 — Error handling: `thiserror` in the library, `anyhow` only at the binary edge
Status: Accepted · Phase 0
**Decision:** Typed errors everywhere in `src/` except `main.rs`/`cli.rs`. Every variant maps to a status/outcome (ARCHITECTURE §7). `unwrap/expect/panic` denied by lints outside tests.
**Consequences:** Explicit failure handling visible to reviewers; slightly more boilerplate.

## ADR-0011 — Git workflow and public/private file split
Status: Accepted · Phase 0
**Context:** Public repo is reviewed by recruiters; AI agents need private control files.
**Decision:** Private files (`AGENTS.md`, `.agent/**`) excluded via `.git/info/exclude`; `.agent/` is a separate private repo. Branch per phase → PR → rebase-merge; Conventional Commits; atomic commits; explicit-path staging; local hooks + CI checks; per-phase **Commit manifest**.
**Alternatives:** Commit agent files publicly (valid, but exposes scratch state and noisy history); squash-merge everything (loses atomic history).
**Consequences:** Clean public history; discipline required (hooks help). Maintainer must be able to explain every line.

## ADR-0012 — Stateless; no database
Status: Accepted · Phase 0
**Decision:** All state is in-memory and derived from config + runtime observation. Rate limits are per-instance. `DATABASE_SCHEMA.md` documents config schema and in-memory model instead.
**Alternatives:** Redis/Postgres for shared limits/config (scope, ops burden).
**Consequences:** Trivial deployment; no cross-instance coordination (documented limitation).

## ADR-0013 — Retry policy: idempotent, body-less, pre-response only
Status: Accepted · Phase 4
**Decision:** Retry only `GET/HEAD/OPTIONS` (configurable) with no request body, only on connect/pre-response failures, ≤ 3 attempts, different backend each time.
**Alternatives:** Buffer bodies to retry POSTs (memory/DoS risk, semantic risk).
**Consequences:** Safe by default; no retry storms; some transient failures surface to clients.

## ADR-0014 — Health model: active probes + circuit breaker as the passive mechanism
Status: Accepted · Phase 5/6
**Decision:** Active HTTP probes with `rise`/`fall` thresholds decide *health*; the circuit breaker (request outcomes) is the *only* passive ejection mechanism. No third mechanism.
**Alternatives:** Separate passive-ejection logic (duplicates breaker semantics; confusing metrics).
**Consequences:** Clear mental model: "probe says healthy AND breaker allows → eligible".

## ADR-0015 — Fail closed when no backend is eligible
Status: Accepted · Phase 5
**Decision:** Return `503` with `Retry-After` and log once per transition; no "panic mode" routing to unhealthy backends by default.
**Alternatives:** Envoy-style panic threshold (stretch S8).
**Consequences:** Predictable behavior; operator can opt into panic mode later.

## ADR-0016 — Request IDs: UUIDv7, validated inbound
Status: Accepted · Phase 2
**Decision:** Generate UUIDv7 (time-ordered, good for log correlation); accept inbound `X-Request-Id` only if it matches `[A-Za-z0-9._-]{1,128}`.
**Consequences:** Safe against log/header injection; sortable IDs.

## ADR-0017 — Admin plane defaults: loopback, token-gated management routes
Status: Accepted · Phase 9
**Decision:** Bind `127.0.0.1:9090`; `/healthz`, `/readyz`, `/metrics` unauthenticated **on loopback**; `/admin/v1/*` always require a bearer token; non-loopback bind requires token for everything except `/healthz`.
**Consequences:** Safe default; documented scraping options for containers.

---

## Open verification items (resolve with evidence, then convert to ADRs)

| # | Question | Resolve in | Notes |
|---|---|---|---|
| V-1 | Exact `hyper` h2 builder knobs for reset-stream limits (names/availability in the pinned version) | P8/P11 | **Resolved (P11):** `hyper-util 0.1.21` `Http2Builder` exposes `max_pending_accept_reset_streams` (set to `20`), `max_local_error_reset_streams` (set to `256`), `keep_alive_interval`, and `keep_alive_timeout` |
| V-2 | Cargo `min-publish-age` syntax/behavior in Rust 1.100; adopt or not | P0/P11 | **Resolved (P11):** Cargo 1.100.0 stabilizes `registry.global-min-publish-age = "7 days"` — see ADR-0018 |
| V-3 | `metrics-exporter-prometheus` feature flags to drop its built-in HTTP listener | P9 | `default-features = false` and confirm render API |
| V-4 | glibc vs musl, allocator choice | P12 | Only with benchmark evidence |
| V-5 | `tower-http` 0.7 module/feature names used by admin plane | P9 | |
| V-6 | Project/crate name availability | P0 | crates.io + GitHub |

## Proposed (agent-added) decisions

## ADR-0018 — Supply-chain dependency cooldown (`min-publish-age`) and advisory policy
Status: Accepted · 2026-12-06 · Phase 11
**Context:** Rust 1.100.0 stabilizes Cargo's dependency cooldown setting (`registry.global-min-publish-age`) to prevent `cargo update` from resolving newly published, potentially compromised crate releases. Meanwhile `cargo audit` flags `RUSTSEC-2026-0542` (`humantime 2.4.0` unmaintained, pulled in by `humantime-serde 1.1.1`) with no upstream fix available.
**Decision:** Adopt a 7-day publish-age cooldown (`CARGO_REGISTRY_GLOBAL_MIN_PUBLISH_AGE="7 days"` / `registry.global-min-publish-age = "7 days"`) when running `cargo update` or evaluating Dependabot bumps, keep `Cargo.lock` committed with `--locked` in CI, and retain `humantime-serde 1.1.1` (monitoring for a maintained replacement) since `RUSTSEC-2026-0542` is an unmaintained notice rather than a security vulnerability.
**Alternatives:** Hand-rolling custom `humantime` deserializers immediately (unnecessary churn against `TECH_STACK.md`); omitting cooldown (exposes updates to zero-day crate hijacks).
**Consequences:** Routine dependency refreshes lag crates.io by 7 days unless explicitly overridden via `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow` for an urgent security patch.

## ADR-0019 — HTTP/1.1 `Content-Length` + `Transfer-Encoding` handling via `hyper`
Status: Accepted · 2026-12-06 · Phase 11
**Context:** `SECURITY.md` §7 (`T-SM-01`) originally specified returning `400` with 0 backend hits for `Content-Length` + `Transfer-Encoding: chunked`, while §4 specifies never hand-building HTTP/1 framing. Inspection of `hyper 1.13.0` (`proto/h1/role.rs`) and integration testing showed `hyper` implements RFC 9112 §6.3 by stripping `Content-Length`, decoding strictly as chunked, and forcing `Connection: close` (`keep_alive = false`), with no builder knob to emit `400` instead.
**Decision:** Rely on `hyper`'s RFC 9112 §6.3 parser + `strip_hop_by_hop` + `Connection: close` enforcement rather than adding a custom raw-TCP HTTP/1 framing pre-parser; verify in `tests/security_smuggling.rs` that `Connection: close` is forced, a second pipelined/smuggled request is never served, and both `Content-Length` and `Transfer-Encoding` never appear together upstream.
**Alternatives:** Wrapping inbound `TcpStream` in a custom `httparse` pre-filter (duplicates HTTP/1 framing logic and risks parser-differential bugs).
**Consequences:** Single `CL + TE` requests receive the normal backend response on a closed connection instead of `400`, with smuggling prevented by `hyper` and verified by `T-SM-01`.

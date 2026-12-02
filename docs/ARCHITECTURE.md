# ARCHITECTURE — Ferrogate

> **Visibility:** PRIVATE spec. **Feeds public doc:** `docs/architecture.md` (rewrite in neutral, human voice at Phase 13; Mermaid diagrams render natively on GitHub).
> **Read this when:** starting any phase that adds a new module or changes data flow.

---

## 1. Two planes, one process

| Plane | Purpose | Stack | Default bind |
|---|---|---|---|
| **Data plane** | Proxy client traffic | Raw **hyper 1.x** + `hyper-util` (+ `tokio-rustls`) | `0.0.0.0:8080` (HTTP), `0.0.0.0:8443` (HTTPS) |
| **Admin plane** | Health, readiness, metrics, status, reload | **axum 0.8** | `127.0.0.1:9090` |

Rationale (ADR-0002): the data plane needs full control over bodies, pooling, timeouts, and header handling; a web framework would hide exactly the parts that matter. Axum is used where its ergonomics help (small JSON API).

```mermaid
flowchart LR
    C[Clients] -->|HTTP / HTTPS| L[Listener + TLS]
    L --> H[Hyper conn<br/>h1 / h2]
    H --> R[Route match]
    R --> P[Policies<br/>auth → rate limit → transform]
    P --> U[Upstream pool<br/>LB + health + breaker]
    U -->|pooled hyper client| B1[(Backend A)]
    U --> B2[(Backend B)]
    U --> B3[(Backend C)]
    A[Admin plane<br/>axum] -.reads.-> S[(Runtime state<br/>ArcSwap snapshot)]
    H -.reads.-> S
    HC[Health checkers] -.updates.-> S
    O[Metrics / Logs] -.fed by.-> H
```

## 2. Repository layout

```text
ferrogate/
├── Cargo.toml  Cargo.lock  rust-toolchain.toml  rustfmt.toml  clippy.toml  deny.toml  taplo.toml
├── README.md  LICENSE-*  CHANGELOG.md  CONTRIBUTING.md  SECURITY.md  CODE_OF_CONDUCT.md
├── .github/            workflows/{ci,security,release}.yml  dependabot.yml  ISSUE_TEMPLATE/  pull_request_template.md
├── src/
│   ├── main.rs                 # thin: parse CLI → init → run (anyhow allowed here)
│   ├── lib.rs                  # #![forbid(unsafe_code)]; pub mod …; public API for tests/benches
│   ├── cli.rs                  # clap definitions: run | check | print-config | version
│   ├── error.rs                # crate Error + ProxyError → HTTP status mapping
│   ├── config/                 # model.rs (serde types) · load.rs · validate.rs · redact.rs · reload.rs
│   ├── server/                 # listener.rs · conn.rs (h1/h2 builder) · tls.rs · limits.rs · shutdown.rs
│   ├── proxy/                  # handler.rs (request lifecycle) · forward.rs · headers.rs · body.rs · client.rs
│   ├── routing/                # matcher.rs (host + longest-prefix)
│   ├── upstream/               # pool.rs · backend.rs · inflight.rs (RAII guard)
│   ├── lb/                     # mod.rs (trait/enum) · round_robin.rs · least_conn.rs · weighted.rs
│   ├── health/                 # active.rs (probe loop) · state.rs (rise/fall)
│   ├── resilience/             # circuit_breaker.rs · retry.rs · timeouts.rs
│   ├── policy/                 # rate_limit.rs · auth.rs · transform.rs
│   ├── admin/                  # router.rs · handlers.rs · auth.rs
│   └── observability/          # logging.rs · metrics.rs · request_id.rs
├── tests/                      # integration: common/{backend.rs,proxy.rs,certs.rs} + one file per feature
├── benches/                    # criterion: lb_pick.rs · route_match.rs · header_sanitize.rs
├── fuzz/                       # cargo-fuzz crate (separate): config_parse · header_sanitize · route_match
├── deploy/                     # docker/Dockerfile · compose/ · prometheus/ · grafana/
├── docs/                       # architecture.md · configuration.md · admin-api.md · operations.md · testing.md · performance.md · adr/
├── examples/                   # ferrogate.minimal.toml · ferrogate.full.toml
└── scripts/                    # demo.sh · load-test.sh
```

Module rules: `proxy` may call `routing`, `policy`, `upstream`, `resilience`, `observability`. `upstream` may call `lb`, `health`-state types, `resilience`. **No module imports `admin`** except `main`/`server` wiring. No circular deps (check in review).

## 3. Request lifecycle (data plane)

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server (hyper)
    participant H as Handler
    participant P as Policies
    participant U as Upstream pool
    participant B as Backend
    C->>S: TCP (+TLS) connect
    S->>S: connection permit (max_connections), handshake timeout
    C->>S: HTTP request
    S->>H: service_fn(req)  [snapshot = state.load()]
    H->>H: request-id, reject CONNECT/absolute-form abuse
    H->>H: route match (host + longest prefix) → 404 if none
    H->>P: auth → rate limit → transform
    P-->>C: 401 / 429 (short-circuit)
    H->>U: pick backend (healthy ∧ breaker allows)
    U-->>C: 503 if none eligible
    U->>B: forward (hop-by-hop stripped, XFF added, timeouts)
    B-->>U: response head
    U-->>H: stream body (guards held until body ends)
    H-->>C: response (hop-by-hop stripped)
    H->>H: metrics + access log + breaker outcome + release inflight
```

**Steps in detail**

1. **Accept:** acquire an owned `Semaphore` permit *before* `accept()` (back-pressure instead of accept-then-close). Set `TCP_NODELAY`, keepalive via `socket2`.
2. **TLS:** `tokio_rustls::TlsAcceptor` under `handshake_timeout` (default 10 s); record negotiated version/ALPN.
3. **HTTP:** `hyper_util::server::conn::auto::Builder`; h1 `header_read_timeout`, `max_buf_size`; h2 `max_concurrent_streams`, `max_header_list_size`, keep-alive ping/timeouts (mitigates Rapid Reset-class abuse — see `SECURITY.md`).
4. **Snapshot:** `let state = state_swap.load_full();` once per request — routes/pools consistent for the whole request even across reloads.
5. **Pre-checks:** method `CONNECT` → `405`; `Upgrade` only if enabled; body size via `Limited`.
6. **Route:** match `Host` (exact, then wildcard `*.example.com`, then none) and **longest path prefix on segment boundary**. Normalize path (percent-decode unreserved only, collapse `//`, reject `..` after decode, reject NUL) **before** matching and forward the *normalized* path (prevents route-bypass tricks).
7. **Policies (ordered):** API-key auth → rate limit → request transforms (header set/remove, prefix strip/rewrite).
8. **Select:** `pool.pick(&ctx)` → candidates = backends where `health == Healthy` ∧ `breaker.try_acquire()` succeeds; LB strategy picks one; `InflightGuard` increments counter; `BreakerPermit` held.
9. **Forward:** build upstream request: strip hop-by-hop headers (RFC 9110 §7.6.1 **and** any header named in `Connection`), set `Host` (`preserve_host` or backend authority), manage `X-Forwarded-{For,Proto,Host}`, `X-Request-Id`. Send via pooled `hyper_util::client::legacy::Client` under `response_header_timeout`.
10. **Retry (idempotent only):** if connection/connect error before any response byte and `attempts` remain → pick a *different* backend (exclude tried).
11. **Respond:** strip hop-by-hop from response; wrap body in `ObservedBody` that on completion **or drop** (client abort) records outcome, releases `InflightGuard`, reports breaker success/failure, updates metrics.
12. **Errors** map via `ProxyError` (table in §7).

## 4. State & concurrency model

**Principle:** no lock on the hot path, no lock held across `.await`.

| State | Type | Mutated by | Read by |
|---|---|---|---|
| `RuntimeState { routes, upstreams, limits, … }` | `Arc<ArcSwap<RuntimeState>>` | Reload (builds new, validates, swaps) | Every request (one `load_full()`) |
| Backend in-flight count | `AtomicUsize` in `Backend` + RAII `InflightGuard` | Request tasks | LB (least-conn) |
| Backend health | `AtomicU8` enum (`Unknown/Healthy/Unhealthy`) + rise/fall counters owned by checker task | One checker task per upstream | LB, admin |
| Circuit breaker | Small state machine: `AtomicU64` packing `{state, consecutive_failures, opened_at}` **or** single-owner via CAS loop (ADR-0007) | Request outcome reporters | LB filter |
| Round-robin cursor | `AtomicUsize` (wrapping `fetch_add`) | LB | LB |
| Rate-limit buckets | `governor` keyed limiter (sharded) + periodic `retain_recent()` | Request tasks | Request tasks |
| Metrics | `metrics` recorder (lock-free counters) | Everywhere | `/metrics` |

**Reload continuity:** new `Backend` objects reuse the old `Arc<BackendShared>` (health, breaker, inflight) when `(upstream_name, url)` is unchanged so flapping/state is not reset.

**Background tasks** run under a `TaskTracker` with a `CancellationToken`:
`health-checker(upstream)` × N · `rate-limit-gc` · `signal-handler` · `admin-server` · `listeners`. Each loop is `select!` on cancel + tick.

**Runtime:** `#[tokio::main(flavor = "multi_thread")]`, worker threads = default (cores). CPU-heavy work: none on the request path. DNS: backends are resolved by the pooled connector (`HttpConnector`); log resolution failures as `upstream_connect_error`.

## 5. Component contracts (interfaces agents must follow)

```rust
// lb/mod.rs — enum dispatch (no dyn on hot path)
pub enum Balancer { RoundRobin(RoundRobin), LeastConn(LeastConn), Weighted(WeightedRr) }
impl Balancer {
    /// Pick among `eligible` (non-empty slice of indexes into pool.backends). Never panics; returns None if empty.
    pub fn pick(&self, backends: &[Arc<Backend>], eligible: &[usize]) -> Option<usize>;
}

// upstream/pool.rs
pub struct Pool { name: Arc<str>, backends: Vec<Arc<Backend>>, balancer: Balancer, retry: RetryPolicy, /* … */ }
impl Pool {
    pub fn select(&self, exclude: &SmallSet) -> Result<Selection, SelectError>; // NoHealthy | AllBreakersOpen
}
pub struct Selection { pub backend: Arc<Backend>, pub inflight: InflightGuard, pub breaker: BreakerPermit }

// resilience/circuit_breaker.rs
pub enum BreakerState { Closed, Open, HalfOpen }
impl CircuitBreaker {
    pub fn try_acquire(&self, now: Instant) -> Option<BreakerPermit>; // HalfOpen limits concurrent probes
    // permit.success() / permit.failure(); dropping a permit without outcome = failure (cancellation-safe)
}

// policy/*
pub enum PolicyOutcome { Continue(Request), Respond(Response) }
```

**Circuit-breaker state machine**

```mermaid
stateDiagram-v2
    [*] --> Closed
    Closed --> Open: consecutive_failures ≥ failure_threshold
    Open --> HalfOpen: now − opened_at ≥ open_duration
    HalfOpen --> Closed: success_threshold successes (≤ half_open_max_probes in flight)
    HalfOpen --> Open: any failure (open_duration resets)
```

What counts as failure: connect error, timeout, `502/503/504` from backend (configurable `failure_statuses`). `4xx` and `500` are **not** failures by default.

## 6. Configuration lifecycle

`load (toml, strict) → validate (semantic) → build RuntimeState → swap`.
Reload sources: `SIGHUP`, `POST /admin/v1/config/reload`. Failure at any step → log `config_reload_failed`, increment metric, **keep serving old state**. Listener address/TLS-listener changes require restart (reported as warnings in reload result; cert/key files **are** reloadable — FR-25).
Schema reference: `DATABASE_SCHEMA.md`. Secrets (admin token, API-key hashes) are referenced by env-var name or file path and wrapped in `Secret<T>`.

## 7. Error taxonomy → HTTP

| `ProxyError` | Status | `code` (JSON) | Logged level | Metric label `outcome` |
|---|---|---|---|---|
| `NoRoute` | 404 | `no_route` | info | `no_route` |
| `Unauthorized` | 401 | `unauthorized` | info | `unauthorized` |
| `RateLimited` | 429 (+`Retry-After`) | `rate_limited` | info | `rate_limited` |
| `BodyTooLarge` | 413 | `body_too_large` | info | `body_too_large` |
| `HeadersTooLarge` | 431 | `headers_too_large` | info | `headers_too_large` |
| `BadRequest` (smuggling, bad framing, bad path) | 400 | `bad_request` | warn | `bad_request` |
| `MethodNotAllowed` (`CONNECT`) | 405 | `method_not_allowed` | info | `method_not_allowed` |
| `NoHealthyBackend` / `AllBreakersOpen` | 503 (+`Retry-After`) | `no_healthy_backend` | warn | `no_backend` |
| `UpstreamConnect` | 502 | `bad_gateway` | warn | `connect_error` |
| `UpstreamTimeout` | 504 | `upstream_timeout` | warn | `timeout` |
| `UpstreamProtocol` (bad response) | 502 | `bad_gateway` | warn | `protocol_error` |
| `ClientDisconnected` | — (499 in logs) | — | debug | `client_abort` |
| `Internal` | 500 | `internal_error` | error | `internal` |

Error bodies never reveal backend addresses, config, or stack traces; include `request_id`.

## 8. Observability architecture

- **Logs:** `tracing` events + one `access` event per request (fields: `ts, level, request_id, client_ip, method, host, path (no query by default), route, upstream, backend, status, bytes_in, bytes_out, duration_ms, outcome, tls_version`). JSON on stdout (12-factor). Never log bodies, auth headers, cookies, API keys, or full query strings by default.
- **Metrics:** catalog in `API_SPEC.md` §Metrics; labels bounded by config (route, upstream, backend, status_class, outcome). **Never** label by path, IP, user, or request ID.
- **Tracing:** span per request (`request_id`, `route`) — no OpenTelemetry export in v1 (stretch).

## 9. Graceful shutdown & lifecycle

```text
SIGTERM/SIGINT
  → readiness flips to 503 (admin /readyz)          [t0]
  → listeners stop accepting (cancel token)
  → hyper GracefulShutdown: in-flight requests finish; idle keep-alives closed
  → wait ≤ drain_timeout (default 30s)
  → force-close stragglers, log count (shutdown_forced_close)
  → stop health checkers, flush logs, exit 0 (exit 1 if forced closes > 0 and `strict_exit=true`)
```
Second signal during drain → immediate exit.

## 10. Extension points (stretch phases)

- `policy/` chain is a `Vec<Policy>` enum → adding JWT/cache = new variant + config table (no handler rewrite).
- `lb/` is an enum → adding P2C/EWMA is additive.
- `proxy/body.rs` `ObservedBody` is where response caching would tee the stream.

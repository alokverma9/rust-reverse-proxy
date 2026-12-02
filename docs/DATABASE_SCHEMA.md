# DATABASE_SCHEMA — Ferrogate data model

> **Visibility:** PRIVATE spec. **Feeds public doc:** `docs/configuration.md`.
> **There is no database** (ADR-0012). The "schema" of this project is: **(1)** the TOML configuration schema (authoritative input), **(2)** the in-memory runtime model derived from it, **(3)** the metric/log schemas (see `API_SPEC.md`). This file keeps the filename from your template so tooling and habits still work.

---

## 1. Persistence policy

| Data | Where | Lifetime |
|---|---|---|
| Configuration | TOML file on disk (+ env/file for secrets) | Until changed; reloadable |
| Runtime state (health, breakers, in-flight, rate-limit buckets) | Memory | Process lifetime; **not** persisted |
| Metrics | Memory, scraped by Prometheus | Prometheus retention |
| Logs | stdout (JSON) | Collector-defined |

Consequence: instances are disposable and horizontally scalable; rate limits are per-instance.

## 2. Configuration schema

Types: `dur` = humantime string (`"500ms"`, `"5s"`, `"2m"`); `addr` = `ip:port`; `cidr` = `10.0.0.0/8`; `bytes` = integer bytes. **Unknown keys are errors** (`deny_unknown_fields`).

### 2.1 `[server]`
| Key | Type | Default | Notes |
|---|---|---|---|
| `listen` | addr | `0.0.0.0:8080` | Plain HTTP data-plane listener |
| `max_connections` | u32 | `10000` | Semaphore across data-plane listeners |
| `header_read_timeout` | dur | `10s` | Slowloris defense |
| `keep_alive_timeout` | dur | `60s` | Idle keep-alive |
| `max_header_bytes` | bytes | `16384` | → `431` |
| `max_uri_bytes` | bytes | `8192` | → `414` |
| `trusted_proxies` | [cidr] | `[]` | Peers allowed to set `X-Forwarded-*` |
| `preserve_host` | bool | `false` | Forward client `Host` to backend |
| `add_via` | bool | `false` | Add `Via: 1.1 ferrogate` |
| `drain_timeout` | dur | `30s` | Graceful shutdown deadline |
| `http2.max_concurrent_streams` | u32 | `128` | |
| `http2.max_header_list_size` | bytes | `16384` | |

### 2.2 `[tls]` (optional; absent = no HTTPS listener)
| Key | Type | Default | Notes |
|---|---|---|---|
| `listen` | addr | `0.0.0.0:8443` | |
| `cert_file` | path | — (required) | PEM chain |
| `key_file` | path | — (required) | PEM private key; permission-checked |
| `min_version` | `"1.2"`\|`"1.3"` | `"1.2"` | |
| `handshake_timeout` | dur | `10s` | |
| `reload_on_sighup` | bool | `true` | FR-25 |

### 2.3 `[admin]`
| Key | Type | Default | Notes |
|---|---|---|---|
| `listen` | addr | `127.0.0.1:9090` | Non-loopback requires a token |
| `auth_token_env` | string | — | **Name** of env var holding token |
| `auth_token_file` | path | — | Alternative to env (exactly one source) |

### 2.4 `[logging]`
| Key | Type | Default | Notes |
|---|---|---|---|
| `format` | `"json"`\|`"pretty"` | `"json"` | `pretty` for local dev |
| `level` | string | `"info"` | `EnvFilter` syntax; `RUST_LOG` overrides |
| `access_log` | bool | `true` | |
| `log_query` | bool | `false` | Query strings may contain secrets |

### 2.5 `[defaults.timeouts]` and `[defaults.limits]` (inherited by upstreams/routes)
| Key | Type | Default |
|---|---|---|
| `connect` | dur | `3s` |
| `response_header` | dur | `30s` |
| `idle` | dur | `60s` (between body frames) |
| `total` | dur | *(unset = no hard cap)* |
| `limits.max_request_body_bytes` | bytes | `10485760` |

### 2.6 `[[upstreams]]`
| Key | Type | Default | Notes |
|---|---|---|---|
| `name` | string | — | `^[a-z0-9][a-z0-9_-]{0,62}$`, unique |
| `algorithm` | enum | `"round_robin"` | `round_robin` \| `least_connections` \| `weighted_round_robin` |
| `backends[].url` | url | — | `http`/`https`, host+port, **no** userinfo/path/query |
| `backends[].weight` | u32 | `1` | 1–1000 (weighted only) |
| `timeouts.*` | — | inherit | Override defaults |
| `pool.idle_per_host` | u32 | `32` | |
| `pool.idle_timeout` | dur | `90s` | |
| `tls.ca_file` | path | system/webpki roots | Extra CA for HTTPS backends |
| `tls.server_name` | string | backend host | SNI/verification name override |
| `health_check.path` | string | `"/healthz"` | |
| `health_check.interval` | dur | `5s` | jittered ±20 % |
| `health_check.timeout` | dur | `2s` | < `interval` |
| `health_check.rise` / `.fall` | u8 | `2` / `3` | 1–10 |
| `health_check.expected_status` | string | `"200-299"` | `"200"`, `"200-299"`, or list |
| `health_check.start_healthy` | bool | `true` | Treat `Unknown` as eligible |
| `circuit_breaker.failure_threshold` | u32 | `5` | consecutive failures |
| `circuit_breaker.open_duration` | dur | `30s` | |
| `circuit_breaker.success_threshold` | u32 | `2` | to close from half-open |
| `circuit_breaker.half_open_max_probes` | u32 | `1` | concurrent probes |
| `circuit_breaker.failure_statuses` | [u16] | `[502,503,504]` | |
| `retry.max_attempts` | u8 | `2` | total attempts, 1–3 |
| `retry.methods` | [string] | `["GET","HEAD","OPTIONS"]` | body-less only |

### 2.7 `[[routes]]`
| Key | Type | Default | Notes |
|---|---|---|---|
| `name` | string | — | unique |
| `host` | string | *(any)* | exact or `*.example.com` |
| `path_prefix` | string | `"/"` | segment-boundary prefix |
| `upstream` | string | — | must exist |
| `strip_prefix` | string | — | removed from forwarded path |
| `rewrite_prefix` | string | — | prepended after strip |
| `max_request_body_bytes` | bytes | inherit | |
| `timeouts.*` | — | inherit | |
| `rate_limit.requests_per_second` | u32 | — | enables limiter |
| `rate_limit.burst` | u32 | = rps | |
| `rate_limit.key` | string | `"client_ip"` | or `"header:X-Api-Key"` |
| `rate_limit.max_tracked_keys` | u32 | `100000` | |
| `auth.type` | `"api_key"` | — | enables auth |
| `auth.header` | string | `"X-Api-Key"` | |
| `auth.keys[].name` | string | — | label for logs/metrics (never the key) |
| `auth.keys[].sha256` | hex64 | — | SHA-256 of the key (key ≥ 128-bit random) |
| `transform.request_headers.{set,add,remove}` | map/list | — | |
| `transform.response_headers.{set,remove}` | map/list | — | |

### 2.8 Full example (becomes `examples/ferrogate.full.toml`; must pass `ferrogate check`)

```toml
[server]
listen = "0.0.0.0:8080"
max_connections = 10000
trusted_proxies = ["10.0.0.0/8"]
drain_timeout = "30s"

[tls]
listen = "0.0.0.0:8443"
cert_file = "certs/server.crt"       # generated locally; never committed
key_file  = "certs/server.key"
min_version = "1.2"

[admin]
listen = "127.0.0.1:9090"
auth_token_env = "FERROGATE_ADMIN_TOKEN"

[logging]
format = "json"
level = "info"

[defaults.timeouts]
connect = "3s"
response_header = "30s"
idle = "60s"

[[upstreams]]
name = "api"
algorithm = "least_connections"
backends = [
  { url = "http://10.0.0.11:3000" },
  { url = "http://10.0.0.12:3000" },
  { url = "http://10.0.0.13:3000" },
]
[upstreams.health_check]
path = "/healthz"
interval = "5s"
timeout = "2s"
rise = 2
fall = 3
[upstreams.circuit_breaker]
failure_threshold = 5
open_duration = "30s"
[upstreams.retry]
max_attempts = 2

[[upstreams]]
name = "web"
algorithm = "round_robin"
backends = [{ url = "http://10.0.1.21:8000" }, { url = "http://10.0.1.22:8000" }]

[[routes]]
name = "api"
host = "api.example.com"
path_prefix = "/v1"
upstream = "api"
[routes.rate_limit]
requests_per_second = 100
burst = 200
key = "client_ip"
[routes.auth]
type = "api_key"
header = "X-Api-Key"
keys = [{ name = "partner-a", sha256 = "<64-hex-chars>" }]
[routes.transform.request_headers]
set = { "X-Gateway" = "ferrogate" }
remove = ["X-Debug"]

[[routes]]
name = "web"
path_prefix = "/"
upstream = "web"
```

### 2.9 Minimal example (`examples/ferrogate.minimal.toml`)
```toml
[[upstreams]]
name = "app"
backends = [{ url = "http://127.0.0.1:3000" }]

[[routes]]
name = "all"
upstream = "app"
```

## 3. Runtime model (in memory)

```mermaid
erDiagram
    RUNTIME_STATE ||--o{ ROUTE : "ordered by specificity"
    RUNTIME_STATE ||--o{ POOL : contains
    ROUTE }o--|| POOL : "forwards to"
    ROUTE ||--o| RATE_LIMITER : "optional"
    ROUTE ||--o| API_KEY_STORE : "optional"
    ROUTE ||--o| TRANSFORMS : "optional"
    POOL ||--|{ BACKEND : has
    POOL ||--|| BALANCER : uses
    BACKEND ||--|| BACKEND_SHARED : "Arc, survives reload"
    BACKEND_SHARED ||--|| HEALTH : has
    BACKEND_SHARED ||--|| CIRCUIT_BREAKER : has
    BACKEND_SHARED ||--|| INFLIGHT_COUNTER : has
```

| Entity | Key fields (Rust types) | Invariants |
|---|---|---|
| `RuntimeState` | `routes: Vec<Route>` (sorted: host-specific first, longer prefix first), `pools: HashMap<Arc<str>, Arc<Pool>>`, `limits`, `generation: u64` | immutable after build; swapped atomically |
| `Route` | `name`, `host: HostMatch`, `prefix: Arc<str>`, `pool: Arc<Pool>`, `policies: Vec<Policy>`, `timeouts`, `limits` | prefix normalized, no trailing `/` (except root) |
| `Pool` | `name`, `backends: Vec<Arc<Backend>>`, `balancer: Balancer`, `retry`, `cursor: AtomicUsize` | `backends.len() ≥ 1` |
| `Backend` | `id: Arc<str>`, `uri: Uri`, `weight: u32`, `shared: Arc<BackendShared>` | `id = "<pool>-<index>"` |
| `BackendShared` | `health: AtomicU8`, `inflight: AtomicUsize`, `breaker: CircuitBreaker`, `last_check: ArcSwapOption<CheckResult>` | keyed by `(pool, url)` across reloads |
| `CircuitBreaker` | state ∈ {Closed, Open{until}, HalfOpen{probes}}, `consecutive_failures`, thresholds | transitions per ARCHITECTURE §5 |
| `RateLimiter` | `governor` keyed limiter, `key_kind`, `max_keys` | tracked ≤ `max_keys` (+1 shared bucket) |
| `ApiKeyStore` | `Vec<{name, digest: [u8;32]}>` | compare all digests in constant time (no early exit on match position) |

**Eligibility rule:** `eligible(b) = health(b) ∈ {Healthy, Unknown if start_healthy} ∧ breaker.allows() ∧ ¬draining(b)`.

**Health transitions:** `Unknown/Healthy --(fall consecutive failures)--> Unhealthy`; `Unknown/Unhealthy --(rise consecutive successes)--> Healthy`.

## 4. Validation rules (implemented in Phase 1; all violations reported together)

| ID | Rule |
|---|---|
| V-01 | Unknown keys rejected |
| V-02 | Upstream names unique, match `^[a-z0-9][a-z0-9_-]{0,62}$` |
| V-03 | Route names unique, same pattern |
| V-04 | `route.upstream` exists |
| V-05 | Each upstream has ≥ 1 backend |
| V-06 | Backend URL: scheme `http`/`https`, has host, valid port, **no** userinfo/path/query/fragment |
| V-07 | No duplicate backend URLs within an upstream |
| V-08 | `weight` ∈ 1..=1000 (warn if set but algorithm is not weighted) |
| V-09 | Listen addresses parse; data-plane, TLS, and admin addresses are distinct |
| V-10 | `[tls]`: both files set and readable; warn if key file group/world-readable |
| V-11 | `tls.min_version` ∈ {"1.2","1.3"} |
| V-12 | Admin non-loopback ⇒ token source present; exactly one of env/file; token ≥ 32 chars (value never printed) |
| V-13 | Durations in (0, 1h]; `drain_timeout` ≤ 10m; `health_check.timeout < interval`; `connect ≤ total` if total set |
| V-14 | Health path starts with `/`, no control/space; rise/fall ∈ 1..=10; expected_status within 100–599 |
| V-15 | Breaker thresholds ≥ 1; `half_open_max_probes` ≥ 1; `failure_statuses` ⊆ 500–599 |
| V-16 | `retry.max_attempts` ∈ 1..=3; methods ⊆ {GET, HEAD, OPTIONS} |
| V-17 | `path_prefix`: starts `/`, no `//`, no `..`, no `?`/`#`, no trailing `/` unless root |
| V-18 | `host`: valid DNS name or single leading `*.` wildcard; lowercased |
| V-19 | No two routes share identical `(host, path_prefix)` |
| V-20 | `strip_prefix` is a segment-boundary prefix of `path_prefix`; `rewrite_prefix` starts with `/` |
| V-21 | Rate limit: rps 1..=1 000 000; burst ≥ 1; key ∈ {`client_ip`, `header:<valid token>`}; `max_tracked_keys` 1000..=10 000 000 |
| V-22 | Auth: ≥ 1 key; names unique; `sha256` is 64 hex chars; header is a valid token and not `Host`/hop-by-hop |
| V-23 | Transform headers: valid names/values (visible ASCII, no CR/LF/NUL); forbidden: `Host`, `Content-Length`, `Transfer-Encoding`, hop-by-hop |
| V-24 | `max_request_body_bytes` ∈ 1..=1 GiB |
| V-25 | `trusted_proxies` valid CIDRs; **`0.0.0.0/0` and `::/0` rejected** |
| V-26 | `logging.level` is a valid filter; `format` ∈ enum |
| V-27 | `http2` limits within sane ranges (streams 1..=1000) |
| V-28 | Pool: `idle_per_host` 0..=1024, `idle_timeout` ≤ 1h |
| V-29 | `*_env` names match `^[A-Z_][A-Z0-9_]*$`; env var existence: warning in `check`, error in `run` |
| V-30 | File ≤ 1 MiB, valid UTF-8; inline secrets (`token = "..."`) rejected with a hint to use `*_env`/`*_file` |

Each rule needs ≥ 1 failing fixture + snapshot of its diagnostic.

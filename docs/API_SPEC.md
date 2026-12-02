# API_SPEC — Ferrogate interfaces

> **Visibility:** PRIVATE spec. **Feeds public docs:** `docs/admin-api.md`, `docs/observability.md`.
> Ferrogate has **three** interface surfaces: (1) the **data-plane contract** (what clients/backends observe), (2) the **admin API**, (3) the **metrics & log schema**. There is no public business API.

---

## 1. Data-plane contract

### 1.1 Request handling

| Aspect | Behavior |
|---|---|
| Methods | All standard methods forwarded. `CONNECT` → `405`. |
| Target form | Origin-form expected. Absolute-form accepted but the authority is **ignored** (routing uses `Host` + path). |
| Routing | `Host` (exact → `*.wildcard` → any) then **longest path prefix on segment boundary** on the *normalized* path. |
| Path normalization | Decode unreserved escapes; collapse `//`; resolve `.`/`..` (reject escape above root); reject NUL and encoded `/` `\` (`%2f`,`%5c`) with `400`. The normalized path (plus original query) is forwarded. |
| Body | Streamed. Request limit `max_request_body_bytes` (route override) → `413`. |

### 1.2 Headers added / modified (to backend)

| Header | Rule |
|---|---|
| `Host` | `preserve_host = false` (default): backend authority; `true`: client's Host |
| `X-Forwarded-For` | Peer ∈ `trusted_proxies`: append (keep chain); else: **replace** with peer IP |
| `X-Forwarded-Proto` | `http` / `https` per listener |
| `X-Forwarded-Host` | Validated client `Host` |
| `X-Request-Id` | Validated inbound or new UUIDv7 |
| `Via` | Off by default (`add_via = true` adds `1.1 ferrogate`) |
| Hop-by-hop | `Connection`, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade` + any header named in `Connection` — **removed both directions** |

### 1.3 Headers added to client responses

| Header | When |
|---|---|
| `X-Request-Id` | Always |
| `Retry-After` | `429`, `503` (seconds, integer) |
| `Content-Type: application/json` | Proxy-generated errors |

### 1.4 Proxy-generated error body (all error statuses in ARCHITECTURE §7)

```json
{
  "error": {
    "code": "upstream_timeout",
    "message": "The upstream service did not respond in time.",
    "request_id": "0192f6a8-7c3e-7b1a-9d57-3f2a5c1e8b44"
  }
}
```
- `code` ∈ {`no_route`, `unauthorized`, `rate_limited`, `body_too_large`, `headers_too_large`, `uri_too_long`, `bad_request`, `method_not_allowed`, `no_healthy_backend`, `bad_gateway`, `upstream_timeout`, `internal_error`}.
- Messages are fixed strings from `CONTENT.md` — never include backend addresses, config values, or raw error text.
- `HEAD` requests get headers only.

### 1.5 Examples

```http
GET /api/users?id=7 HTTP/1.1
Host: api.example.com
```
→ backend receives `GET /api/users?id=7` with `Host: 10.0.0.11:3000`, `X-Forwarded-For: <client>`, `X-Forwarded-Proto: https`, `X-Forwarded-Host: api.example.com`, `X-Request-Id: …`.

```http
HTTP/1.1 429 Too Many Requests
Retry-After: 1
X-Request-Id: 0192f6a8-…
Content-Type: application/json

{"error":{"code":"rate_limited","message":"Too many requests. Retry later.","request_id":"0192f6a8-…"}}
```

---

## 2. Admin API (axum 0.8, default `127.0.0.1:9090`)

**Auth model (ADR-0017):** `/healthz`, `/readyz`, `/metrics` — unauthenticated when bound to loopback. `/admin/v1/*` — **always** `Authorization: Bearer <token>`. If `admin.listen` is non-loopback: token required for everything except `/healthz`; startup fails if no token is configured.
**Token:** from env var named by `admin.auth_token_env` (or file via `auth_token_file`), ≥ 32 chars, constant-time compare. Failure: `401` + `WWW-Authenticate: Bearer`, JSON error body (same shape as §1.4, `code: "unauthorized"`).
**Hardening:** no CORS, no cookies, JSON only, request body ≤ 64 KiB, `Cache-Control: no-store`.

| Method | Path | Auth | Purpose | Success |
|---|---|---|---|---|
| GET | `/healthz` | no | Liveness (process up, runtime responsive) | `200` |
| GET | `/readyz` | no* | Readiness (not draining ∧ started ∧ config loaded) | `200` / `503` |
| GET | `/metrics` | no* | Prometheus text exposition | `200` |
| GET | `/admin/v1/version` | yes | Version, git SHA, build time, rustc | `200` |
| GET | `/admin/v1/config` | yes | **Redacted** effective config | `200` |
| GET | `/admin/v1/upstreams` | yes | All upstreams + backend states | `200` |
| GET | `/admin/v1/upstreams/{name}` | yes | One upstream | `200` / `404` |
| POST | `/admin/v1/config/reload` | yes | Validate + apply config from disk | `200` / `422` / `409` |
| PUT | `/admin/v1/upstreams/{name}/backends/{id}/state` | yes | *(Stretch S9)* `{"state":"draining"\|"active"}` | `200` |

\* token required if admin is bound to a non-loopback address.

### 2.1 `GET /healthz`
```json
{ "status": "ok" }
```

### 2.2 `GET /readyz`
`200` when serving; `503` while draining or before startup completes.
```json
{
  "status": "ready",
  "draining": false,
  "degraded_upstreams": ["payments"]
}
```
`degraded_upstreams` lists upstreams with **zero** eligible backends (informational; does not flip readiness by default).
Draining example: `503 {"status":"draining","draining":true,"degraded_upstreams":[]}`.

### 2.3 `GET /admin/v1/upstreams`
```json
{
  "upstreams": [
    {
      "name": "api",
      "algorithm": "least_connections",
      "backends": [
        {
          "id": "api-0",
          "url": "http://10.0.0.11:3000",
          "weight": 1,
          "health": "healthy",
          "breaker": "closed",
          "inflight": 3,
          "last_check": { "ok": true, "status": 200, "latency_ms": 4, "at": "2026-12-03T10:15:30Z" },
          "consecutive_failures": 0
        }
      ]
    }
  ]
}
```
`health` ∈ `unknown|healthy|unhealthy`; `breaker` ∈ `closed|half_open|open`. Backend `url` shown without credentials (userinfo forbidden by validation).

### 2.4 `POST /admin/v1/config/reload`
Request body: none (reloads the file given at startup; **no path parameter**, to prevent arbitrary file reads).
Responses:
```json
// 200 applied
{ "result": "applied", "changed": ["upstreams.api.backends", "routes.api.rate_limit"], "restart_required": ["server.listen"], "duration_ms": 12 }
// 422 rejected (old config still active)
{ "result": "rejected", "errors": [ { "path": "upstreams[1].backends[0].url", "line": 42, "column": 9, "message": "scheme must be http or https", "hint": "example: http://10.0.0.11:3000" } ] }
// 409 another reload in progress
{ "error": { "code": "reload_in_progress", "message": "A reload is already running.", "request_id": "…" } }
```

### 2.5 `GET /admin/v1/config`
Effective config as JSON with secrets replaced by `"***"` and `*_env`/`*_file` indirections shown by name only.

### 2.6 `GET /admin/v1/version`
```json
{ "version": "1.0.0", "git_sha": "a1b2c3d", "built_at": "2026-12-03T09:00:00Z", "rustc": "1.100.0" }
```

---

## 3. Metrics catalog (`/metrics`, Prometheus text format)

**Cardinality rules:** labels come only from **configured** sets (`route`, `upstream`, `backend`) or fixed enums. **Never** label by path, client IP, user, API key, or request ID. A test asserts label values ⊆ configured/enum sets.

| Metric | Type | Labels | Description |
|---|---|---|---|
| `ferrogate_http_requests_total` | counter | `route`, `method`, `status_class` | Requests completed (method ∈ standard set else `OTHER`) |
| `ferrogate_http_request_duration_seconds` | histogram | `route` | End-to-end latency incl. body streaming |
| `ferrogate_http_request_outcomes_total` | counter | `route`, `outcome` | `ok, no_route, unauthorized, rate_limited, body_too_large, headers_too_large, bad_request, no_backend, connect_error, timeout, protocol_error, client_abort, internal` |
| `ferrogate_http_response_bytes_total` / `…request_bytes_total` | counter | `route` | Bytes proxied |
| `ferrogate_upstream_requests_total` | counter | `upstream`, `backend`, `result` | `success, failure` |
| `ferrogate_upstream_request_duration_seconds` | histogram | `upstream` | Time to response headers |
| `ferrogate_upstream_retries_total` | counter | `upstream` | Retry attempts |
| `ferrogate_backend_inflight` | gauge | `upstream`, `backend` | In-flight requests |
| `ferrogate_backend_healthy` | gauge | `upstream`, `backend` | 1 healthy / 0 not |
| `ferrogate_health_checks_total` | counter | `upstream`, `backend`, `result` | `ok, fail, timeout` |
| `ferrogate_circuit_breaker_state` | gauge | `upstream`, `backend` | 0 closed · 1 half-open · 2 open |
| `ferrogate_circuit_breaker_transitions_total` | counter | `upstream`, `backend`, `to` | `closed, half_open, open` |
| `ferrogate_rate_limited_total` | counter | `route` | 429s issued |
| `ferrogate_rate_limiter_tracked_keys` | gauge | `route` | Keyed-limiter size |
| `ferrogate_connections_active` | gauge | `listener` | `http`, `https`, `admin` |
| `ferrogate_connections_total` | counter | `listener`, `result` | `accepted, rejected_limit` |
| `ferrogate_tls_handshakes_total` | counter | `result`, `version` | `ok/failed`, `1.2/1.3/unknown` |
| `ferrogate_config_reloads_total` | counter | `result` | `applied, rejected` |
| `ferrogate_shutdown_forced_closes_total` | counter | — | Connections closed at drain deadline |
| `ferrogate_task_panics_total` | counter | `task` | Isolated panics |
| `ferrogate_build_info` | gauge (=1) | `version`, `git_sha`, `rustc` | Build metadata |

Histogram buckets (seconds): `0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30`.

**Recommended alerts (`deploy/prometheus/alerts.yml`):** 5xx ratio > 5 % for 5 m · p99 latency > SLO for 10 m · any upstream with `sum(ferrogate_backend_healthy)==0` for 1 m · breaker open > 5 m · `rate(ferrogate_rate_limited_total)` spike · config reload `rejected` · `ferrogate_task_panics_total` > 0.

## 4. Access log schema (JSON, one line per request, target `access`)

| Field | Type | Notes |
|---|---|---|
| `ts` | string | RFC 3339 UTC |
| `level` | string | `INFO` normally |
| `request_id` | string | validated/generated |
| `client_ip` | string | derived per trusted-proxy rules |
| `method`, `host`, `path` | string | `path` = normalized, **no query** by default (`log_query = false`) |
| `route`, `upstream`, `backend` | string | `-` if not applicable |
| `status` | int | 0 if client aborted before response |
| `bytes_in`, `bytes_out` | int | |
| `duration_ms` | float | |
| `outcome` | string | same enum as metrics |
| `tls_version` | string | `1.2`/`1.3`/`-` |
| `retries` | int | |

Control characters in any field are escaped by JSON encoding; each field truncated at 2 KiB.

## 5. Application log events (non-access) — see `CONTENT.md` §Log catalog for exact messages/fields.

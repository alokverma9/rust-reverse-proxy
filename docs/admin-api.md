# Admin API

Ferrogate exposes a dedicated HTTP admin plane (default `127.0.0.1:9090`) built with `axum` for health probes, Prometheus metrics, and operational inspection/reload.

## Security & Authentication Model

- **`GET /healthz`**: always unauthenticated.
- **`GET /readyz`, `GET /metrics`**: unauthenticated when bound to a loopback address (`127.0.0.1` / `::1`); **requires `Authorization: Bearer <token>`** when bound to a non-loopback address.
- **`/admin/v1/*`**: **always requires `Authorization: Bearer <token>`** (constant-time comparison).
- **Non-loopback bind safety**: Ferrogate refuses to start if `admin.listen` is non-loopback and neither `admin.auth_token_env` nor `admin.auth_token_file` is configured with a token of at least 32 characters.
- **Hardening**: CORS is disabled, cookies are never used, request bodies are capped at 64 KiB, and responses set `Cache-Control: no-store`.

Failed authentication returns `401 Unauthorized` with `WWW-Authenticate: Bearer` and a JSON error envelope:

```json
{
  "error": {
    "code": "unauthorized",
    "message": "authentication required",
    "request_id": "0192f6a8-7c3e-7b1a-9d57-3f2a5c1e8b44"
  }
}
```

## Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/healthz` | No | Liveness probe (`200 {"status":"ok"}`) |
| `GET` | `/readyz` | Loopback only | Readiness probe (`200` when started and not draining; `503` otherwise) |
| `GET` | `/metrics` | Loopback only | Prometheus text exposition (`0.0.4`) |
| `GET` | `/admin/v1/version` | Bearer token | Version, git SHA, build timestamp, rustc version |
| `GET` | `/admin/v1/config` | Bearer token | Redacted effective configuration as JSON |
| `GET` | `/admin/v1/upstreams` | Bearer token | All upstreams and live backend health/breaker/inflight state |
| `GET` | `/admin/v1/upstreams/{name}` | Bearer token | Single upstream detail (`404` if unknown) |
| `POST` | `/admin/v1/config/reload` | Bearer token | Reload and validate configuration from startup path (`200` / `422` / `409`) |

## Readiness (`GET /readyz`)

Returns `200 OK` when the proxy has finished startup and is not draining:

```json
{
  "status": "ready",
  "draining": false,
  "degraded_upstreams": ["payments"]
}
```

`degraded_upstreams` lists any upstream with zero eligible backends for informational visibility; during graceful shutdown draining, `/readyz` returns `503 Service Unavailable` with `"status": "draining"` and `"draining": true`.

## Configuration Reload (`POST /admin/v1/config/reload`)

Reloads the configuration file passed at startup (`--config`); no file path parameter is accepted in the request body.

- `200 OK`: validated and applied (`{"result":"applied","changed":[...],"restart_required":[...],"duration_ms":...}`).
- `422 Unprocessable Entity`: validation or TLS reload failed; previous configuration remains active.
- `409 Conflict`: another reload is already in progress.

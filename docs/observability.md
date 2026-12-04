# Observability

Ferrogate provides Prometheus metrics (`/metrics`), structured JSON access logs, and ready-to-use Prometheus alert rules and Grafana dashboards under `deploy/`.

## Metrics Catalog

All metric labels are strictly bounded to configured names (`route`, `upstream`, `backend`) or fixed enum values. Request paths, client IPs, API keys, and request IDs are never used as metric labels.

| Metric | Type | Labels | Description |
|---|---|---|---|
| `ferrogate_http_requests_total` | counter | `route`, `method`, `status_class` | Completed HTTP requests |
| `ferrogate_http_request_duration_seconds` | histogram | `route` | End-to-end request duration including body streaming |
| `ferrogate_http_request_outcomes_total` | counter | `route`, `outcome` | Terminal request outcomes |
| `ferrogate_http_request_bytes_total` | counter | `route` | Inbound request bytes proxied |
| `ferrogate_http_response_bytes_total` | counter | `route` | Outbound response bytes proxied |
| `ferrogate_upstream_requests_total` | counter | `upstream`, `backend`, `result` | Upstream attempt results (`success`, `failure`) |
| `ferrogate_upstream_request_duration_seconds` | histogram | `upstream` | Upstream time-to-response-headers |
| `ferrogate_upstream_retries_total` | counter | `upstream` | Retry attempts |
| `ferrogate_backend_inflight` | gauge | `upstream`, `backend` | Current in-flight requests per backend |
| `ferrogate_backend_healthy` | gauge | `upstream`, `backend` | `1` when healthy, `0` otherwise |
| `ferrogate_health_checks_total` | counter | `upstream`, `backend`, `result` | Active health-check results (`ok`, `fail`, `timeout`) |
| `ferrogate_circuit_breaker_state` | gauge | `upstream`, `backend` | `0` closed, `1` `half_open`, `2` open |
| `ferrogate_circuit_breaker_transitions_total` | counter | `upstream`, `backend`, `to` | Circuit-breaker state transitions |
| `ferrogate_rate_limited_total` | counter | `route` | HTTP `429` responses issued |
| `ferrogate_rate_limiter_tracked_keys` | gauge | `route` | Tracked keys in per-route rate limiter |
| `ferrogate_connections_active` | gauge | `listener` | Active connections (`http`, `https`, `admin`) |
| `ferrogate_connections_total` | counter | `listener`, `result` | `accepted` or `rejected_limit` |
| `ferrogate_tls_handshakes_total` | counter | `result`, `version` | Inbound TLS handshakes (`ok`/`failed`, `1.2`/`1.3`/`unknown`) |
| `ferrogate_config_reloads_total` | counter | `result` | Config reload outcomes (`applied`, `rejected`) |
| `ferrogate_shutdown_forced_closes_total` | counter | — | Connections forcibly closed at drain deadline |
| `ferrogate_task_panics_total` | counter | `task` | Isolated background task panics |
| `ferrogate_build_info` | gauge | `version`, `git_sha`, `rustc` | Static build metadata (`1`) |

Histogram buckets (seconds): `0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30`.

## Structured Access Logs

When `logging.access_log = true`, Ferrogate emits one structured `tracing` event with `target = "access"` per completed, failed, or cancelled request:

- Fields: `request_id`, `client_ip`, `method`, `host`, `path`, `route`, `upstream`, `backend`, `status`, `bytes_in`, `bytes_out`, `duration_ms`, `outcome`, `tls_version`, `retries`.
- Query strings are omitted by default (`logging.log_query = false`).
- Control characters (`\r`, `\n`, `\t`, NUL) are escaped and each string field is truncated at 2048 bytes to prevent log injection.
- Request/response bodies, `Authorization`/`Cookie`/API-key headers, TLS keys, and admin tokens are never logged.

## Example PromQL Queries

```promql
# 5xx error ratio per route
sum by (route) (rate(ferrogate_http_requests_total{status_class="5xx"}[5m]))
  / clamp_min(sum by (route) (rate(ferrogate_http_requests_total[5m])), 0.001)

# Request p99 latency
histogram_quantile(0.99, sum by (le, route) (rate(ferrogate_http_request_duration_seconds_bucket[5m])))
```

## Prometheus & Grafana Deployment

- Scrape config: `deploy/prometheus/prometheus.yml`
- Alert rules: `deploy/prometheus/alerts.yml` (covers 5xx ratio, p99 latency, unhealthy upstreams, open circuit breakers, rate-limit spikes, rejected reloads, and task panics)
- Grafana provisioning & dashboard: `deploy/grafana/provisioning/` and `deploy/grafana/dashboards/ferrogate.json`
- Validate live metrics exposition with `scripts/check-metrics.sh`.

# CONTENT — Real copy for Ferrogate (so the agent never invents text)

> **Visibility:** PRIVATE spec. Everything here is *source copy* for public artifacts (README, CLI, error bodies, logs, templates).
> **Rules:** Use the strings below verbatim. If a string is missing, add it here first (and tell the maintainer) — don't improvise inside code.
> **Voice:** plain, precise, neutral. No hype ("blazingly fast", "production-ready", "military-grade", "enterprise"). State what it does, how it was verified, and what it doesn't do. Claims in the README must map to a **VERIFIED** row in `TRACK.md` §4.

---

## 1. Repository metadata

| Field | Value |
|---|---|
| Name | `ferrogate` *(working name)* |
| Tagline | A small, observable reverse proxy and API gateway written in Rust. |
| GitHub description (≤ 350 chars) | Reverse proxy and API gateway in Rust (Tokio, Hyper, Rustls). Load balancing, health checks, circuit breaking, rate limiting, TLS termination, Prometheus metrics, graceful shutdown. |
| Topics | `rust` `reverse-proxy` `api-gateway` `load-balancer` `tokio` `hyper` `rustls` `prometheus` `circuit-breaker` `rate-limiting` |
| License | MIT OR Apache-2.0 |

## 2. README (public) — structure and copy

> Include a feature line **only** if its claim ID is VERIFIED. Replace `⟦C-xx⟧` markers with the final text and delete unverified lines.

````markdown
# ferrogate

A small, observable reverse proxy and API gateway written in Rust.

[CI badge] [License badge] [Release badge]

Ferrogate sits in front of your services and gives you one entry point with load balancing, health-aware failover, rate limiting and TLS termination — configured with a single TOML file.

## Features
- ⟦C-01⟧ Streaming HTTP/1.1 forwarding (HTTP/2 to clients over TLS)
- ⟦C-02⟧ Round-robin and least-connections load balancing
- ⟦C-03⟧ Host and path-prefix routing
- ⟦C-05⟧ Active health checks with automatic failover
- ⟦C-06⟧ Per-backend circuit breaker
- ⟦C-07⟧ Per-route rate limiting · ⟦C-08⟧ API-key authentication · ⟦C-09⟧ header/path rewriting
- ⟦C-04⟧ Connect, response-header and idle timeouts
- ⟦C-10⟧ TLS termination with rustls · ⟦C-11⟧ verified HTTPS upstreams
- ⟦C-12⟧ Prometheus metrics and structured JSON logs
- ⟦C-13⟧ Graceful shutdown · ⟦C-14⟧ zero-downtime config reload

## Quick start
```bash
cargo run -- run --config examples/ferrogate.minimal.toml
curl -i http://127.0.0.1:8080/
```
Try the full demo (3 backends, Prometheus, Grafana): `docker compose -f deploy/compose/docker-compose.yml up --build` then `scripts/demo.sh`.

## How it works
[architecture diagram from docs/architecture.md] — request lifecycle in five sentences.

## Configuration
Minimal example · link to `docs/configuration.md`.

## Observability
Metrics catalog link · sample dashboard screenshot (only if real).

## Security
Summary + link to `SECURITY.md` and `docs/security.md`. State what is tested; do not claim "secure".

## Performance
Link to `docs/performance.md` with methodology. **Numbers appear only there (and here only if copied verbatim with hardware).**

## Non-goals
Not a forward proxy · no service discovery · no HTTP/3 · no distributed rate limiting · no WAF.

## Project status & roadmap
Current version, what's next (stretch list), link to CHANGELOG.

## Contributing · License
````

## 3. CLI copy

```text
ferrogate 1.0.0
A small, observable reverse proxy and API gateway.

USAGE:
    ferrogate <COMMAND>

COMMANDS:
    run           Start the proxy
    check         Validate a configuration file and exit
    print-config  Print the effective configuration (secrets redacted)
    version       Print version and build information

OPTIONS (run | check | print-config):
    -c, --config <FILE>      Path to the TOML configuration [env: FERROGATE_CONFIG]
        --log-format <FMT>   Log format: json | pretty [default: json]
        --log-level <LEVEL>  Log filter, e.g. info or ferrogate=debug [default: info]
```
| Situation | Output (stderr) | Exit |
|---|---|---|
| `check` OK | `configuration is valid: 2 upstreams, 3 routes` (stdout) | 0 |
| `check` invalid | rendered diagnostics (§7) then `error: configuration is invalid (N errors)` | 2 |
| missing file | `error: cannot read configuration file '<path>': <os error>` | 2 |
| runtime failure | `error: <message>` | 1 |
| clean shutdown | *(log line `shutdown_complete`)* | 0 |

## 4. Proxy error messages (exact; JSON `error.message`)

| `code` | HTTP | `message` |
|---|---|---|
| `no_route` | 404 | No route matches this request. |
| `unauthorized` | 401 | Authentication is required or the credentials are invalid. |
| `rate_limited` | 429 | Too many requests. Retry later. |
| `body_too_large` | 413 | The request body exceeds the allowed size. |
| `headers_too_large` | 431 | The request headers exceed the allowed size. |
| `uri_too_long` | 414 | The request URI is too long. |
| `bad_request` | 400 | The request could not be understood. |
| `method_not_allowed` | 405 | This method is not supported by the gateway. |
| `no_healthy_backend` | 503 | No healthy backend is available. Retry later. |
| `bad_gateway` | 502 | The gateway could not get a valid response from the upstream service. |
| `upstream_timeout` | 504 | The upstream service did not respond in time. |
| `internal_error` | 500 | The gateway encountered an internal error. |

## 5. Log catalog (field `event`; JSON logs; messages are stable — dashboards/alerts may match on `event`)

| `event` | Level | Message | Extra fields |
|---|---|---|---|
| `startup` | info | ferrogate starting | `version, git_sha, config_path` |
| `config_loaded` | info | configuration loaded | `upstreams, routes, generation` |
| `listener_bound` | info | listening | `listener, addr` |
| `admin_nonloopback_bind` | warn | admin plane is bound to a non-loopback address | `addr` |
| `backend_health_changed` | info/warn | backend health changed | `upstream, backend, from, to` |
| `breaker_state_changed` | warn/info | circuit breaker state changed | `upstream, backend, from, to` |
| `no_healthy_backend` | warn | no eligible backend (logged once per transition) | `upstream` |
| `upstream_connect_error` | warn *(sampled)* | failed to connect to backend | `upstream, backend, error_kind` |
| `tls_handshake_failed` | debug/warn *(rate-limited)* | TLS handshake failed | `reason` (no peer data beyond IP) |
| `cert_reloaded` | info | TLS certificate reloaded | `not_after` |
| `config_reload_applied` | info | configuration reloaded | `generation, changed, restart_required` |
| `config_reload_failed` | error | configuration reload rejected; keeping previous configuration | `errors` (count) |
| `admin_auth_failed` | warn *(rate-limited)* | admin authentication failed | `client_ip` |
| `shutdown_initiated` | info | shutdown signal received | `signal` |
| `shutdown_draining` | info | draining connections | `in_flight, deadline_s` |
| `shutdown_forced_close` | warn | closing connections at drain deadline | `count` |
| `shutdown_complete` | info | shutdown complete | `duration_ms` |
| `task_panicked` | error | task panicked | `task` (no payload with secrets) |

Never log: request/response bodies, `Authorization`/`Cookie`/API-key headers, query strings (unless `log_query`), TLS key material, admin token.

## 6. Startup/ops text

- Banner: **none** (no ASCII art; logs only).
- Non-loopback admin warning: *"admin plane is bound to a non-loopback address; ensure network access is restricted"*.
- Drain hint in docs: *"Set your orchestrator's termination grace period above `server.drain_timeout`."*

## 7. Config diagnostics style

```text
error: unknown key `algoritm` in [[upstreams]]
  --> ferrogate.toml:12:1
   |
12 | algoritm = "round_robin"
   | ^^^^^^^^
   = hint: did you mean `algorithm`? valid values: round_robin, least_connections, weighted_round_robin
```
Rules: one error block per problem; show file:line:col and the offending line; always include a **hint** (valid values, example, or doc link); sort by position; summary line `error: configuration is invalid (N errors)`.

## 8. Docs map (public) and one-line purpose

| File | Purpose |
|---|---|
| `README.md` | What it is, quick start, verified features |
| `docs/architecture.md` | Components, request lifecycle, concurrency model (Mermaid) |
| `docs/configuration.md` | Every key: type, default, validation, example |
| `docs/admin-api.md` | Admin endpoints, auth, examples |
| `docs/observability.md` | Metrics catalog, logs, example PromQL, alerts |
| `docs/tls.md` | Certificates, ALPN, reload |
| `docs/operations.md` | Signals, deploys, Kubernetes/systemd notes |
| `docs/security.md` | Threat model summary, controls, how they're tested |
| `docs/testing.md` | Strategy, how to run, fuzzing |
| `docs/performance.md` | Methodology + raw results + caveats |
| `docs/adr/` | Decision records |

## 9. Templates

**Commit examples:** see AGENTS §7.3. Release commit: `chore(release): prepare 0.2.0`.

**Pull request template (`.github/pull_request_template.md`)**
```markdown
## Summary
What changes and why (2–4 sentences).

## Changes
- …

## Verification
- [ ] `cargo fmt --check` · `cargo clippy -D warnings` · `cargo nextest run`
- [ ] `cargo deny check` · `cargo audit`
- [ ] Tests added/updated · docs updated
- Evidence: <commands/outputs or test names>

## Risks / follow-ups
…
```

**PR description for a phase:** Goal · Requirements covered (FR-xx) · Commit list · Evidence for each exit criterion · Known limitations · Not included.

**Release notes template:** `## vX.Y.Z — YYYY-MM-DD` · Highlights (≤ 5 bullets, verified features only) · Added/Changed/Fixed/Security · Upgrade notes · Checksums.

**Bug report issue form fields:** version/commit · OS/arch · config (redacted) · expected vs actual · logs (redacted) · reproduction.
**Feature request fields:** problem · proposed behavior · alternatives · willingness to contribute.

**CHANGELOG:** Keep a Changelog 1.1 format; Unreleased at top; entries reference PR numbers.

## 10. Demo walkthrough copy (`scripts/demo.sh` prints these headings)

1. `# 1/5 Load balancing — 3 backends, watch distribution`
2. `# 2/5 Failover — stopping backend-2, traffic continues`
3. `# 3/5 Circuit breaker — flaky backend trips and recovers`
4. `# 4/5 Rate limiting — burst then 429 with Retry-After`
5. `# 5/5 Graceful shutdown — in-flight request completes`

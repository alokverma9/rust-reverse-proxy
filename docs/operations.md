# Operations Guide

This guide covers signal handling, graceful shutdown, zero-downtime configuration reloads, and running Ferrogate under Kubernetes or `systemd`.

## Signals

| Signal | Behavior |
|---|---|
| `SIGTERM` | Initiates graceful shutdown and connection draining. |
| `SIGINT` | Initiates graceful shutdown and connection draining (Ctrl+C). |
| `SIGHUP` | Reloads configuration from disk (and TLS certificates when `tls.reload_on_sighup = true`). |

Sending a **second** `SIGTERM` or `SIGINT` while draining aborts the drain wait and exits immediately with status `1`.

## Graceful shutdown and draining

When Ferrogate receives `SIGTERM` or `SIGINT`, it executes the following sequence:

1. Logs `shutdown_initiated` and flips `GET /readyz` to `503 Service Unavailable` (`"status": "draining", "draining": true`).
2. Cancels and closes the HTTP and HTTPS data-plane accept loops so new TCP connections are refused while existing connections continue.
3. Signals active HTTP/1.1 and HTTP/2 connections to drain (`Connection: close` after the current response completes; HTTP/2 `GOAWAY` followed by active stream completion; idle keep-alive connections closed immediately).
4. Waits up to `server.drain_timeout` (default `30s`) for all watched connections to finish.
5. If connections remain open at the deadline, cancels stragglers, increments `ferrogate_shutdown_forced_closes_total`, and logs `shutdown_forced_close`.
6. Stops background tasks (health checkers, rate-limit GC, admin server), logs `shutdown_complete`, and exits `0`.

> Set your orchestrator's termination grace period above `server.drain_timeout`.

## Zero-downtime configuration reload

Configuration can be reloaded without restarting the process via either:

- `SIGHUP` (`kill -HUP <pid>`)
- `POST /admin/v1/config/reload` (bearer-token authenticated on the admin plane)

Each reload executes `load → validate → build → swap`:

1. Reads and parses the startup configuration file (up to 1 MiB) and runs full semantic validation.
2. If any error occurs, increments `ferrogate_config_reloads_total{result="rejected"}`, logs `config_reload_failed`, and **keeps serving the previous configuration** (the admin endpoint returns `422 Unprocessable Entity` with structured diagnostics).
3. Builds a new `RuntimeState` snapshot and reuses shared atomic backend state (`health`, `circuit_breaker`, `inflight`) for unchanged `(upstream, url)` pairs so health streaks and tripped breakers are not reset.
4. Reloads TLS certificates from disk when `[tls]` is active (respecting `tls.reload_on_sighup` for `SIGHUP`).
5. Swaps the active snapshot atomically via `ArcSwap` (`0` failed requests for in-flight traffic), reconciles active health-checker tasks (cancels removed/changed upstreams, starts new ones, keeps unchanged ones), increments `ferrogate_config_reloads_total{result="applied"}`, and logs `config_reload_applied`.

### What requires a restart

Changes to listener sockets, connection/protocol builders, admin auth bindings, or global logging initialization cannot be applied dynamically and are reported in the `restart_required` field of `/admin/v1/config/reload` (and logged as warnings):

- `server.listen`, `server.max_connections`, `server.header_read_timeout`, `server.keep_alive_timeout`, `server.http2.*`
- `tls` (enabling/disabling TLS or changing `tls.listen`, `tls.cert_file`, `tls.key_file`, `tls.min_version`, `tls.handshake_timeout`, `tls.reload_on_sighup`)
- `admin.listen`, `admin.auth_token_env`, `admin.auth_token_file`
- `logging.format`, `logging.level`

Rotating TLS certificate/key files in place at the existing `cert_file`/`key_file` paths **is** hot-reloadable without a restart.

## Kubernetes deployment guidance

Because kube-proxy / Ingress endpoint removal is asynchronous with pod `SIGTERM` delivery, pair `/readyz` with a short `preStop` delay so upstream load balancers stop sending new connections before Ferrogate closes its listening socket:

```yaml
spec:
  terminationGracePeriodSeconds: 45 # preStop (5s) + server.drain_timeout (30s) + margin
  containers:
    - name: ferrogate
      image: ghcr.io/<owner>/ferrogate:latest
      args: ["run", "--config", "/etc/ferrogate/ferrogate.toml"]
      ports:
        - name: http
          containerPort: 8080
        - name: admin
          containerPort: 9090
      readinessProbe:
        httpGet:
          path: /readyz
          port: admin
        periodSeconds: 5
        failureThreshold: 2
      livenessProbe:
        httpGet:
          path: /healthz
          port: admin
        periodSeconds: 10
      lifecycle:
        preStop:
          exec:
            command: ["/bin/sh", "-c", "sleep 5"]
```

Notes:

- Keep `terminationGracePeriodSeconds` strictly greater than `preStop` + `server.drain_timeout` so Kubernetes does not send `SIGKILL` before draining completes.
- If the admin plane binds a non-loopback interface inside the pod for probe scraping, configure `admin.auth_token_env` or `admin.auth_token_file` (`/healthz` stays unauthenticated for `livenessProbe`, while `/readyz` and `/metrics` require the bearer token on non-loopback binds).

## systemd unit example

```ini
[Unit]
Description=Ferrogate reverse proxy and API gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=ferrogate
Group=ferrogate
ExecStartPre=/usr/local/bin/ferrogate check --config /etc/ferrogate/ferrogate.toml
ExecStart=/usr/local/bin/ferrogate run --config /etc/ferrogate/ferrogate.toml
ExecReload=/bin/kill -HUP $MAINPID
KillSignal=SIGTERM
TimeoutStopSec=40s
Restart=on-failure
RestartSec=2s
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadOnlyPaths=/etc/ferrogate

[Install]
WantedBy=multi-user.target
```

Set `TimeoutStopSec` above `server.drain_timeout` (`40s` for the default `30s` drain timeout) so `systemd` allows clean draining before sending `SIGKILL`.

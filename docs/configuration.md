# Configuration Reference

Ferrogate is configured via a single TOML file (maximum size 1 MiB, UTF-8). Unknown keys are rejected.
Secrets are never stored inline in the config file; use `*_env` or `*_file` indirection.

Types used below:
- `dur`: humantime duration string (e.g. `"500ms"`, `"5s"`, `"2m"`).
- `addr`: `ip:port` socket address (e.g. `"0.0.0.0:8080"`).
- `cidr`: IP CIDR range (e.g. `"10.0.0.0/8"`).
- `bytes`: unsigned integer byte count.

## `[server]`

| Key | Type | Default | Validation | Example |
|---|---|---|---|---|
| `listen` | `addr` | `"0.0.0.0:8080"` | Valid socket addr; distinct from `tls.listen` and `admin.listen` | `"0.0.0.0:8080"` |
| `max_connections` | `u32` | `10000` | Concurrent data-plane connection cap | `10000` |
| `header_read_timeout` | `dur` | `"10s"` | `(0, 1h]` | `"10s"` |
| `keep_alive_timeout` | `dur` | `"60s"` | `(0, 1h]` | `"60s"` |
| `max_header_bytes` | `bytes` | `16384` | Unsigned integer | `16384` |
| `max_uri_bytes` | `bytes` | `8192` | Unsigned integer | `8192` |
| `trusted_proxies` | `[cidr]` | `[]` | Valid CIDRs; `0.0.0.0/0` and `::/0` rejected | `["10.0.0.0/8"]` |
| `preserve_host` | `bool` | `false` | Boolean | `false` |
| `add_via` | `bool` | `false` | Boolean | `false` |
| `drain_timeout` | `dur` | `"30s"` | `(0, 10m]` | `"30s"` |
| `http2.max_concurrent_streams` | `u32` | `128` | `1..=1000` | `128` |
| `http2.max_header_list_size` | `bytes` | `16384` | `1024..=16777216` | `16384` |

## `[tls]` (optional)

| Key | Type | Default | Validation | Example |
|---|---|---|---|---|
| `listen` | `addr` | `"0.0.0.0:8443"` | Distinct from `server.listen` and `admin.listen` | `"0.0.0.0:8443"` |
| `cert_file` | `path` | *(required)* | Readable PEM certificate chain | `"certs/server.crt"` |
| `key_file` | `path` | *(required)* | Readable PEM private key (warns if group/world-readable) | `"certs/server.key"` |
| `min_version` | `string` | `"1.2"` | `"1.2"` or `"1.3"` | `"1.2"` |
| `handshake_timeout` | `dur` | `"10s"` | `(0, 1h]` | `"10s"` |
| `reload_on_sighup` | `bool` | `true` | Boolean | `true` |

## `[admin]`

| Key | Type | Default | Validation | Example |
|---|---|---|---|---|
| `listen` | `addr` | `"127.0.0.1:9090"` | Non-loopback requires a token source | `"127.0.0.1:9090"` |
| `auth_token_env` | `string` | *(unset)* | `^[A-Z_][A-Z0-9_]*$`; mutually exclusive with `auth_token_file`; token ≥ 32 chars | `"FERROGATE_ADMIN_TOKEN"` |
| `auth_token_file` | `path` | *(unset)* | Readable file; mutually exclusive with `auth_token_env`; token ≥ 32 chars | `"/run/secrets/admin_token"` |

## `[logging]`

| Key | Type | Default | Validation | Example |
|---|---|---|---|---|
| `format` | `string` | `"json"` | `"json"` or `"pretty"` | `"json"` |
| `level` | `string` | `"info"` | Valid `EnvFilter` directive (`RUST_LOG` overrides) | `"info"` |
| `access_log` | `bool` | `true` | Boolean | `true` |
| `log_query` | `bool` | `false` | Boolean | `false` |

## `[defaults.timeouts]` & `[defaults.limits]`

| Key | Type | Default | Validation | Example |
|---|---|---|---|---|
| `defaults.timeouts.connect` | `dur` | `"3s"` | `(0, 1h]`; `<= total` if `total` is set | `"3s"` |
| `defaults.timeouts.response_header` | `dur` | `"30s"` | `(0, 1h]` | `"30s"` |
| `defaults.timeouts.idle` | `dur` | `"60s"` | `(0, 1h]` | `"60s"` |
| `defaults.timeouts.total` | `dur` | *(unset)* | `(0, 1h]` | `"120s"` |
| `defaults.limits.max_request_body_bytes` | `bytes` | `10485760` | `1..=1073741824` (1 GiB) | `10485760` |

## `[[upstreams]]`

| Key | Type | Default | Validation | Example |
|---|---|---|---|---|
| `name` | `string` | *(required)* | Unique, `^[a-z0-9][a-z0-9_-]{0,62}$` | `"api"` |
| `algorithm` | `string` | `"round_robin"` | `"round_robin"`, `"least_connections"`, `"weighted_round_robin"` | `"least_connections"` |
| `backends[].url` | `string` | *(required)* | `http://` or `https://`, host + optional port, no userinfo/path/query/fragment, unique per upstream | `"http://10.0.0.11:3000"` |
| `backends[].weight` | `u32` | `1` | `1..=1000` (warns if algorithm is not `weighted_round_robin`) | `10` |
| `timeouts.*` | `dur` | *(inherit)* | Same as `[defaults.timeouts]` | `"5s"` |
| `pool.idle_per_host` | `u32` | `32` | `0..=1024` | `32` |
| `pool.idle_timeout` | `dur` | `"90s"` | `(0, 1h]` | `"90s"` |
| `tls.ca_file` | `path` | *(system/webpki)* | Optional extra CA bundle for HTTPS backends | `"certs/ca.pem"` |
| `tls.server_name` | `string` | *(backend host)* | Optional SNI/verification override | `"api.internal"` |
| `health_check.path` | `string` | `"/healthz"` | Starts with `/`, no whitespace/control chars | `"/healthz"` |
| `health_check.interval` | `dur` | `"5s"` | `(0, 1h]` | `"5s"` |
| `health_check.timeout` | `dur` | `"2s"` | `(0, 1h]`, strictly `< interval` | `"2s"` |
| `health_check.rise` | `u8` | `2` | `1..=10` | `2` |
| `health_check.fall` | `u8` | `3` | `1..=10` | `3` |
| `health_check.expected_status` | `string` | `"200-299"` | Status codes or ranges in `100..=599` | `"200-299"` |
| `health_check.start_healthy` | `bool` | `true` | Boolean | `true` |
| `circuit_breaker.failure_threshold` | `u32` | `5` | `>= 1` | `5` |
| `circuit_breaker.open_duration` | `dur` | `"30s"` | `(0, 1h]` | `"30s"` |
| `circuit_breaker.success_threshold` | `u32` | `2` | `>= 1` | `2` |
| `circuit_breaker.half_open_max_probes` | `u32` | `1` | `>= 1` | `1` |
| `circuit_breaker.failure_statuses` | `[u16]` | `[502, 503, 504]` | Each status in `500..=599` | `[502, 503, 504]` |
| `retry.max_attempts` | `u8` | `2` | `1..=3` | `2` |
| `retry.methods` | `[string]` | `["GET", "HEAD", "OPTIONS"]` | Subset of `GET`, `HEAD`, `OPTIONS` | `["GET", "HEAD"]` |

## `[[routes]]`

| Key | Type | Default | Validation | Example |
|---|---|---|---|---|
| `name` | `string` | *(required)* | Unique, `^[a-z0-9][a-z0-9_-]{0,62}$` | `"api"` |
| `host` | `string` | *(any)* | Lowercase DNS name or leading `*.` wildcard; unique `(host, path_prefix)` | `"api.example.com"` |
| `path_prefix` | `string` | `"/"` | Starts with `/`, no `//`, no `..`, no `?`/`#`, no trailing `/` unless `/` | `"/v1"` |
| `upstream` | `string` | *(required)* | Must reference an existing upstream | `"api"` |
| `strip_prefix` | `string` | *(unset)* | Segment-boundary prefix of `path_prefix` | `"/v1"` |
| `rewrite_prefix` | `string` | *(unset)* | Valid path prefix starting with `/` | `"/api/v1"` |
| `max_request_body_bytes` | `bytes` | *(inherit)* | `1..=1073741824` (1 GiB) | `1048576` |
| `timeouts.*` | `dur` | *(inherit)* | Same as `[defaults.timeouts]` | `"5s"` |
| `rate_limit.requests_per_second` | `u32` | *(unset)* | `1..=1000000` | `100` |
| `rate_limit.burst` | `u32` | `= rps` | `>= 1` | `200` |
| `rate_limit.key` | `string` | `"client_ip"` | `"client_ip"` or `"header:<Header-Name>"` | `"client_ip"` |
| `rate_limit.max_tracked_keys` | `u32` | `100000` | `1000..=10000000` | `100000` |
| `auth.type` | `string` | *(unset)* | `"api_key"` | `"api_key"` |
| `auth.header` | `string` | `"X-Api-Key"` | Valid HTTP header token, not `Host` or hop-by-hop | `"X-Api-Key"` |
| `auth.keys[].name` | `string` | *(required)* | Non-empty, unique within route | `"partner-a"` |
| `auth.keys[].sha256` | `string` | *(required)* | 64 hexadecimal characters | `"e3b0c442..."` |
| `transform.request_headers.{set,add,remove}` | `map`/`list` | `{}`/`[]` | Valid HTTP header names/values; forbids `Host`, `Content-Length`, `Transfer-Encoding`, hop-by-hop | `set = { "X-Gateway" = "ferrogate" }` |
| `transform.response_headers.{set,remove}` | `map`/`list` | `{}`/`[]` | Same header name/value rules | `remove = ["Server"]` |

## Routing & load-balancing semantics

- **Path normalization:** Before route matching and forwarding, Ferrogate decodes percent-encoded unreserved characters (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`), collapses consecutive slashes (`//`) and `.` segments, and rejects NUL bytes, control characters, malformed percent-encodings, and `..` traversal segments with `400 Bad Request`. The normalized path is forwarded upstream.
- **Route precedence:** Routes are matched by host tier first (`exact` host → single-label `*.domain` wildcard → any host), then by longest `path_prefix` on a segment boundary (`/api` matches `/api` and `/api/v1`, never `/apix`). Unmatched requests return `404 Not Found` (`no_route`).
- **Load balancing:**
  - `round_robin`: lock-free wrapping atomic cursor over eligible backends.
  - `least_connections`: picks the eligible backend with the fewest active in-flight requests (held until response body completion or cancellation), using a rotating tie-break to avoid herding.
  - `weighted_round_robin`: lock-free smooth weighted round-robin based on `backends[].weight`.

## Gateway policy semantics

Policies execute in strict order after route matching: **`auth` → `rate_limit` → `transform`**. A failure in an earlier stage short-circuits the request before later stages run (for example, unauthenticated requests return `401 Unauthorized` without consuming rate-limit quota).

- **API-key authentication (`[routes.auth]`):** Reads the configured credential header (default `X-Api-Key`), computes its SHA-256 digest, and compares against every configured `sha256` entry in constant time (`subtle::ConstantTimeEq`). Missing or invalid credentials return `401 Unauthorized` and are logged without secret material.
- **Rate limiting (`[routes.rate_limit]`):** Uses a per-route GCRA limiter (`governor`). With `key = "client_ip"`, Ferrogate resolves the client IP by walking `X-Forwarded-For` right-to-left only when the immediate TCP peer is in `server.trusted_proxies` (untrusted peers' `X-Forwarded-For` headers are ignored), and aggregates IPv6 addresses to `/64`. With `key = "header:<Name>"`, requests are partitioned by the header value. Tracked keys are bounded by `max_tracked_keys` with periodic `retain_recent()` sweeps and a shared-bucket fallback at the cap. Exceeded limits return `429 Too Many Requests` with `Retry-After`.
- **Transformations (`[routes.transform]`, `strip_prefix`, `rewrite_prefix`):** Path rewriting (`strip_prefix` followed by `rewrite_prefix`) runs before forwarding. Request header `remove`/`set`/`add` mutations run *after* hop-by-hop and `Connection`-nominated header stripping and forwarding-header injection; response header `remove`/`set` mutations run after response hop-by-hop stripping. Touching `Host`, `Content-Length`, or hop-by-hop headers is rejected by config validation.


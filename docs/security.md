# Security Architecture & Hardening

Ferrogate is designed as a memory-safe, fail-closed reverse proxy and API gateway. This document summarizes the trust boundaries, protocol defenses, resource bounds, and verification mechanisms enforced in the codebase.

## Trust boundaries

| Actor | Trust level | Notes |
|---|---|---|
| Internet clients | Untrusted | All headers, paths, framing, and TLS handshakes are validated and bounded |
| `server.trusted_proxies` peers | Limited trust | Trusted solely to supply `X-Forwarded-For` hops outside the configured CIDRs |
| Upstream backends | Semi-trusted | Responses are parsed by `hyper`, hop-by-hop headers stripped, and header/body sizes and timeouts enforced |
| Admin API operators | Authenticated | Loopback-only by default; bearer token required for all `/admin/v1/*` routes and non-loopback binds |

## Request integrity and smuggling defenses

- **HTTP/1.1 framing:** Inbound requests are parsed by `hyper` (`ignore_invalid_headers = false`, `header_read_timeout`, `max_headers = 101`, `max_buf_size >= 8 KiB`). Ambiguous `Content-Length` values, malformed `Transfer-Encoding` lists (such as `chunked, identity` or whitespace before `:`), and obsolete line folding (`obs-fold`) are rejected with `400 Bad Request` before reaching any backend. When both `Content-Length` and `Transfer-Encoding: chunked` appear on a request, `hyper` strips `Content-Length` per RFC 9112 §6.3, decodes strictly as chunked, forces `Connection: close`, and Ferrogate never forwards both framing headers upstream.
- **`Host` and `:authority` validation:** HTTP/1.x requests must supply exactly one valid `Host` authority (`400` on missing, duplicate, whitespace, userinfo `@`, or invalid port). HTTP/2 requests require `:authority` or `Host`, and reject mismatches between them with `400`.
- **No open-proxy behavior:** `CONNECT` requests return `405 Method Not Allowed`. Absolute-form URIs (`GET http://other.example/path HTTP/1.1`) are routed strictly by `Host` and path rules to configured upstreams and never dial the URI's authority.
- **Path normalization:** Before route matching and forwarding, paths are normalized by decoding only RFC 3986 unreserved percent-escapes, collapsing `//` and `.` segments, preserving reserved percent-encodings such as `%2F` without decoding them into path separators, and rejecting NUL bytes, control characters, malformed percent-escapes, and `..` traversal segments with `400 Bad Request`.
- **Header sanitization order:** Hop-by-hop headers (RFC 9110 §7.6.1) and any header nominated in `Connection` are stripped *before* Ferrogate appends `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Request-Id`, and `Via`. Route header transforms forbid setting or removing `Host`, `Content-Length`, and hop-by-hop headers.
- **Client-IP resolution:** Inbound `X-Forwarded-For` headers are discarded unless the TCP peer is inside `server.trusted_proxies`; when trusted, Ferrogate walks right-to-left and selects the first untrusted hop.

## Availability and resource bounds

Every unbounded input or in-memory map is capped with a documented default:

| Resource | Enforcement | Default |
|---|---|---|
| Concurrent data-plane connections | `Semaphore` acquired before `accept()` | `10_000` |
| Inbound request headers | `hyper` + `ProxyHandler` check (`431`) | `16 KiB` / `100` headers |
| Inbound request URI | Pre-route check (`414`) | `8 KiB` |
| Inbound request body | `http_body_util::Limited` (`413`) | `10 MiB` (per-route override) |
| Upstream response headers | `hyper` client buffer + post-response check (`502`) | `16 KiB` / `100` headers |
| HTTP/2 concurrent streams | `hyper` HTTP/2 `SETTINGS_MAX_CONCURRENT_STREAMS` | `128` |
| HTTP/2 header list size | `hyper` HTTP/2 `SETTINGS_MAX_HEADER_LIST_SIZE` | `16 KiB` |
| HTTP/2 stream resets (Rapid Reset) | `max_pending_accept_reset_streams` / `max_local_error_reset_streams` | `20` / `256` |
| HTTP/2 keep-alive pings | `keep_alive_interval` + `keep_alive_timeout` | `keep_alive_timeout / 2` / `60s` |
| Slowloris defenses | `header_read_timeout`, `tls.handshake_timeout`, body `idle` | `10s` / `10s` / `60s` |
| Upstream idle pool | `pool.idle_per_host` | `32` per host |
| Rate-limiter key table | `max_tracked_keys` + periodic GC + shared fallback bucket | `100_000` keys |
| Active health probes in flight | Per-upstream `Semaphore` | `8` |
| Pre-response retries | Idempotent body-less requests only | `2` (cap `3`) |
| Admin request body | `tower_http::limit::RequestBodyLimitLayer` | `64 KiB` |
| Configuration file size | Bounded read before TOML parse | `1 MiB` |
| Structured log field length | `sanitize_log_field` (control-char escape + truncation) | `2 KiB` per field |

## TLS and cryptography

- **TLS implementation:** Uses `rustls` with the explicit `ring` cryptographic provider (no OpenSSL or C TLS dependencies).
- **Inbound TLS:** Enforces TLS 1.2+ by default (configurable `min_version = "1.3"`), advertises only `h2` and `http/1.1` ALPN protocols, enforces `handshake_timeout`, warns on group/world-readable private keys, and refuses world-writable private key files (`mode & 0o002 != 0`).
- **Upstream TLS:** Certificate chain and hostname verification are always enabled (`webpki-roots` plus optional `ca_file` and `server_name`); there is no insecure verification-skip option and no plaintext fallback.

## Authentication, secrets, and observability

- **Admin plane isolation:** Defaults to `127.0.0.1:9090`. Binding a non-loopback address without `auth_token_env` or `auth_token_file` (≥ 32 characters) fails startup. All `/admin/v1/*` routes always require bearer-token auth; `/readyz` and `/metrics` require auth on non-loopback listeners. Admin responses disable CORS and set `Cache-Control: no-store`.
- **Constant-time verification:** Admin bearer tokens and SHA-256 API-key digests are compared using `subtle::ConstantTimeEq`. API keys are stored only as SHA-256 hex digests in configuration.
- **Secret redaction:** Sensitive runtime values are wrapped in `Secret<T>` (redacted `Debug` and `Serialize`). `ferrogate print-config` and `GET /admin/v1/config` redact credential digests. Access logs omit request/response bodies, `Authorization` headers, cookies, and query strings by default (`log_query = false`), escape control characters, and rate-limit auth-failure warnings.
- **Safe error responses:** Data-plane and admin error responses emit structured JSON with `X-Request-Id` and never expose internal backend addresses, OS error strings, or stack traces.

## Static invariants, fuzzing, and supply chain

- **Memory safety and panic discipline:** `#![forbid(unsafe_code)]` is enabled at both library and binary crate roots. Clippy denies `unwrap_used`, `expect_used`, `panic`, `todo`, `dbg_macro`, `print_stdout`, and `print_stderr` in all non-test code.
- **Verification suites:** Security controls are covered by dedicated regression suites in `tests/security_smuggling.rs`, `tests/security_routing_spoofing.rs`, and `tests/security_admin_dos.rs`, plus `libFuzzer` targets in `fuzz/fuzz_targets/` (`config_parse`, `header_sanitize`, `path_normalize`, `route_match`).
- **Supply chain:** `Cargo.lock` is committed and CI builds with `--locked`. `cargo deny` (advisories, licenses, bans, sources), `cargo audit`, and `gitleaks` run in CI; all GitHub Actions are pinned by commit SHA with minimal `contents: read` permissions. (Note: `humantime 2.4.0`, pulled in transitively via `humantime-serde 1.1.1`, carries RustSec advisory `RUSTSEC-2026-0542` as unmaintained with no upstream fix available; no security vulnerability is affected.)

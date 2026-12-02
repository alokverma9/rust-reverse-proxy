# SECURITY — Ferrogate security specification

> **Visibility:** PRIVATE spec. **Part A** is the template for the *public* root `SECURITY.md` (copy it at Phase 0, refine at Phase 11). Everything else feeds `docs/security.md` (public, neutral voice) and the test suite.
> **Rule:** every control has an ID (`SEC-nn`), an owning phase, and a named automated test. A control without a test is not implemented.

---

## Part A — Public `SECURITY.md` template (copy verbatim to repo root, fill placeholders)

```markdown
# Security Policy

## Supported versions
| Version | Supported |
|---|---|
| 1.x (latest minor) | ✅ |
| < 1.0 | ❌ (pre-release) |

## Reporting a vulnerability
Please **do not open a public issue** for security problems.
Use GitHub's **"Report a vulnerability"** (private advisory) on this repository, or email <SECURITY_CONTACT>.
Include: affected version/commit, configuration (redact secrets), reproduction steps or proof of concept, and impact.

**What to expect:** acknowledgement within 3 business days; a status update within 10 business days; coordinated disclosure once a fix is released. This is a volunteer project — there is no bug bounty.

## Scope
In scope: the `ferrogate` binary, container image, and default configuration.
Out of scope: vulnerabilities in third-party backends, misconfiguration that disables documented protections, denial of service requiring resources beyond documented limits.
```

---

## 1. Security goals

1. **Confidentiality:** TLS keys, admin token, API keys never leak (logs, errors, metrics, `print-config`, crash output).
2. **Integrity:** the proxy forwards exactly what policy allows; no request smuggling, no route bypass, no header forgery.
3. **Availability:** the proxy stays up and bounded under abusive clients and failing backends.
4. **Safe defaults:** secure without tuning (loopback admin, TLS ≥ 1.2, strict config, hardened container).

## 2. Assets, actors, trust boundaries

| Asset | Where | Sensitivity |
|---|---|---|
| TLS private key | file on disk → memory | Critical |
| Admin bearer token | env/file → memory | Critical |
| API-key hashes | config/env | High |
| Client traffic (may include credentials) | in transit/in memory | High |
| Config | file | Medium (topology) |
| Proxy availability | runtime | High |

| Actor | Trust |
|---|---|
| Internet client | **Untrusted** |
| Trusted proxy / LB in front (`trusted_proxies`) | Trusted for `X-Forwarded-*` only |
| Backend servers | **Semi-trusted** (can be buggy/compromised: validate responses, strip hop-by-hop, bound sizes/time) |
| Operator / admin API caller | Trusted after authentication |
| Supply chain (crates, actions, images) | **Untrusted until verified** |

Boundaries: Internet → data plane · data plane → backends · operator → admin plane · build pipeline → artifact.

## 3. Control matrix

| ID | Control | Phase | Test (file prefix) |
|---|---|---|---|
| SEC-01 | Reject ambiguous message framing (CL+TE, duplicate/conflicting `Content-Length`, malformed `Transfer-Encoding`); never forward both | 2,11 | `security_smuggling` |
| SEC-02 | Reject invalid header names/values (CR, LF, NUL, obs-fold); config-supplied header values validated | 1,7,11 | `security_header_injection` |
| SEC-03 | Limits: header bytes/count (431), URI (414), body (413) | 4 | `limits_*` |
| SEC-04 | Path normalization before routing **and** forwarding; reject `..`/NUL/encoded traversal; route on normalized path only | 3,11 | `routing_normalization`, `security_path_bypass` |
| SEC-05 | **Not an open proxy:** `CONNECT` → 405; absolute-form authority ignored; upstreams come only from config (no SSRF) | 2,11 | `security_open_proxy` |
| SEC-06 | `Host` handling: exactly one, valid authority; `X-Forwarded-Host` derived from validated Host | 3,11 | `security_host` |
| SEC-07 | Strip hop-by-hop **and** `Connection`-nominated headers *before* adding ours (so `Connection: X-Forwarded-For` can't erase them) | 2 | `proxy_headers_*` |
| SEC-08 | Client-IP derivation only through `trusted_proxies`; untrusted peers' `X-Forwarded-For` discarded | 7 | `ratelimit_clientip` |
| SEC-09 | Inbound `X-Request-Id` accepted only if `[A-Za-z0-9._-]{1,128}` | 2 | `proxy_request_id` |
| SEC-10 | Backend response validated by hyper; strip hop-by-hop; cap response header size | 4 | `limits_response` |
| SEC-11 | Slowloris: `header_read_timeout`, TLS `handshake_timeout`, body `idle` timeout | 2,4,8 | `limits_slowloris` |
| SEC-12 | Connection cap (`max_connections` semaphore before accept) | 2 | `limits_connections` |
| SEC-13 | HTTP/2 abuse: `max_concurrent_streams`, `max_header_list_size`, reset-stream limits (Rapid Reset, CVE-2023-44487 class), keep-alive pings; keep `h2`/`hyper` current | 2,8,11 | `security_h2` |
| SEC-14 | **All maps/queues bounded** (table §6) | 3–10 | `security_bounds` |
| SEC-15 | Rate limiting with key-churn fallback | 7 | `ratelimit_*` |
| SEC-16 | Retry amplification bounded (≤ 3 attempts, idempotent, body-less) | 4 | `retry_*` |
| SEC-17 | Health-check jitter + bounded probe concurrency | 5 | `health_*` |
| SEC-18 | Streaming with bounded buffers; no unbounded channels | 2 | `proxy_streaming` |
| SEC-19 | TLS ≥ 1.2 (1.3-only configurable); rustls default suites; ALPN `h2`,`http/1.1` only | 8 | `tls_protocols` |
| SEC-20 | Key file permission warning/refusal; key material never logged or printed | 8 | `tls_key_handling` |
| SEC-21 | TLS accept errors handled, counted, never panic | 8 | `tls_errors` |
| SEC-22 | Upstream TLS verification mandatory (chain + hostname); **no insecure flag** | 8 | `upstream_tls_*` |
| SEC-23 | No TLS downgrade paths; no plaintext fallback for HTTPS upstream | 8 | `upstream_tls_*` |
| SEC-24 | Admin on loopback by default; non-loopback requires token | 9 | `admin_bind` |
| SEC-25 | Admin bearer token: ≥ 32 chars, constant-time compare (`subtle`), from env/file only | 9 | `admin_auth` |
| SEC-26 | API keys stored as SHA-256 hashes; keys must be high-entropy random (≥ 128-bit); constant-time compare | 7 | `auth_*` |
| SEC-27 | Auth failures logged without secrets, log rate-limited | 7,9 | `auth_logging` |
| SEC-28 | Admin: no CORS, no cookies, JSON only, body limit | 9 | `admin_hardening` |
| SEC-29 | `Secret<T>` redacts `Debug`/`Serialize`; `print-config` & `/admin/v1/config` redacted | 1,9 | `config_redaction` |
| SEC-30 | Logs omit bodies/auth headers/cookies/query strings by default; log-injection-safe (JSON encoding, control chars escaped) | 9 | `logging_*` |
| SEC-31 | Error responses never leak backend addresses, config, stack traces | 2 | `proxy_errors` |
| SEC-32 | `#![forbid(unsafe_code)]`; no `unwrap/expect/panic/todo` in non-test code | 0,11 | `security_static` (script) |
| SEC-33 | Panic isolation + metric + log; process survives task panic | 2,9 | `proxy_panic_isolation` |
| SEC-34 | `cargo deny` + `cargo audit` clean each gate; `Cargo.lock` committed; CI uses `--locked` | 0+ | CI |
| SEC-35 | Workflows: actions pinned by SHA, `permissions` minimal, no untrusted code under `pull_request_target` | 0,13 | review checklist |
| SEC-36 | Dependabot + cooldown (Rust 1.100 `min-publish-age`) evaluated | 0,11 | ADR |
| SEC-37 | Secret scanning (gitleaks) in CI + local hook; test certs generated at runtime, never committed | 0,8 | CI |
| SEC-38 | Container: distroless, non-root, read-only rootfs, caps dropped, pinned base digest | 13 | `docker` checks |
| SEC-39 | Image scan + SBOM + provenance | 13 | CI |
| SEC-40 | Config strictness: unknown keys rejected, size cap, explicit path handling | 1 | `config_*` |
| SEC-41 | Reload is atomic; invalid config never partially applied; reload endpoint authenticated | 10 | `reload_*` |
| SEC-42 | Transform policies cannot set/remove `Host`, `Content-Length`, hop-by-hop headers | 7 | `transform_*` |
| SEC-43 | *(Stretch S1)* cache keyed by method+host+path+`Vary`; never cache responses to requests with `Authorization`/`Cookie` unless configured; honor `no-store` | S1 | `cache_*` |

## 4. HTTP-specific attack notes (implementation guidance)

- **Request smuggling:** hyper's parser rejects most ambiguity; we still **test it** with raw TCP and assert (a) client gets `400`, (b) the backend saw **zero** requests. Never hand-build HTTP/1 framing; never forward the inbound `Transfer-Encoding`.
- **Header handling order:** (1) parse → (2) collect names listed in `Connection` → (3) strip hop-by-hop + those names → (4) set/append our forwarding headers → (5) apply transforms. Reordering breaks SEC-07.
- **Path confusion:** decode only unreserved percent-escapes; treat `%2f`/`%5c` per policy (default: reject as `400`); collapse `//`; resolve dot segments *then* re-check prefix. Forward the normalized path. Add fuzz target.
- **XFF:** if peer ∉ `trusted_proxies` → ignore inbound XFF, set to peer IP. If trusted → take right-most untrusted hop as client.
- **HTTP/2:** configure `max_concurrent_streams` (default 128), `max_header_list_size`, stream reset limits where exposed by hyper's h2 builder (verify names in docs), keep-alive interval/timeout. Test with a raw `h2` client (dev-dependency) that opens/resets streams rapidly; assert the server stays responsive and memory is bounded.
- **Upstream trust:** limit response header size; enforce idle timeout; never follow redirects automatically; never reflect backend error bodies on proxy-generated errors.
- **Timing:** compare secrets only with `subtle::ConstantTimeEq` over fixed-length digests.

## 5. Secrets handling

- Secrets are referenced as `*_env = "VAR"` or `*_file = "/path"` — **never inline in TOML** (validation rejects inline `token = "..."`).
- Loaded into `Secret<String>`/`Secret<Vec<u8>>` (redacted `Debug`, no `Serialize` of value; zeroize on drop where practical).
- TLS key files: warn if mode allows group/other read (Unix); refuse if world-writable.
- CI secrets: none required for build/test; release uses `GITHUB_TOKEN` with scoped permissions.
- Test material: generated by `rcgen` into temp dirs; `.gitignore` + hook + gitleaks block committed keys.
- Panic output/backtraces must not contain secrets (don't put secrets in panic messages; `RUST_BACKTRACE` off in container).

## 6. Resource bounds (SEC-14) — every row needs a config knob, a default, and a test

| Resource | Bound | Default |
|---|---|---|
| Concurrent connections | semaphore | 10 000 |
| Header bytes / count | hyper `max_buf_size`, h2 `max_header_list_size` | 16 KiB / 100 |
| Request body | `Limited` | 10 MiB (per-route override) |
| URI length | check before routing | 8 KiB |
| h2 concurrent streams | h2 setting | 128 |
| Upstream idle conns per host | pool setting | 32 |
| Rate-limit tracked keys | `max_tracked_keys` + GC | 100 000 |
| Health probes in flight | semaphore | 8 per upstream |
| Retry attempts | config | ≤ 3 |
| Admin request body | `tower-http` limit | 64 KiB |
| Config file | read cap | 1 MiB |
| Log line | truncate fields | 2 KiB per field |

## 7. Security Test Catalog (implemented in Phase 11; some earlier)

| Test ID | Scenario | Expected |
|---|---|---|
| T-SM-01 | `Content-Length` + `Transfer-Encoding: chunked` | 400; backend saw 0 requests |
| T-SM-02 | Duplicate `Content-Length` with different values | 400; backend 0 |
| T-SM-03 | `Transfer-Encoding: chunked, identity` / `Transfer-Encoding : chunked` | 400; backend 0 |
| T-SM-04 | Obsolete line folding in headers | 400 |
| T-HI-01 | CRLF in header value via config transform | config validation error |
| T-HI-02 | CRLF in inbound path/query/header (raw TCP) | 400, no log injection |
| T-PB-01 | `/api/../admin`, `/api/%2e%2e/admin`, `//api`, `/api/%00` | normalized or 400; never routed to wrong upstream |
| T-PB-02 | `/apix` vs prefix `/api` | 404 |
| T-OP-01 | `CONNECT example.com:443` | 405 |
| T-OP-02 | Absolute-form `GET http://evil.test/ HTTP/1.1` | routed by Host/path rules, **never** dials `evil.test` |
| T-HO-01 | `Host` missing/duplicate/invalid | 400 |
| T-XF-01 | Spoofed `X-Forwarded-For` from untrusted peer | ignored; rate-limit key = peer IP |
| T-HB-01 | `Connection: X-Forwarded-For, X-Request-Id` | our headers still present upstream |
| T-DS-01 | Slowloris header trickle | closed ≤ `header_read_timeout`; permit freed |
| T-DS-02 | 20 000 idle connections vs cap | cap enforced; proxy still serves new conns after release |
| T-DS-03 | 1 M unique rate-limit keys | tracked ≤ cap; memory bounded |
| T-DS-04 | h2 rapid stream open/reset | server responsive; bounded memory |
| T-DS-05 | Huge header/URI/body | 431 / 414 / 413 |
| T-AD-01 | Admin without/with wrong token (`/admin/v1/*`) | 401; constant-time path |
| T-AD-02 | Admin non-loopback bind without token | startup error |
| T-TL-01 | TLS 1.2 client when `min_version=1.3` | handshake failure |
| T-TL-02 | Upstream cert: unknown CA / expired / wrong hostname | 502; counted |
| T-SC-01 | Logs/metrics/`print-config`/errors contain no secret (canary values) | none found |
| T-ST-01 | `rg "unwrap\(|expect\(|panic!|todo!|unsafe" src` (non-test) | empty (script) |
| T-FZ-01 | Fuzz `config_parse`, `header_sanitize`, `path_normalize`, `route_match` ≥ 10 min | no crash/hang |

## 8. Supply chain

- `cargo deny check` (advisories, licenses, bans, sources) and `cargo audit` at **every phase gate** and weekly in CI.
- Commit `Cargo.lock`; CI uses `--locked`; tools installed with `cargo install --locked <crate>@<version>`.
- Dependabot weekly, grouped; review changelogs for security-relevant crates (`hyper`, `h2`, `rustls`, `tokio`) and bump promptly.
- Evaluate Cargo's dependency **cooldown** (`min-publish-age`) to avoid adopting brand-new releases automatically; record outcome (ADR).
- GitHub Actions: pin by full SHA with a comment of the human-readable tag; minimal `permissions`; no secrets in PR workflows; no `pull_request_target` checkout of PR code.
- Rust root-certificate bundles have had advisories — keep `webpki-roots`/`rustls` current when adding upstream TLS (check RustSec at Phase 8).

## 9. Container & deployment hardening (Phase 13)

Distroless non-root image · `readOnlyRootFilesystem` · drop all capabilities · no shell/package manager · base image pinned by digest · `HEALTHCHECK` against admin `/healthz` · admin port **not** published by default · resource limits in compose/k8s examples · example `NetworkPolicy`/firewall notes in `docs/operations.md`.

## 10. Per-phase security gates

| Phase | Must be green before merge |
|---|---|
| 0 | SEC-32 (forbid), 34, 35, 37 |
| 1 | SEC-29, 40 |
| 2 | SEC-01, 05, 07, 09, 12, 18, 31, 33 |
| 3 | SEC-04, 06, 14 |
| 4 | SEC-03, 10, 11, 16 |
| 5 | SEC-17 |
| 6 | (state-machine correctness; no permit leak) |
| 7 | SEC-08, 15, 26, 27, 42 |
| 8 | SEC-19–23, 37 |
| 9 | SEC-24, 25, 28, 30 |
| 10 | SEC-41 |
| 11 | **All** SEC-nn + catalog §7 |
| 13 | SEC-38, 39 |

## 11. Pre-release security checklist (human + agent)

- [ ] `cargo deny check` · `cargo audit` · `gitleaks detect` clean
- [ ] Catalog §7 all green; fuzzers ≥ 10 min each, no findings open
- [ ] `git ls-files` has no key/cert/env files; `git log --all --name-only` has no private paths
- [ ] Admin plane not exposed in demo compose except via localhost
- [ ] Docker image scanned; runs as non-root; read-only rootfs works
- [ ] README states no unverified security claims (no "secure", "hardened" without evidence — cite the test catalog instead)
- [ ] `SECURITY.md` contact filled; GitHub private vulnerability reporting enabled

## 12. OWASP API Security Top 10 (2023) — relevance map

API2 Broken Authentication → SEC-25/26/27 · API4 Unrestricted Resource Consumption → SEC-03/11–17 · API5 Broken Function-Level Authorization → admin split + SEC-24/25 · API7 SSRF → SEC-05 · API8 Security Misconfiguration → SEC-19/24/38/40 · API10 Unsafe Consumption of APIs → §4 upstream trust.

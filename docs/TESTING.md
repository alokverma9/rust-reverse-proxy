# TESTING — Ferrogate test strategy

> **Visibility:** PRIVATE spec. **Feeds public doc:** `docs/testing.md` (Phase 13).
> **Principle:** a requirement is "done" only when a named automated test proves it, the test fails when the feature is broken (mutation-check mentally or with `cargo-mutants`), and it is deterministic.

---

## 1. Test pyramid & tools

| Layer | Scope | Tooling | Speed target |
|---|---|---|---|
| Unit | Pure logic: header sanitizing, normalization, LB pick, health/breaker state machines, config validation | `#[test]`, `tokio::test`, `proptest`, `insta` | < 5 s total |
| Component | One subsystem with fakes: pool + LB, rate limiter, checker with fake backend | `tokio::test(start_paused = true)` | < 15 s |
| Integration | Real sockets on `127.0.0.1:0`: proxy ↔ `TestBackend` ↔ client | `tests/`, `reqwest` (dev), raw `TcpStream` for malformed HTTP | < 60 s |
| Security | Catalog in SECURITY §7 | raw TCP, `h2` client (dev), `rcgen` | < 60 s |
| Fuzz | Parsers/sanitizers | `cargo-fuzz` (nightly) | manual / nightly CI |
| Load / soak | Throughput, latency, leaks | `oha`, scripts | manual (Phase 12) |
| CLI | Exit codes, output | `assert_cmd`, `insta` | < 10 s |

Runner: **`cargo nextest run`** (+ `cargo test --doc`). Coverage: **`cargo llvm-cov nextest`**.

## 2. Commands

```bash
cargo nextest run --all-features                  # everything except doctests/fuzz/load
cargo test --doc
cargo nextest run -E 'test(/^lb_/)'               # filter by name prefix
cargo llvm-cov nextest --all-features --lcov --output-path lcov.info   # lcov.info is git-ignored
cargo insta review                                # accept snapshot changes deliberately
cargo +nightly fuzz run config_parse -- -max_total_time=600
cargo bench                                       # criterion (never in the quality gate)
bash scripts/check-metrics.sh                     # promtool check metrics against a live proxy
```

## 3. Conventions

- **Naming:** unit tests `fn <behavior>_<condition>_<expected>()`; integration files `tests/<feature>_<aspect>.rs` (e.g. `lb_least_conn.rs`, `breaker_recovery.rs`). Security files `tests/security_*.rs`.
- **No `sleep()` for synchronization.** Use `#[tokio::test(start_paused = true)]` with `tokio::time::advance`, notifications (`Notify`, channels), or poll-until helpers with a hard timeout (`eventually(|| cond, Duration::from_secs(5))`).
- **Ports:** always bind `127.0.0.1:0`; read the actual port back. No fixed ports.
- **No external network.** Loopback only. CI must pass offline except for dependency fetch.
- **Isolation:** each test builds its own proxy + backends; no shared global state; no env var mutation (pass config explicitly).
- **Determinism:** seed any RNG (`proptest` persists failure seeds in `proptest-regressions/` — **commit those files**).
- **Snapshots (`insta`):** only for human-facing text (config diagnostics, error JSON, CLI help). Review each snapshot diff; never blanket-accept.
- **Assertions on side effects:** assert backend-side observations (what the backend actually received), not only the client's view.
- **Test certs:** generated at runtime with `rcgen` into `tempfile` dirs; never commit PEMs.
- **Panics in tests are fine** (`#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]` at crate/test root, with a `// reason:` comment).

## 4. Integration harness (`tests/common/`, built in Phase 2)

```rust
// TestBackend: hyper server on an ephemeral port with programmable behavior
TestBackend::start(Behavior::default()
    .status(200)
    .delay_headers(Duration::from_millis(50))   // slow response head
    .body_chunks(vec!["a", "b", "c"], gap)      // streaming
    .drop_connection_after_headers()            // abrupt close
    .fail_every(3, 503))                        // flaky
    .await
// Observability for assertions
backend.requests()      -> Vec<RecordedRequest>   // method, uri, headers, body bytes
backend.active_conns()  -> usize
backend.set_healthy(false)                         // flips /healthz response (health tests)
backend.kill() / backend.restart()                 // failover tests

// TestProxy: runs the real server with a Config built by a fluent builder
TestProxy::builder().upstream("api", &[&b1, &b2]).algorithm(LeastConnections).route("/api", "api").start().await
proxy.addr(), proxy.admin_addr(), proxy.reload(new_cfg), proxy.shutdown().await

// RawClient: write arbitrary bytes, read response head — for smuggling/malformed tests
RawClient::connect(proxy.addr()).send(b"GET / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n").read_head().await
```

## 5. Coverage & quality thresholds (phase gate)

| Area | Line coverage | Notes |
|---|---|---|
| `config/` | ≥ 90 % | validation rules each have a failing fixture |
| `lb/`, `routing/`, `resilience/`, `health/state.rs`, `policy/` | ≥ 90 % | plus property tests |
| `proxy/`, `server/`, `upstream/` | ≥ 80 % | integration-driven |
| `admin/`, `observability/` | ≥ 80 % | |
| **Overall** | ≥ 80 % | do not game with trivial tests |

Additional gates: `cargo doc` warning-free · `cargo clippy -D warnings` · optional `cargo mutants -p ferrogate --in-diff` on `lb/`, `resilience/`, `policy/` with **no surviving mutants in state-machine transition logic** (document accepted survivors).

## 6. Per-feature test matrix (acceptance, maps to PRD FRs)

| FR | Test files (examples) | Key assertions |
|---|---|---|
| FR-01 | `proxy_passthrough`, `proxy_streaming`, `proxy_headers` | byte equality; first chunk before backend completes; hop-by-hop never forwarded; HEAD/204/304 bodiless |
| FR-02/03 | `lb_round_robin` | exact distribution (single-threaded), ±1 under concurrency |
| FR-04 | `lb_least_conn` | slow backend gets ≤ 20 % of new requests; counter returns to 0 after all complete **and after client aborts** |
| FR-05 | `routing_match`, `routing_normalization` | proptests: normalization idempotent; segment boundary; longest prefix wins |
| FR-06 | `timeouts_*` | 504 on slow head; abort on stalled body; 502 refused; no leaked tasks |
| FR-07 | `ratelimit_*` | burst then 429 with `Retry-After`; per-key isolation; bounded keys |
| FR-08 | `health_*` | detection ≤ `fall × interval`; recovery after `rise`; flap suppression |
| FR-09 | `breaker_*` | legal transitions only; fast-fail without backend contact; half-open probe limit |
| FR-10 | `tls_*` | h1+h2 via ALPN; protocol floor; bad key startup error |
| FR-11 | `shutdown_*` | in-flight completes; new conns refused; exit code 0; drain timeout forces close |
| FR-12 | `metrics_*` | documented series present; labels ⊆ configured; `promtool` passes |
| FR-13 | `logging_*` | one access line per request; canary secrets absent; control chars escaped |
| FR-14 | `config_*`, `cli` | ≥ 25 invalid fixtures with actionable snapshots; exit code 2 |
| FR-15 | `admin_*` | auth matrix; readiness flips on drain |
| FR-16 | `reload_*` | invalid reload keeps old; reload under load → 0 failed requests |
| FR-17 | `retry_*` | only idempotent + body-less + pre-response; different backend each attempt |
| FR-18/19 | `auth_*`, `transform_*` | 401/200 matrix; header/path rewrite table-driven |
| FR-20 | `upstream_tls_*` | CA trust, expiry, hostname mismatch |

## 7. Property-test invariants (proptest)

- **Routing:** `normalize(normalize(p)) == normalize(p)`; result never contains `..`; if `prefix` matches then `p == prefix || p.starts_with(prefix + "/")`; longest prefix wins regardless of declaration order.
- **LB:** `pick ∈ eligible` ∧ `pick == None ⇔ eligible.is_empty()`; RR visits each eligible index within `len` consecutive picks; LC returns an index with minimal in-flight (ties allowed).
- **Health:** state changes only after ≥ `rise`/`fall` consecutive observations; state ∈ legal set.
- **Breaker:** random event/time sequences never admit while Open; HalfOpen in-flight ≤ `half_open_max_probes`; transitions follow the graph in ARCHITECTURE §5.
- **Headers:** after sanitize, no hop-by-hop or `Connection`-nominated header remains; end-to-end headers preserved (multiset equality).
- **Rate limiter:** admitted count over window ≤ `burst + rate × window`.
- **Config:** `parse(print(cfg)) == cfg` for generated valid configs.

## 8. Fuzzing (Phase 11)

Targets in `fuzz/fuzz_targets/`: `config_parse`, `header_sanitize`, `path_normalize`, `route_match`. Requirements: no panics, no hangs (> 1 s per input), no unbounded allocation. Keep a **small** seed corpus in `fuzz/corpus/` (< 1 MB total); add every crash as a regression unit test.

## 9. Load & soak (Phase 12) — method, not marketing

- Tool: `oha` (HTTP/1.1 and h2), fixed durations (30–60 s warm + measure), concurrency sweep 32/128/512.
- Same backend direct vs through proxy; pin CPU governor/affinity if possible; record: CPU model, cores, RAM, kernel, `ulimit -n`, Rust/oha versions, git SHA, config used.
- Report p50/p90/p99/p99.9, RPS, non-2xx count, CPU%, RSS. Run ≥ 3 times; report median and spread.
- Soak ≥ 30 min with backend kills and reloads; assert flat RSS, fd count, tokio task count (expose a debug gauge or use `/proc`).
- **Never** compare to Nginx/Envoy unless configured equivalently and the exact configs are published.

## 10. CI (GitHub Actions) — jobs

| Job | Steps |
|---|---|
| `lint` | `cargo fmt --check` · `cargo clippy --all-targets --all-features -D warnings` · `taplo fmt --check` · `typos` |
| `test` | `cargo nextest run --all-features` · `cargo test --doc` (Linux; add macOS later if cheap) |
| `docs` | `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` |
| `coverage` | `cargo llvm-cov nextest` → enforce thresholds (script) → upload artifact |
| `security` | `cargo deny check` · `cargo audit` · `gitleaks` (weekly + PR) |
| `msrv` | build with pinned toolchain (same as `test` while MSRV = pinned) |
| `fuzz-smoke` *(nightly schedule)* | each target 60 s |
| `release` *(tags)* | see TASKS P13-T3 |

## 11. Flaky-test policy

A flaky test is a bug in the test or the code. Never `#[ignore]` or add retries to hide it. Reproduce with `cargo nextest run --stress-count 200 -E 'test(name)'` (or the flag available in the pinned nextest), fix the cause (usually missing synchronization), add a note to `TRACK.md`.

## 12. Per-phase test gates

| Phase | New tests that must exist and pass |
|---|---|
| 0 | smoke test; CI green |
| 1 | config fixtures + snapshots, CLI exit codes, examples validate |
| 2 | passthrough, streaming proof, error mapping, abort-safety |
| 3 | routing proptests, RR/LC distribution, concurrency counters |
| 4 | timeout/limit/retry matrices with paused time, slowloris |
| 5 | failover/recovery/flap tests |
| 6 | breaker table + proptests + e2e |
| 7 | rate-limit/auth/transform/XFF spoofing tests, key-churn bound |
| 8 | TLS protocol/ALPN/verification matrix |
| 9 | metrics presence/cardinality, admin auth, log redaction |
| 10 | drain, forced close, reload under load, no task leak |
| 11 | entire security catalog, fuzz runs |
| 12 | benchmark harness reproducible; soak flat |
| 13 | fresh-clone audit, compose demo smoke script |

# Ferrogate Performance & Benchmarking

> **Status:** Measured on commit `cb99aaf` / baseline `35be57e` (`perf/phase-12-benchmarking`).
> All numbers below were measured locally on loopback with [`scripts/load-test.sh`](../scripts/load-test.sh) and [`scripts/soak-test.sh`](../scripts/soak-test.sh) using [`examples/bench_backend.rs`](../examples/bench_backend.rs).

---

## 1. Test Environment

| Property | Value |
|---|---|
| CPU | `Intel(R) Core(TM) i7-8650U CPU @ 1.90GHz` (4 cores / 8 threads) |
| CPU governor | `powersave` |
| RAM | `15,721,096 KiB` (~15 GiB) |
| Kernel / OS | Linux `7.0.0-44-generic` (`x86_64`) |
| `ulimit -n` | `524288` (soft & hard) |
| Rust toolchain | `rustc 1.100.0 (0ef1bc386 2026-11-09)` |
| Load generator | `oha 1.17.0` |

---

## 2. Methodology & Caveats

1. **Deterministic backend:** [`examples/bench_backend.rs`](../examples/bench_backend.rs) serves a pre-allocated 3-byte `ok\n` (`text/plain`) body over HTTP/1.1 and HTTP/2 (`TCP_NODELAY` enabled). Two backend instances run behind Ferrogate in `proxy-*` modes.
2. **Proxy configuration:** `access_log = false`, `level = "warn"`, `max_connections = 4096`, `idle_per_host = 512`, `server.http2.max_concurrent_streams = 256`.
3. **Measurement protocol:** Each scenario runs a `2s` warmup followed by `3 × 5s` measured runs (`oha --no-tui -w --output-format json`). `-w` waits for in-flight requests at the deadline so `oha` does not abort connections mid-flight and count them as errors. Tables report **median** and **`[min..max]` spread** across the 3 runs.
4. **CPU% and RSS:** CPU% is computed from `/proc/<pid>/stat` (`utime + stime`) over the exact `oha` wall window (`100%` = 1 full logical CPU; `800%` max on 8 threads). RSS is `VmRSS` from `/proc/<pid>/status` at the end of each run.
5. **Limits of the comparison:**
   - **Loopback contention:** `oha`, `ferrogate`, and 2× `bench_backend` share the same 4-core/8-thread laptop CPU.
   - **Power scaling:** The host CPU runs under `powersave` governor, introducing thermal/frequency variance between runs.
   - **Synthetic payload:** A 3-byte loopback response isolates proxy overhead and does not reflect WAN RTT, large payloads, or slow backends.
   - No third-party proxy comparisons are published here.

---

## 3. NFR-01 Target Scorecard

| Target | Measured Result | Status |
|---|---|---|
| `>= 10k RPS` on 4 vCPU to a trivial backend with `0` errors | `31.3k–51.5k RPS` (HTTP/1.1 `proxy-rr`, 0 errors); `23.5k–33.6k RPS` (HTTP/2 `proxy-rr`, 0 errors) | **MET** |
| `p99` added latency `<= 2 ms` at `1k RPS` vs direct-to-backend (loopback) | Direct: `p50=0.149 ms`, `p90=0.383 ms`, `p99=1.282 ms`<br>Proxy (`proxy-rr`): `p50=0.826 ms` (`+0.677 ms`), `p90=1.106 ms` (`+0.723 ms`), `p99=3.919 ms` (`+2.637 ms`) | **NOT MET** (`p50`/`p90` < 1 ms, `p99` +2.64 ms under `powersave` governor) |

---

## 4. Baseline Matrix (Pre-Optimization, `35be57e`)

| Mode | Proto | Concurrency | RPS (median [min..max]) | p50 ms | p90 ms | p99 ms | p99.9 ms | Err | CPU % | RSS KiB |
|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| direct | h1 | 32 | 127137.8 [119796.0..136822.5] | 0.225 | 0.357 | 0.651 | 1.886 | 0 | 190.3% | 5556 |
| direct | h1 | 128 | 138150.0 [136036.3..138442.7] | 0.820 | 1.383 | 2.716 | 4.678 | 0 | 238.4% | 8704 |
| direct | h1 | 512 | 135881.5 [131623.9..146642.7] | 3.475 | 5.362 | 9.296 | 15.433 | 0 | 270.4% | 22344 |
| direct | h2 | 32 | 69627.6 [69141.0..73572.5] | 0.387 | 0.691 | 1.572 | 3.294 | 0 | 239.3% | 25136 |
| direct | h2 | 128 | 95068.6 [92107.6..96935.8] | 1.241 | 1.859 | 3.321 | 5.711 | 0 | 312.8% | 25692 |
| direct | h2 | 512 | 85072.4 [82883.2..87253.2] | 5.529 | 8.101 | 14.427 | 28.540 | 0 | 313.4% | 30588 |
| proxy-rr | h1 | 32 | 24194.3 [21905.8..35890.6] | 1.038 | 2.305 | 5.339 | 11.016 | 0 | 265.5% | 29768 |
| proxy-rr | h1 | 128 | 31677.7 [30422.4..32701.7] | 3.572 | 6.527 | 10.654 | 22.144 | 0 | 346.6% | 61092 |
| proxy-rr | h1 | 512 | 34472.4 [29640.1..44871.0] | 13.789 | 22.594 | 34.733 | 71.247 | 0 | 394.1% | 121968 |
| proxy-rr | h2 | 32 | 26622.6 [24172.0..29335.1] | 1.081 | 1.878 | 3.183 | 7.306 | 0 | 358.7% | 131460 |
| proxy-rr | h2 | 128 | 33862.1 [29318.3..34716.2] | 3.559 | 5.661 | 8.298 | 15.941 | 0 | 433.0% | 154852 |
| proxy-rr | h2 | 512 | 35297.0 [29503.1..35653.4] | 13.785 | 21.652 | 29.693 | 36.440 | 0 | 482.7% | 213308 |
| proxy-lc | h1 | 32 | 33876.9 [31699.3..36849.0] | 0.799 | 1.494 | 3.144 | 7.489 | 0 | 352.6% | 30956 |
| proxy-lc | h1 | 128 | 39595.6 [39165.6..40442.6] | 2.953 | 5.065 | 8.370 | 14.233 | 0 | 424.0% | 66064 |
| proxy-lc | h1 | 512 | 35076.0 [28562.6..38174.5] | 13.229 | 22.842 | 39.979 | 80.680 | 0 | 395.4% | 123732 |
| proxy-lc | h2 | 32 | 20858.9 [18148.7..23388.9] | 1.312 | 2.535 | 4.923 | 14.253 | 0 | 295.8% | 129288 |
| proxy-lc | h2 | 128 | 24549.4 [21161.7..25848.8] | 4.763 | 7.932 | 14.005 | 35.920 | 0 | 355.6% | 145708 |
| proxy-lc | h2 | 512 | 24078.0 [21511.4..27722.4] | 18.819 | 34.412 | 62.669 | 83.615 | 0 | 370.8% | 196636 |
| proxy-tls | h1 | 32 | 32686.5 [29931.8..33072.6] | 0.807 | 1.571 | 3.691 | 11.162 | 0 | 287.1% | 31616 |
| proxy-tls | h1 | 128 | 41808.8 [40131.5..42218.6] | 2.804 | 4.754 | 7.096 | 10.688 | 0 | 401.3% | 70364 |
| proxy-tls | h1 | 512 | 31133.0 [30683.6..39932.0] | 13.988 | 25.292 | 44.780 | 236.990 | 0 | 370.7% | 136784 |
| proxy-tls | h2 | 32 | 24104.9 [23834.0..25199.5] | 1.091 | 2.117 | 4.373 | 9.529 | 0 | 307.3% | 145096 |
| proxy-tls | h2 | 128 | 30297.4 [28890.2..35555.7] | 3.787 | 6.363 | 10.872 | 23.943 | 0 | 392.0% | 160264 |
| proxy-tls | h2 | 512 | 30957.0 [27890.5..31670.9] | 14.628 | 24.353 | 39.900 | 96.465 | 0 | 440.9% | 221284 |

---

## 5. Optimizations & Post-Optimization Results

1. **`0da61c8` — Drain histogram buffers + `SharedString` metric labels (`src/observability/metrics.rs`, `src/server/run.rs`):**
   - Root cause: `metrics-exporter-prometheus` buffers histogram samples in `AtomicBucket` until `render()` or `run_upkeep()` drains them, causing linear RSS growth (`30.9 → 108.5 MiB` in 6×8s runs) when `/metrics` is not scraped, plus 12 `String` allocations per request for metric labels.
   - Fix: Spawn a 2s `PrometheusHandle::run_upkeep()` task and pass `SharedString::from(Arc::clone(...))` for route/upstream/backend labels.
   - Result (`proxy-rr` `h1` `c=32..128`, 6×8s runs): RSS flattened from **`108.5 MiB` → `30.9 MiB` (`-71.5%`)**.

2. **`7d585b9` — Defer access-log formatting and redundant URI rewrites (`src/proxy/handler.rs`):**
   - Fix: Skip `client_ip`/`host`/`path` `String` formatting and `sanitize_log_field()` when `access_log = false`; cache `"-"` `Arc<str>` via `OnceLock`; skip `set_normalized_path` when the path is already normalized.
   - Result (`proxy-rr` `h1` `c=128`, 3×8s): median **`39,486.3` → `51,037.6 RPS` (`+29.3%`)**, `p50` `2.975` → `2.332 ms`, `p99` `7.534` → `5.728 ms`.

3. **`30b056b` — Stack-allocated `X-Forwarded-For` & static header values (`src/proxy/headers.rs`):**
   - Fix: Format `X-Forwarded-For` into a 64-byte stack buffer when no prior header exists, use static `HeaderValue`s for `X-Forwarded-Proto` and `Via`, borrow `original_host` without cloning, and replace `Vec<String>::join` with a single `String` buffer on slow paths.
   - Result (`proxy-rr` `h1` `c=32`, 3×8s): median **`32,274.9` → `35,165.3 RPS` (`+9.0%`)**, `p50` `0.838` → `0.794 ms`, `p99` `3.487` → `2.791 ms`, CPU `327.6%` → `321.5%`.

### Post-Optimization `proxy-rr` Sweep (`cb99aaf`)

| Mode | Proto | Concurrency | RPS (median [min..max]) | p50 ms | p90 ms | p99 ms | p99.9 ms | Err | CPU % | RSS KiB |
|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| proxy-rr | h1 | 32 | 34257.9 [31342.0..35890.0] | 0.772 | 1.598 | 3.412 | 7.094 | 0 | 267.4% | 16984 |
| proxy-rr | h1 | 128 | 36766.5 [27684.2..38837.7] | 3.139 | 5.652 | 9.544 | 19.579 | 0 | 319.9% | 29596 |
| proxy-rr | h1 | 512 | 44299.8 [40153.8..51489.0] | 10.581 | 17.967 | 29.378 | 55.513 | 0 | 415.6% | 67356 |
| proxy-rr | h2 | 32 | 32712.7 [30182.3..33614.8] | 0.883 | 1.456 | 2.466 | 6.653 | 0 | 345.8% | 69808 |
| proxy-rr | h2 | 128 | 31017.1 [30346.3..33545.7] | 3.797 | 6.280 | 10.190 | 23.540 | 0 | 381.1% | 69824 |
| proxy-rr | h2 | 512 | 26958.4 [23548.6..30381.6] | 17.257 | 30.328 | 47.877 | 88.216 | 0 | 381.1% | 98144 |

---

## 6. 30-Minute Chaos Soak (`scripts/soak-test.sh`)

- **Workload:** Continuous `2,000 QPS` (`c=32`) for `1,800s` (`30m 20s`, 60 samples at 30s intervals).
- **Chaos schedule:** `30` chaos events (every `60s`, cycling: kill/restart backend 1 → `POST /admin/v1/config/reload` → kill/restart backend 2 → `SIGHUP` reload).
- **Resource stability:**
  - **RSS:** `14,820 KiB` (t=60s) → `17,692 KiB` (t=1819s); flat at `17.5–18.0 MiB` from t=550s through t=1819s (`+16 KiB` over the final 21 minutes).
  - **Open FDs:** `104..198` (start `126`, end `107`).
  - **OS threads:** `9..10`.
  - **Health:** `/healthz` returned `200` at completion.

---

## 7. Allocator & libc Decision

Retain **glibc** (`x86_64-unknown-linux-gnu`) and the **default system allocator** (`std::alloc::System`). See [ADR-0020](adr/0020-allocator-and-libc-choice.md).

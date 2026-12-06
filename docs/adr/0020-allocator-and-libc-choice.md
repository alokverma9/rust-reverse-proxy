# ADR-0020: Retain glibc and default system allocator (`V-4`)

- **Status:** Accepted (Phase 12)
- **Date:** 2026-12-06
- **Related:** `TECH_STACK.md`, `docs/performance.md`

## Context

`DECISIONS.md` (`V-4`) deferred the choice of memory allocator (`std::alloc::System` vs. `tikv-jemallocator` / `mimalloc`) and C library (`glibc` vs. `musl`) to Phase 12 pending real measurements.

In Phase 12 (`P12-T2` and `P12-T3`) on `x86_64-unknown-linux-gnu` (glibc), profiling and load-testing showed:
- The dominant memory growth was un-drained `metrics-exporter-prometheus` `AtomicBucket` histogram buffers when `/metrics` was not scraped (fixed by `spawn_metrics_upkeep`, flattening RSS from `108.5 MiB` growing to `16.5–30.9 MiB` flat).
- The dominant CPU/allocation costs in Ferrogate's request path were per-request `String` / `Vec<String>` allocations in `observability::metrics`, `proxy::handler`, and `proxy::headers`. Eliminating those raised `proxy-rr` HTTP/1.1 throughput to `35k–51k RPS` (`3.5x–5.1x` above the `10k RPS` NFR-01 target) with zero errors.

## Decision

Retain **glibc** (`x86_64-unknown-linux-gnu`) and the **default system allocator** (`std::alloc::System`) for `v0.9.0` / `v1.0.0`:
- Do **not** add `tikv-jemallocator` or `mimalloc` to `Cargo.toml` without a dedicated A/B benchmark demonstrating allocator contention or RSS fragmentation under target workloads.
- Do **not** switch release binaries to `musl` without A/B benchmarking `musl`'s default allocator under multi-threaded Tokio load (historically prone to lock contention on `musl` `mallocng` unless paired with a custom allocator).

## Alternatives considered

- **`tikv-jemallocator` / `mimalloc`:** Adds C/C++ build-time dependencies, license/supply-chain surface (`cargo deny` / `cargo audit`), and binary size for no demonstrated bottleneck at our measured 35k–51k RPS.
- **`x86_64-unknown-linux-musl` static binary:** Useful if targeting `FROM scratch`, but Phase 13 targets distroless (`gcr.io/distroless/cc-debian12` or `static`) and `musl` without a custom allocator can regress multi-core throughput.

## Consequences

- Zero additional allocator dependencies or `unsafe` global allocator shims (`#![forbid(unsafe_code)]` remains intact).
- Revisit only if future multi-socket (`>= 16` core) benchmarks show glibc arena contention or RSS retention.

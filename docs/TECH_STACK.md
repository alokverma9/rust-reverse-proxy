# TECH_STACK — Ferrogate

> **Visibility:** PRIVATE spec. **Versions verified against the crates.io index on 2026-12-03.**
> **Rule:** use exactly these crates/versions/features. Need something else? Stop, add a *Proposed* entry in `DECISIONS.md`, mark the task `BLOCKED` in `TRACK.md`.
> **Phase 0 task:** re-verify with `cargo add` / `cargo update --dry-run`. If a newer **patch/minor** exists, bump and record in `TRACK.md`. For **major/0.x-minor** bumps, read the changelog first (APIs differ — see Gotchas in `AGENTS.md` §9).

---

## 1. Language & toolchain

| Item | Value |
|---|---|
| Rust | **1.100.0** stable (pin in `rust-toolchain.toml`; components `rustfmt`, `clippy`, `llvm-tools-preview`) |
| Edition | **2024** |
| MSRV | = pinned toolchain (binary project; do not advertise a lower MSRV unless CI proves it) |
| Targets | `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` (release); host for dev |
| `unsafe` | **Forbidden** (`#![forbid(unsafe_code)]` in `lib.rs` and `main.rs`) |

## 2. Runtime dependencies

| Crate | Version | Features / notes | Why | Phase |
|---|---|---|---|---|
| `tokio` | 1.54.1 | `rt-multi-thread, net, time, sync, signal, macros, io-util` (**not** `full`) | Async runtime | 0 |
| `hyper` | 1.13.0 | `http1, http2, server, client` | HTTP engine (data plane) | 2 |
| `hyper-util` | 0.1.21 | `tokio, server-auto, server-graceful, client-legacy, http1, http2` | `TokioIo`, auto h1/h2 server, pooled client, graceful shutdown | 2 |
| `http` | 1.6.0 | — | Types (`HeaderMap`, `Uri`…) | 2 |
| `http-body-util` | 0.1.5 | — | `BodyExt`, `Limited`, `BoxBody`, `StreamBody` | 2 |
| `bytes` | 1.12.2 | — | Buffers | 2 |
| `axum` | 0.8.9 | `default-features = false`, `http1, tokio, json` | **Admin plane only** | 9 |
| `tower` | 0.5.3 | `util` | Service utilities for admin plane | 9 |
| `tower-http` | 0.7.1 | `trace, sensitive-headers, limit` (verify names) | Admin-plane layers | 9 |
| `rustls` | 0.23.47 | `default-features = false`, `ring, std, tls12` | TLS | 8 |
| `tokio-rustls` | 0.26.6 | `default-features = false`, `ring, tls12` | Async TLS acceptor/connector | 8 |
| `rustls-pki-types` | 1.16.0 | `std` | PEM parsing via `PemObject` (replaces `rustls-pemfile`) | 8 |
| `hyper-rustls` | 0.27.10 | `default-features = false`, `http1, http2, ring, tls12, webpki-tokio` (verify names) | HTTPS upstream connector | 8 |
| `tracing` | 0.1.44 | — | Structured, span-aware logging | 0 |
| `tracing-subscriber` | 0.3.23 | `env-filter, fmt, json, registry` | JSON/pretty output, filtering | 0 |
| `metrics` | 0.25.1 | — | Metrics facade (macros) | 9 |
| `metrics-exporter-prometheus` | 0.19.0 | `default-features = false` (we serve `/metrics` through axum; use `PrometheusBuilder::build_recorder()` + `handle.render()`) | Prometheus text format | 9 |
| `serde` | 1.0.229 | `derive` | Config/API types | 1 |
| `serde_json` | 1.0.154 | — | JSON bodies/logs | 1 |
| `toml` | 0.9.8 | `serde` | Config parsing **with spans for error messages** | 1 |
| `humantime-serde` | 1.1.1 | — | `"5s"`, `"30m"` durations | 1 |
| `ipnet` | 2.12.3 | `serde` | CIDR for `trusted_proxies` | 1 |
| `clap` | 4.6.10 | `derive, env` | CLI | 1 |
| `thiserror` | 2.0.21 | — | Typed errors in library code | 0 |
| `anyhow` | 1.0.105 | — | **Only** in `main.rs`/CLI glue | 1 |
| `arc-swap` | 1.9.5 | — | Lock-free config/state snapshots | 3 |
| `tokio-util` | 0.7.20 | `rt` | `CancellationToken`, `TaskTracker` | 5 |
| `governor` | 0.10.4 | default | GCRA keyed rate limiter | 7 |
| `subtle` | 2.6.1 | — | Constant-time comparison | 7 |
| `sha2` | 0.11.3 | — | Hash API keys (verify API; 0.11 differs from 0.10) | 7 |
| `socket2` | 0.6.5 | — | Listener backlog, `TCP_NODELAY`, keepalive, optional `SO_REUSEPORT` | 2 |
| `uuid` | 1.29.3 | `v7` | Request IDs (time-ordered) | 2 |
| `rand` | 0.10.4 | — | Health-check jitter (API changed in 0.9+; read docs) | 5 |
| `secrecy` + `zeroize` | 0.10.3 / 1.9.2 | — | Secret wrappers (redacted `Debug`) | 7 |

## 3. Dev / test dependencies

| Crate | Version | Use |
|---|---|---|
| `tokio` (`test-util`) | 1.54.1 | `start_paused`, `time::advance` |
| `tokio-test` | 0.4.6 | Async test helpers |
| `reqwest` | 0.13.5 | Test HTTP client (**dev-dependency only**; `default-features = false`, rustls-based features — verify names) |
| `proptest` | 1.12.0 | Property tests (routing, LB invariants, breaker state machine) |
| `criterion` | 0.8.2 | Micro-benchmarks (`benches/`) |
| `insta` | 1.49.0 | Snapshot tests (config error messages, error bodies) |
| `rcgen` | 0.14.10 | Generate throwaway CAs/certs **at test time** (never commit keys) |
| `tempfile` | 3.27.0 | Temp config/cert files |
| `assert_cmd` | 2.2.2 | CLI tests (`ferrogate check`, exit codes) |
| `libfuzzer-sys` | 0.4.13 | Fuzz targets in `fuzz/` (nightly toolchain, separate crate) |

## 4. Tooling (install with `cargo install --locked <tool>@<version>`)

| Tool | Version | Use |
|---|---|---|
| `cargo-nextest` | 0.9.152 | Test runner (CI + local) |
| `cargo-llvm-cov` | 0.9.2 | Coverage |
| `cargo-deny` | 0.22.2 | Licenses, bans, advisories, sources |
| `cargo-audit` | 0.23.0 | RustSec advisories |
| `cargo-fuzz` | 0.13.2 | Fuzzing (nightly) |
| `cargo-mutants` | 27.1.0 | Mutation testing on core logic (optional) |
| `oha` | 1.17.0 | HTTP load generator (Phase 12) |
| `taplo-cli` | 0.10.0 | TOML formatting (`taplo fmt --check`) |
| `typos-cli` | 1.53.0 | Spell check source + docs |
| `promtool` (Prometheus) | latest | Validate metrics output |
| Docker + Compose | latest | Demo + image build |
| `gitleaks` | latest | Secret scanning (CI + local) |

Rust 1.100 also ships Cargo's **unused-dependency reporting** and a **`min-publish-age`** (dependency cooldown) setting — evaluate both in Phase 0/11 and record the outcome in `DECISIONS.md` (check Cargo docs for exact syntax).

## 5. Config snippets the agent must create in Phase 0

**`rust-toolchain.toml`**
```toml
[toolchain]
channel = "1.100.0"
components = ["rustfmt", "clippy", "llvm-tools-preview"]
profile = "minimal"
```

**`Cargo.toml` (lints + profiles excerpt)**
```toml
[package]
name = "ferrogate"
edition = "2024"
rust-version = "1.100"
license = "MIT OR Apache-2.0"   # pick one policy and keep LICENSE files consistent

[lints.rust]
unsafe_code = "forbid"
missing_docs = "warn"
rust_2018_idioms = { level = "warn", priority = -1 }

[lints.clippy]
all = { level = "deny", priority = -1 }
pedantic = { level = "warn", priority = -1 }
unwrap_used = "deny"
expect_used = "deny"       # allow in tests via #![cfg_attr(test, allow(...))]
panic = "deny"
todo = "deny"
dbg_macro = "deny"
print_stdout = "deny"      # use tracing
print_stderr = "deny"
module_name_repetitions = "allow"

[profile.release]
lto = "thin"
codegen-units = 1
strip = "symbols"
debug = false
panic = "unwind"           # keep unwind: a panicking task must not abort the process
```

**`deny.toml`** — `[advisories] yanked = "deny"`; `[licenses]` allow-list (MIT, Apache-2.0, BSD-2/3-Clause, ISC, Unicode-3.0, Zlib, MPL-2.0 if needed); `[bans] multiple-versions = "warn"`, deny `openssl`, `openssl-sys`, `native-tls`; `[sources] unknown-registry = "deny", unknown-git = "deny"`.

## 6. Libraries to AVOID (and why)

| Avoid | Use instead | Reason |
|---|---|---|
| `openssl`, `native-tls` | `rustls` | C dependency, portability, project goal |
| `rustls-pemfile` | `rustls-pki-types` (`PemObject`) | Unmaintained/archived upstream (check RustSec) |
| `actix-web`, `warp`, `rocket` | `hyper` + `axum` | Not the stack |
| `hyper` 0.14 / `http` 0.2 | `hyper` 1.x / `http` 1.x | Legacy; many tutorials still show it |
| `reqwest` in `src/` | `hyper-util` client | Extra layer hides pool/timeouts control |
| `serde_yaml`, YAML configs | `toml` | Unmaintained; TOML decided (ADR-0005) |
| `lazy_static`, `once_cell` | `std::sync::LazyLock` / `OnceLock` | Std covers it |
| `log`, `env_logger` | `tracing` | One logging system (a `log` bridge is fine if a dep needs it) |
| `async-trait` | native `async fn` in traits / enums for dispatch | Avoid boxing on hot path |
| `std::sync::Mutex` / `parking_lot` on hot path | atomics, `ArcSwap`, per-key sharded structures | No lock contention / no lock across `.await` |
| `tokio = { features = ["full"] }` | explicit features | Compile time, attack surface |
| `notify` (file watching) | SIGHUP + admin reload | Simpler, deterministic (ADR-0006) |
| `dashmap` directly | `governor`'s built-in store | Not needed on our side |
| `matchit` / regex routers | sorted longest-prefix `Vec` | Segment-boundary semantics are simple; fewer deps |
| `mimalloc` / `jemalloc` | system allocator | Only after Phase 12 benchmarks justify it (record ADR) |
| `unwrap()`, `expect()`, `panic!`, `todo!()` | `?` + typed errors | Enforced by clippy lints |

## 7. Platform & delivery

- **Container:** multi-stage build; final image `distroless/cc` non-root (confirm current Debian variant); `HEALTHCHECK` via admin `/healthz`; read-only rootfs; no shell.
- **CI:** GitHub Actions. Pin third-party actions by **commit SHA**; `permissions: contents: read` by default; `cargo install --locked`.
- **Dependency updates:** Dependabot (cargo, github-actions, docker) weekly; grouped PRs.
- **Observability stack for demo:** Prometheus (latest stable) + Grafana (latest stable), provisioned from `deploy/`.

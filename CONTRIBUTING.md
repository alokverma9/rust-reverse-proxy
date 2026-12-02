# Contributing to Ferrogate

Thank you for your interest in contributing to Ferrogate!

## Development setup

1. Install Rust via [rustup](https://rustup.rs/). The pinned toolchain in `rust-toolchain.toml` is installed automatically.
2. Install the required local tooling:

```bash
cargo install --locked cargo-nextest cargo-deny cargo-audit cargo-llvm-cov taplo-cli typos-cli
```

## Quality gates

Run these checks before opening a pull request or committing code:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo nextest run --all-features
cargo test --doc
cargo doc --no-deps --all-features
taplo fmt --check
typos
cargo deny check
cargo audit
```

## Commit messages

This repository uses [Conventional Commits](https://www.conventionalcommits.org/):

```text
<type>(<scope>): <imperative summary, <= 72 chars, no period>
```

Common types: `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `build`, `ci`, `chore`, `revert`.

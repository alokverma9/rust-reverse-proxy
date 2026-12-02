## Summary

<!-- Describe what this PR changes and why. -->

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --all-targets --all-features -- -D warnings`
- [ ] `cargo nextest run --all-features`
- [ ] `cargo test --doc`
- [ ] `cargo doc --no-deps --all-features`
- [ ] `taplo fmt --check && typos`
- [ ] `cargo deny check && cargo audit`

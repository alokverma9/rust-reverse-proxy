//! Smoke tests for the Ferrogate crate skeleton.

#[test]
fn crate_compiles_and_exposes_version() {
    let version = env!("CARGO_PKG_VERSION");
    assert_ne!(version, "");
}

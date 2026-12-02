//! CLI integration tests for `ferrogate` subcommands, flags, and exit codes.
#![cfg_attr(
    test,
    // reason: test assertions may unwrap/expect for concise failure reporting
    allow(clippy::unwrap_used, clippy::expect_used)
)]

use std::io::Write;

use assert_cmd::Command;
use tempfile::NamedTempFile;

fn ferrogate() -> Command {
    Command::cargo_bin("ferrogate").unwrap()
}

fn write_temp_config(contents: &str) -> NamedTempFile {
    let mut tmp = NamedTempFile::new().unwrap();
    tmp.write_all(contents.as_bytes()).unwrap();
    tmp
}

#[test]
fn version_command_exits_zero() {
    let out = ferrogate().arg("version").assert().success();
    let stdout = String::from_utf8_lossy(&out.get_output().stdout);
    assert!(stdout.contains("ferrogate"));
}

#[test]
fn check_valid_config_exits_zero() {
    let cfg = write_temp_config(
        r#"
[[upstreams]]
name = "app"
backends = [{ url = "http://127.0.0.1:3000" }]

[[routes]]
name = "all"
upstream = "app"
"#,
    );

    ferrogate()
        .args(["check", "--config"])
        .arg(cfg.path())
        .assert()
        .success();
}

#[test]
fn check_reads_ferrogate_config_env() {
    let cfg = write_temp_config(
        r#"
[[upstreams]]
name = "app"
backends = [{ url = "http://127.0.0.1:3000" }]

[[routes]]
name = "all"
upstream = "app"
"#,
    );

    ferrogate()
        .arg("check")
        .env("FERROGATE_CONFIG", cfg.path())
        .assert()
        .success();
}

#[test]
fn check_invalid_config_exits_two() {
    let cfg = write_temp_config(
        r#"
[[routes]]
name = "bad"
upstream = "missing"
"#,
    );

    let out = ferrogate()
        .args(["check", "-c"])
        .arg(cfg.path())
        .assert()
        .code(2);
    let stderr = String::from_utf8_lossy(&out.get_output().stderr);
    assert!(stderr.contains("V-04"));
}

#[test]
fn check_missing_file_exits_two() {
    ferrogate()
        .args(["check", "-c", "/nonexistent/ferrogate.toml"])
        .assert()
        .code(2);
}

#[test]
fn usage_error_exits_two() {
    ferrogate().arg("--unknown-flag").assert().code(2);
}

#[test]
fn print_config_redacts_secrets_and_exits_zero() {
    let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let cfg = write_temp_config(&format!(
        r#"
[[upstreams]]
name = "app"
backends = [{{ url = "http://127.0.0.1:3000" }}]

[[routes]]
name = "api"
upstream = "app"
[routes.auth]
type = "api_key"
keys = [{{ name = "partner-a", sha256 = "{digest}" }}]
"#
    ));

    let out = ferrogate()
        .args(["print-config", "-c"])
        .arg(cfg.path())
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&out.get_output().stdout);
    assert!(!stdout.contains(digest));
    assert!(stdout.contains("[REDACTED]"));
}

#[test]
fn run_missing_env_var_exits_two() {
    let cfg = write_temp_config(
        r#"
[admin]
listen = "0.0.0.0:9090"
auth_token_env = "FERROGATE_TEST_MISSING_TOKEN_XYZ"
"#,
    );

    ferrogate()
        .args(["run", "-c"])
        .arg(cfg.path())
        .env_remove("FERROGATE_TEST_MISSING_TOKEN_XYZ")
        .assert()
        .code(2);
}

#[test]
fn all_example_configs_pass_check() {
    let examples_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    let mut count = 0usize;
    for entry in std::fs::read_dir(&examples_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) == Some("toml") {
            count += 1;
            ferrogate()
                .args(["check", "-c"])
                .arg(&path)
                .assert()
                .success();
        }
    }
    assert!(count >= 2, "expected at least minimal and full examples");
}

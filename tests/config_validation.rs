//! Snapshot tests for invalid configuration diagnostics (`V-01`..`V-30`).
#![cfg_attr(
    test,
    // reason: test assertions may unwrap/expect for concise failure reporting
    allow(clippy::unwrap_used, clippy::expect_used)
)]

use std::path::Path;

use ferrogate::config::{
    ValidationMode, load_str, render_load_error, render_validation_report, validate,
};

fn diagnose(raw: &str) -> String {
    let path = Path::new("fixture.toml");
    match load_str(path, raw) {
        Err(err) => render_load_error(&err),
        Ok(loaded) => {
            let report = validate(&loaded.config, ValidationMode::Check);
            assert!(
                !report.diagnostics.is_empty(),
                "expected at least one diagnostic for fixture:\n{raw}"
            );
            render_validation_report(path, &loaded.source, &report)
        }
    }
}

#[test]
fn v01_unknown_key() {
    let out = diagnose("[server]\nbogus_key = 42\n");
    insta::assert_snapshot!(out);
}

#[test]
fn v02_invalid_and_duplicate_upstream_name() {
    let out = diagnose(
        r#"
[[upstreams]]
name = "BadName"
backends = [{ url = "http://127.0.0.1:3000" }]

[[upstreams]]
name = "app"
backends = [{ url = "http://127.0.0.1:3001" }]

[[upstreams]]
name = "app"
backends = [{ url = "http://127.0.0.1:3002" }]
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v03_invalid_route_name() {
    let out = diagnose(
        r#"
[[upstreams]]
name = "app"
backends = [{ url = "http://127.0.0.1:3000" }]

[[routes]]
name = "_bad"
upstream = "app"
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v04_unknown_upstream_reference() {
    let out = diagnose(
        r#"
[[routes]]
name = "api"
upstream = "does_not_exist"
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v05_upstream_with_no_backends() {
    let out = diagnose(
        r#"
[[upstreams]]
name = "app"
backends = []
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v06_invalid_backend_url() {
    let out = diagnose(
        r#"
[[upstreams]]
name = "app"
backends = [{ url = "http://user:pass@127.0.0.1:3000/path?x=1" }]
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v07_duplicate_backend_url() {
    let out = diagnose(
        r#"
[[upstreams]]
name = "app"
backends = [
  { url = "http://127.0.0.1:3000" },
  { url = "http://127.0.0.1:3000" },
]
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v08_weight_out_of_range_and_unused_warning() {
    let out = diagnose(
        r#"
[[upstreams]]
name = "app"
algorithm = "round_robin"
backends = [
  { url = "http://127.0.0.1:3000", weight = 5 },
  { url = "http://127.0.0.1:3001", weight = 2000 },
]
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v09_conflicting_listen_addresses() {
    let out = diagnose(
        r#"
[server]
listen = "127.0.0.1:8080"

[admin]
listen = "127.0.0.1:8080"
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v10_missing_tls_files() {
    let out = diagnose(
        r#"
[tls]
cert_file = "/nonexistent/cert.pem"
key_file = "/nonexistent/key.pem"
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v11_invalid_tls_min_version() {
    let out = diagnose(
        r#"
[tls]
cert_file = "cert.pem"
key_file = "key.pem"
min_version = "1.0"
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v12_non_loopback_admin_without_token() {
    let out = diagnose(
        r#"
[admin]
listen = "0.0.0.0:9090"
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v13_invalid_durations_and_health_timeout_order() {
    let out = diagnose(
        r#"
[server]
drain_timeout = "20m"

[[upstreams]]
name = "app"
backends = [{ url = "http://127.0.0.1:3000" }]
[upstreams.health_check]
interval = "5s"
timeout = "10s"
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v14_invalid_health_check_fields() {
    let out = diagnose(
        r#"
[[upstreams]]
name = "app"
backends = [{ url = "http://127.0.0.1:3000" }]
[upstreams.health_check]
path = "healthz"
rise = 0
fall = 20
expected_status = "999"
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v15_invalid_circuit_breaker_fields() {
    let out = diagnose(
        r#"
[[upstreams]]
name = "app"
backends = [{ url = "http://127.0.0.1:3000" }]
[upstreams.circuit_breaker]
failure_threshold = 0
success_threshold = 0
half_open_max_probes = 0
failure_statuses = [200]
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v16_invalid_retry_config() {
    let out = diagnose(
        r#"
[[upstreams]]
name = "app"
backends = [{ url = "http://127.0.0.1:3000" }]
[upstreams.retry]
max_attempts = 5
methods = ["POST"]
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v17_invalid_path_prefix() {
    let out = diagnose(
        r#"
[[upstreams]]
name = "app"
backends = [{ url = "http://127.0.0.1:3000" }]

[[routes]]
name = "api"
path_prefix = "/api/"
upstream = "app"
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v18_uppercase_or_invalid_host() {
    let out = diagnose(
        r#"
[[upstreams]]
name = "app"
backends = [{ url = "http://127.0.0.1:3000" }]

[[routes]]
name = "api"
host = "API.Example.com"
upstream = "app"
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v19_duplicate_route_matcher() {
    let out = diagnose(
        r#"
[[upstreams]]
name = "app"
backends = [{ url = "http://127.0.0.1:3000" }]

[[routes]]
name = "api-a"
host = "api.example.com"
path_prefix = "/v1"
upstream = "app"

[[routes]]
name = "api-b"
host = "api.example.com"
path_prefix = "/v1"
upstream = "app"
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v20_strip_prefix_not_segment_boundary() {
    let out = diagnose(
        r#"
[[upstreams]]
name = "app"
backends = [{ url = "http://127.0.0.1:3000" }]

[[routes]]
name = "api"
path_prefix = "/api/v1"
strip_prefix = "/ap"
rewrite_prefix = "v2"
upstream = "app"
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v21_invalid_rate_limit() {
    let out = diagnose(
        r#"
[[upstreams]]
name = "app"
backends = [{ url = "http://127.0.0.1:3000" }]

[[routes]]
name = "api"
upstream = "app"
[routes.rate_limit]
requests_per_second = 0
key = "cookie:session"
max_tracked_keys = 10
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v22_invalid_auth_config() {
    let out = diagnose(
        r#"
[[upstreams]]
name = "app"
backends = [{ url = "http://127.0.0.1:3000" }]

[[routes]]
name = "api"
upstream = "app"
[routes.auth]
type = "api_key"
header = "Host"
keys = [{ name = "k1", sha256 = "not-hex" }]
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v23_forbidden_transform_header() {
    let out = diagnose(
        r#"
[[upstreams]]
name = "app"
backends = [{ url = "http://127.0.0.1:3000" }]

[[routes]]
name = "api"
upstream = "app"
[routes.transform.request_headers]
set = { "Host" = "evil.internal" }
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v24_invalid_max_request_body_bytes() {
    let out = diagnose(
        r"
[defaults.limits]
max_request_body_bytes = 0
",
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v25_broad_trusted_proxy_cidr() {
    let out = diagnose(
        r#"
[server]
trusted_proxies = ["0.0.0.0/0", "::/0"]
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v26_invalid_logging_level() {
    let out = diagnose(
        r#"
[logging]
level = "invalid[[["
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v27_invalid_http2_limits() {
    let out = diagnose(
        r"
[server.http2]
max_concurrent_streams = 0
max_header_list_size = 128
",
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v28_invalid_pool_limits() {
    let out = diagnose(
        r#"
[[upstreams]]
name = "app"
backends = [{ url = "http://127.0.0.1:3000" }]
[upstreams.pool]
idle_per_host = 5000
idle_timeout = "2h"
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v29_invalid_env_var_name() {
    let out = diagnose(
        r#"
[admin]
auth_token_env = "bad-env-name"
"#,
    );
    insta::assert_snapshot!(out);
}

#[test]
fn v30_inline_secret_rejected_with_hint() {
    let out = diagnose(
        r#"
[admin]
token = "super-secret-inline-token"
"#,
    );
    insta::assert_snapshot!(out);
}

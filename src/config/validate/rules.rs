//! Rule-by-rule semantic validation (`V-02`..`V-29`).

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::net::SocketAddr;
use std::time::Duration;

use tracing_subscriber::EnvFilter;

use super::helpers::{
    MAX_BODY_BYTES, MAX_DRAIN_DURATION, MAX_DURATION, is_forbidden_header, is_segment_prefix,
    is_valid_duration, is_valid_env_name, is_valid_expected_status, is_valid_header_name,
    is_valid_header_value, is_valid_health_path, is_valid_name, is_valid_sha256_hex,
    validate_backend_url, validate_host_pattern, validate_path_prefix,
};
use super::{ValidationMode, ValidationReport};
use crate::config::model::{
    AdminConfig, AuthConfig, Config, DefaultsConfig, LbAlgorithm, LoggingConfig, RateLimitConfig,
    RouteConfig, ServerConfig, TimeoutOverrides, TlsConfig, TransformConfig, UpstreamConfig,
};

pub fn validate_server(server: &ServerConfig, report: &mut ValidationReport) {
    check_duration(
        server.header_read_timeout,
        MAX_DURATION,
        "V-13",
        "server.header_read_timeout",
        report,
    );
    check_duration(
        server.keep_alive_timeout,
        MAX_DURATION,
        "V-13",
        "server.keep_alive_timeout",
        report,
    );
    check_duration(
        server.drain_timeout,
        MAX_DRAIN_DURATION,
        "V-13",
        "server.drain_timeout",
        report,
    );

    if !(1..=1000).contains(&server.http2.max_concurrent_streams) {
        report.error(
            "V-27",
            "server.http2.max_concurrent_streams",
            format!(
                "http2.max_concurrent_streams ({}) must be between 1 and 1000",
                server.http2.max_concurrent_streams
            ),
            None,
        );
    }
    if !(1024..=16 * 1024 * 1024).contains(&server.http2.max_header_list_size) {
        report.error(
            "V-27",
            "server.http2.max_header_list_size",
            format!(
                "http2.max_header_list_size ({}) must be between 1024 and 16777216 bytes",
                server.http2.max_header_list_size
            ),
            None,
        );
    }

    for (idx, cidr) in server.trusted_proxies.iter().enumerate() {
        if cidr.prefix_len() == 0 {
            report.error(
                "V-25",
                format!("server.trusted_proxies[{idx}]"),
                format!("broad catch-all CIDR `{cidr}` is not permitted in trusted_proxies"),
                Some("specify explicit internal proxy subnets such as `10.0.0.0/8`".to_owned()),
            );
        }
    }
}

pub fn validate_listen_uniqueness(config: &Config, report: &mut ValidationReport) {
    let mut seen: Vec<(&str, SocketAddr)> = vec![
        ("server.listen", config.server.listen),
        ("admin.listen", config.admin.listen),
    ];
    if let Some(tls) = &config.tls {
        seen.push(("tls.listen", tls.listen));
    }

    for i in 0..seen.len() {
        for j in (i + 1)..seen.len() {
            if seen[i].1 == seen[j].1 {
                report.error(
                    "V-09",
                    seen[j].0,
                    format!(
                        "listen address `{}` conflicts with `{}`",
                        seen[j].1, seen[i].0
                    ),
                    Some("assign distinct IP:port addresses to server, tls, and admin".to_owned()),
                );
            }
        }
    }
}

pub fn validate_tls(tls: &TlsConfig, report: &mut ValidationReport) {
    check_duration(
        tls.handshake_timeout,
        MAX_DURATION,
        "V-13",
        "tls.handshake_timeout",
        report,
    );

    if let Err(err) = File::open(&tls.cert_file) {
        report.error(
            "V-10",
            "tls.cert_file",
            format!(
                "cannot open TLS cert_file `{}`: {err}",
                tls.cert_file.display()
            ),
            None,
        );
    }

    match File::open(&tls.key_file) {
        Err(err) => {
            report.error(
                "V-10",
                "tls.key_file",
                format!(
                    "cannot open TLS key_file `{}`: {err}",
                    tls.key_file.display()
                ),
                None,
            );
        }
        Ok(file) =>
        {
            #[cfg(unix)]
            if let Ok(meta) = file.metadata() {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode();
                if mode & 0o002 != 0 {
                    report.error(
                        "V-10",
                        "tls.key_file",
                        format!(
                            "TLS key_file `{}` is world-writable (mode {:04o})",
                            tls.key_file.display(),
                            mode & 0o777
                        ),
                        Some("restrict permissions with `chmod 600`".to_owned()),
                    );
                } else if mode & 0o077 != 0 {
                    report.warn(
                        "V-10",
                        "tls.key_file",
                        format!(
                            "TLS key_file `{}` has permissive mode {:04o} (group/world accessible)",
                            tls.key_file.display(),
                            mode & 0o777
                        ),
                        Some("restrict permissions with `chmod 600`".to_owned()),
                    );
                }
            }
        }
    }
}

pub fn validate_admin(admin: &AdminConfig, mode: ValidationMode, report: &mut ValidationReport) {
    let has_env = admin.auth_token_env.is_some();
    let has_file = admin.auth_token_file.is_some();

    if has_env && has_file {
        report.error(
            "V-12",
            "admin",
            "specify at most one of `auth_token_env` or `auth_token_file`, not both",
            None,
        );
    }

    if !admin.listen.ip().is_loopback() && !has_env && !has_file {
        report.error(
            "V-12",
            "admin.listen",
            format!(
                "non-loopback admin listen address `{}` requires `auth_token_env` or `auth_token_file`",
                admin.listen
            ),
            Some("bind admin to `127.0.0.1:9090` or configure `auth_token_env`".to_owned()),
        );
    }

    if let Some(env_name) = &admin.auth_token_env {
        validate_admin_token_env(env_name, mode, report);
    }
    if let Some(path) = &admin.auth_token_file {
        validate_admin_token_file(path, report);
    }
}

fn validate_admin_token_env(env_name: &str, mode: ValidationMode, report: &mut ValidationReport) {
    if !is_valid_env_name(env_name) {
        report.error(
            "V-29",
            "admin.auth_token_env",
            format!("invalid environment variable name `{env_name}`"),
            Some(
                "use uppercase letters, digits, and underscores (e.g. `FERROGATE_ADMIN_TOKEN`)"
                    .to_owned(),
            ),
        );
        return;
    }

    if let Ok(val) = std::env::var(env_name) {
        if val.trim().len() < 32 {
            report.error(
                "V-12",
                "admin.auth_token_env",
                format!("admin token in `{env_name}` must be at least 32 characters"),
                None,
            );
        }
    } else {
        let msg = format!("environment variable `{env_name}` is not set");
        let hint = Some(format!("export {env_name}=<32+-char-random-token>"));
        match mode {
            ValidationMode::Check => report.warn("V-29", "admin.auth_token_env", msg, hint),
            ValidationMode::Run => report.error("V-29", "admin.auth_token_env", msg, hint),
        }
    }
}

fn validate_admin_token_file(path: &std::path::Path, report: &mut ValidationReport) {
    match std::fs::read_to_string(path) {
        Ok(contents) => {
            if contents.trim().len() < 32 {
                report.error(
                    "V-12",
                    "admin.auth_token_file",
                    format!(
                        "admin token in `{}` must be at least 32 characters",
                        path.display()
                    ),
                    None,
                );
            }
        }
        Err(err) => {
            report.error(
                "V-12",
                "admin.auth_token_file",
                format!(
                    "cannot read admin auth_token_file `{}`: {err}",
                    path.display()
                ),
                None,
            );
        }
    }
}

pub fn validate_logging(logging: &LoggingConfig, report: &mut ValidationReport) {
    if EnvFilter::try_new(&logging.level).is_err() {
        report.error(
            "V-26",
            "logging.level",
            format!("invalid log filter directive `{}`", logging.level),
            Some(
                "use a valid EnvFilter directive such as `info`, `debug`, or `ferrogate=debug`"
                    .to_owned(),
            ),
        );
    }
}

pub fn validate_defaults(defaults: &DefaultsConfig, report: &mut ValidationReport) {
    let t = &defaults.timeouts;
    check_duration(
        t.connect,
        MAX_DURATION,
        "V-13",
        "defaults.timeouts.connect",
        report,
    );
    check_duration(
        t.response_header,
        MAX_DURATION,
        "V-13",
        "defaults.timeouts.response_header",
        report,
    );
    check_duration(
        t.idle,
        MAX_DURATION,
        "V-13",
        "defaults.timeouts.idle",
        report,
    );

    if let Some(total) = t.total {
        check_duration(
            total,
            MAX_DURATION,
            "V-13",
            "defaults.timeouts.total",
            report,
        );
        if t.connect > total {
            report.error(
                "V-13",
                "defaults.timeouts.total",
                "defaults.timeouts.connect must not exceed defaults.timeouts.total",
                None,
            );
        }
    }

    let max_body = defaults.limits.max_request_body_bytes;
    if !(1..=MAX_BODY_BYTES).contains(&max_body) {
        report.error(
            "V-24",
            "defaults.limits.max_request_body_bytes",
            format!("max_request_body_bytes ({max_body}) must be between 1 and {MAX_BODY_BYTES}"),
            None,
        );
    }
}

pub fn validate_upstreams<'a>(
    config: &'a Config,
    report: &mut ValidationReport,
) -> HashMap<&'a str, &'a UpstreamConfig> {
    let mut map = HashMap::new();

    for (idx, u) in config.upstreams.iter().enumerate() {
        let base = format!("upstreams[{idx}]");
        if !is_valid_name(&u.name) {
            report.error(
                "V-02",
                format!("{base}.name"),
                format!("invalid upstream name `{}`", u.name),
                Some("use 1..=63 chars matching `^[a-z0-9][a-z0-9_-]{0,62}$`".to_owned()),
            );
        } else if map.insert(u.name.as_str(), u).is_some() {
            report.error(
                "V-02",
                format!("{base}.name"),
                format!("duplicate upstream name `{}`", u.name),
                None,
            );
        }

        validate_upstream_backends(u, &base, report);
        validate_timeout_overrides(&u.timeouts, &format!("{base}.timeouts"), report);
        validate_upstream_pool(u, &base, report);
        validate_upstream_tls(u, &base, report);
        validate_upstream_health(u, &base, report);
        validate_upstream_breaker(u, &base, report);
        validate_upstream_retry(u, &base, report);
    }

    map
}

fn validate_upstream_backends(u: &UpstreamConfig, base: &str, report: &mut ValidationReport) {
    if u.backends.is_empty() {
        report.error(
            "V-05",
            format!("{base}.backends"),
            format!("upstream `{}` must define at least one backend", u.name),
            None,
        );
    }

    let mut seen_urls = HashSet::new();
    for (b_idx, b) in u.backends.iter().enumerate() {
        let b_path = format!("{base}.backends[{b_idx}]");
        if let Err(reason) = validate_backend_url(&b.url) {
            report.error(
                "V-06",
                format!("{b_path}.url"),
                format!("invalid backend URL `{}`: {reason}", b.url),
                None,
            );
        } else if !seen_urls.insert(b.url.as_str()) {
            report.error(
                "V-07",
                format!("{b_path}.url"),
                format!("duplicate backend URL `{}` in upstream `{}`", b.url, u.name),
                None,
            );
        }

        if let Some(w) = b.weight {
            if !(1..=1000).contains(&w) {
                report.error(
                    "V-08",
                    format!("{b_path}.weight"),
                    format!("backend weight ({w}) must be between 1 and 1000"),
                    None,
                );
            } else if u.algorithm != LbAlgorithm::WeightedRoundRobin {
                report.warn(
                    "V-08",
                    format!("{b_path}.weight"),
                    format!(
                        "backend weight ({w}) is set on upstream `{}` whose algorithm is not `weighted_round_robin`",
                        u.name
                    ),
                    Some("set `algorithm = \"weighted_round_robin\"` or remove `weight`".to_owned()),
                );
            }
        }
    }
}

fn validate_upstream_tls(u: &UpstreamConfig, base: &str, report: &mut ValidationReport) {
    let Some(tls) = &u.tls else {
        return;
    };

    if let Some(ca_file) = &tls.ca_file
        && let Err(err) = File::open(ca_file)
    {
        report.error(
            "V-10",
            format!("{base}.tls.ca_file"),
            format!(
                "cannot open upstream TLS ca_file `{}`: {err}",
                ca_file.display()
            ),
            None,
        );
    }

    if let Some(server_name) = &tls.server_name
        && rustls_pki_types::ServerName::try_from(server_name.as_str()).is_err()
    {
        report.error(
            "V-10",
            format!("{base}.tls.server_name"),
            format!("invalid upstream TLS server_name `{server_name}`"),
            Some("use a valid DNS hostname or IP address".to_owned()),
        );
    }
}

fn validate_upstream_pool(u: &UpstreamConfig, base: &str, report: &mut ValidationReport) {
    if u.pool.idle_per_host > 1024 {
        report.error(
            "V-28",
            format!("{base}.pool.idle_per_host"),
            format!(
                "pool.idle_per_host ({}) must be between 0 and 1024",
                u.pool.idle_per_host
            ),
            None,
        );
    }
    check_duration(
        u.pool.idle_timeout,
        MAX_DURATION,
        "V-28",
        &format!("{base}.pool.idle_timeout"),
        report,
    );
}

fn validate_upstream_health(u: &UpstreamConfig, base: &str, report: &mut ValidationReport) {
    let hc = &u.health_check;
    check_duration(
        hc.interval,
        MAX_DURATION,
        "V-13",
        &format!("{base}.health_check.interval"),
        report,
    );
    check_duration(
        hc.timeout,
        MAX_DURATION,
        "V-13",
        &format!("{base}.health_check.timeout"),
        report,
    );
    if hc.timeout >= hc.interval {
        report.error(
            "V-13",
            format!("{base}.health_check.timeout"),
            "health_check.timeout must be strictly less than health_check.interval",
            None,
        );
    }
    if !is_valid_health_path(&hc.path) {
        report.error(
            "V-14",
            format!("{base}.health_check.path"),
            format!("invalid health_check.path `{}`", hc.path),
            Some("start with `/` and avoid whitespace or control characters".to_owned()),
        );
    }
    if !(1..=10).contains(&hc.rise) {
        report.error(
            "V-14",
            format!("{base}.health_check.rise"),
            format!("health_check.rise ({}) must be between 1 and 10", hc.rise),
            None,
        );
    }
    if !(1..=10).contains(&hc.fall) {
        report.error(
            "V-14",
            format!("{base}.health_check.fall"),
            format!("health_check.fall ({}) must be between 1 and 10", hc.fall),
            None,
        );
    }
    if !is_valid_expected_status(&hc.expected_status) {
        report.error(
            "V-14",
            format!("{base}.health_check.expected_status"),
            format!(
                "invalid health_check.expected_status `{}`",
                hc.expected_status
            ),
            Some("use status codes or ranges within 100..=599 (e.g. `200-299`)".to_owned()),
        );
    }
}

fn validate_upstream_breaker(u: &UpstreamConfig, base: &str, report: &mut ValidationReport) {
    let cb = &u.circuit_breaker;
    if cb.failure_threshold < 1 {
        report.error(
            "V-15",
            format!("{base}.circuit_breaker.failure_threshold"),
            "circuit_breaker.failure_threshold must be >= 1",
            None,
        );
    }
    if cb.success_threshold < 1 {
        report.error(
            "V-15",
            format!("{base}.circuit_breaker.success_threshold"),
            "circuit_breaker.success_threshold must be >= 1",
            None,
        );
    }
    if cb.half_open_max_probes < 1 {
        report.error(
            "V-15",
            format!("{base}.circuit_breaker.half_open_max_probes"),
            "circuit_breaker.half_open_max_probes must be >= 1",
            None,
        );
    }
    check_duration(
        cb.open_duration,
        MAX_DURATION,
        "V-13",
        &format!("{base}.circuit_breaker.open_duration"),
        report,
    );
    for (s_idx, status) in cb.failure_statuses.iter().enumerate() {
        if !(500..=599).contains(status) {
            report.error(
                "V-15",
                format!("{base}.circuit_breaker.failure_statuses[{s_idx}]"),
                format!("circuit_breaker failure status `{status}` must be in 500..=599"),
                None,
            );
        }
    }
}

fn validate_upstream_retry(u: &UpstreamConfig, base: &str, report: &mut ValidationReport) {
    if !(1..=3).contains(&u.retry.max_attempts) {
        report.error(
            "V-16",
            format!("{base}.retry.max_attempts"),
            format!(
                "retry.max_attempts ({}) must be between 1 and 3",
                u.retry.max_attempts
            ),
            None,
        );
    }
    for (m_idx, method) in u.retry.methods.iter().enumerate() {
        if !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS") {
            report.error(
                "V-16",
                format!("{base}.retry.methods[{m_idx}]"),
                format!("method `{method}` is not safe for automatic retry"),
                Some("only `GET`, `HEAD`, and `OPTIONS` are permitted".to_owned()),
            );
        }
    }
}

pub fn validate_routes(
    config: &Config,
    upstreams: &HashMap<&str, &UpstreamConfig>,
    report: &mut ValidationReport,
) {
    let mut names = HashSet::new();
    let mut keys = HashSet::new();

    for (idx, r) in config.routes.iter().enumerate() {
        let base = format!("routes[{idx}]");
        if !is_valid_name(&r.name) {
            report.error(
                "V-03",
                format!("{base}.name"),
                format!("invalid route name `{}`", r.name),
                Some("use 1..=63 chars matching `^[a-z0-9][a-z0-9_-]{0,62}$`".to_owned()),
            );
        } else if !names.insert(r.name.as_str()) {
            report.error(
                "V-03",
                format!("{base}.name"),
                format!("duplicate route name `{}`", r.name),
                None,
            );
        }

        if !upstreams.contains_key(r.upstream.as_str()) {
            report.error(
                "V-04",
                format!("{base}.upstream"),
                format!(
                    "route `{}` references unknown upstream `{}`",
                    r.name, r.upstream
                ),
                None,
            );
        }

        if let Err(reason) = validate_path_prefix(&r.path_prefix) {
            report.error(
                "V-17",
                format!("{base}.path_prefix"),
                format!("invalid path_prefix `{}`: {reason}", r.path_prefix),
                None,
            );
        }

        if let Some(host) = &r.host
            && let Err(reason) = validate_host_pattern(host)
        {
            report.error(
                "V-18",
                format!("{base}.host"),
                format!("invalid host `{host}`: {reason}"),
                None,
            );
        }

        if !keys.insert((r.host.as_deref(), r.path_prefix.as_str())) {
            report.error(
                "V-19",
                base.clone(),
                format!(
                    "duplicate route matcher (host={:?}, path_prefix=`{}`)",
                    r.host, r.path_prefix
                ),
                None,
            );
        }

        validate_route_rewrites(r, &base, report);
        validate_route_limits_and_timeouts(config, r, &base, report);

        if let Some(rl) = &r.rate_limit {
            validate_rate_limit(rl, &format!("{base}.rate_limit"), report);
        }
        if let Some(auth) = &r.auth {
            validate_auth(auth, &format!("{base}.auth"), report);
        }
        validate_transform(&r.transform, &format!("{base}.transform"), report);
    }
}

fn validate_route_rewrites(r: &RouteConfig, base: &str, report: &mut ValidationReport) {
    if let Some(strip) = &r.strip_prefix {
        if let Err(reason) = validate_path_prefix(strip) {
            report.error(
                "V-20",
                format!("{base}.strip_prefix"),
                format!("invalid strip_prefix `{strip}`: {reason}"),
                None,
            );
        } else if !is_segment_prefix(strip, &r.path_prefix) {
            report.error(
                "V-20",
                format!("{base}.strip_prefix"),
                format!(
                    "strip_prefix `{strip}` must be a segment-boundary prefix of path_prefix `{}`",
                    r.path_prefix
                ),
                None,
            );
        }
    }

    if let Some(rewrite) = &r.rewrite_prefix
        && let Err(reason) = validate_path_prefix(rewrite)
    {
        report.error(
            "V-20",
            format!("{base}.rewrite_prefix"),
            format!("invalid rewrite_prefix `{rewrite}`: {reason}"),
            None,
        );
    }
}

fn validate_route_limits_and_timeouts(
    config: &Config,
    r: &RouteConfig,
    base: &str,
    report: &mut ValidationReport,
) {
    if let Some(max_body) = r.max_request_body_bytes
        && !(1..=MAX_BODY_BYTES).contains(&max_body)
    {
        report.error(
            "V-24",
            format!("{base}.max_request_body_bytes"),
            format!("max_request_body_bytes ({max_body}) must be between 1 and {MAX_BODY_BYTES}"),
            None,
        );
    }

    validate_timeout_overrides(&r.timeouts, &format!("{base}.timeouts"), report);

    let effective_connect = r
        .timeouts
        .connect
        .unwrap_or(config.defaults.timeouts.connect);
    let effective_total = r.timeouts.total.or(config.defaults.timeouts.total);
    if let Some(total) = effective_total
        && effective_connect > total
    {
        report.error(
            "V-13",
            format!("{base}.timeouts"),
            "effective connect timeout must not exceed effective total timeout",
            None,
        );
    }
}

fn validate_rate_limit(rl: &RateLimitConfig, base: &str, report: &mut ValidationReport) {
    if !(1..=1_000_000).contains(&rl.requests_per_second) {
        report.error(
            "V-21",
            format!("{base}.requests_per_second"),
            format!(
                "requests_per_second ({}) must be between 1 and 1000000",
                rl.requests_per_second
            ),
            None,
        );
    }
    if let Some(burst) = rl.burst
        && burst < 1
    {
        report.error(
            "V-21",
            format!("{base}.burst"),
            "rate_limit.burst must be >= 1",
            None,
        );
    }
    if rl.key != "client_ip" {
        let valid_header_key = rl
            .key
            .strip_prefix("header:")
            .is_some_and(is_valid_header_name);
        if !valid_header_key {
            report.error(
                "V-21",
                format!("{base}.key"),
                format!("invalid rate_limit.key `{}`", rl.key),
                Some("use `client_ip` or `header:<Valid-Header-Name>`".to_owned()),
            );
        }
    }
    if !(1_000..=10_000_000).contains(&rl.max_tracked_keys) {
        report.error(
            "V-21",
            format!("{base}.max_tracked_keys"),
            format!(
                "max_tracked_keys ({}) must be between 1000 and 10000000",
                rl.max_tracked_keys
            ),
            None,
        );
    }
}

fn validate_auth(auth: &AuthConfig, base: &str, report: &mut ValidationReport) {
    if !is_valid_header_name(&auth.header) || is_forbidden_header(&auth.header, false) {
        report.error(
            "V-22",
            format!("{base}.header"),
            format!("invalid or forbidden auth header `{}`", auth.header),
            Some("use a valid HTTP header name other than Host or hop-by-hop headers".to_owned()),
        );
    }

    if auth.keys.is_empty() {
        report.error(
            "V-22",
            format!("{base}.keys"),
            "auth.keys must contain at least one API key entry",
            None,
        );
    }

    let mut seen_names = HashSet::new();
    for (k_idx, entry) in auth.keys.iter().enumerate() {
        let k_path = format!("{base}.keys[{k_idx}]");
        if entry.name.trim().is_empty() {
            report.error(
                "V-22",
                format!("{k_path}.name"),
                "API key name must not be empty",
                None,
            );
        } else if !seen_names.insert(entry.name.as_str()) {
            report.error(
                "V-22",
                format!("{k_path}.name"),
                format!("duplicate API key name `{}`", entry.name),
                None,
            );
        }
        if !is_valid_sha256_hex(&entry.sha256) {
            report.error(
                "V-22",
                format!("{k_path}.sha256"),
                format!(
                    "API key `{}` sha256 must be 64 hexadecimal characters",
                    entry.name
                ),
                None,
            );
        }
    }
}

fn validate_transform(t: &TransformConfig, base: &str, report: &mut ValidationReport) {
    for (name, val) in &t.request_headers.set {
        check_transform_kv(name, val, &format!("{base}.request_headers.set"), report);
    }
    for (name, val) in &t.request_headers.add {
        check_transform_kv(name, val, &format!("{base}.request_headers.add"), report);
    }
    for name in &t.request_headers.remove {
        check_transform_name(name, &format!("{base}.request_headers.remove"), report);
    }
    for (name, val) in &t.response_headers.set {
        check_transform_kv(name, val, &format!("{base}.response_headers.set"), report);
    }
    for name in &t.response_headers.remove {
        check_transform_name(name, &format!("{base}.response_headers.remove"), report);
    }
}

fn check_transform_name(name: &str, path: &str, report: &mut ValidationReport) {
    if !is_valid_header_name(name) || is_forbidden_header(name, true) {
        report.error(
            "V-23",
            path,
            format!("invalid or forbidden transform header name `{name}`"),
            None,
        );
    }
}

fn check_transform_kv(name: &str, val: &str, path: &str, report: &mut ValidationReport) {
    check_transform_name(name, path, report);
    if !is_valid_header_value(val) {
        report.error(
            "V-23",
            path,
            format!("invalid header value for `{name}` (must be visible ASCII without CR/LF/NUL)"),
            None,
        );
    }
}

fn validate_timeout_overrides(t: &TimeoutOverrides, base: &str, report: &mut ValidationReport) {
    if let Some(d) = t.connect {
        check_duration(d, MAX_DURATION, "V-13", &format!("{base}.connect"), report);
    }
    if let Some(d) = t.response_header {
        check_duration(
            d,
            MAX_DURATION,
            "V-13",
            &format!("{base}.response_header"),
            report,
        );
    }
    if let Some(d) = t.idle {
        check_duration(d, MAX_DURATION, "V-13", &format!("{base}.idle"), report);
    }
    if let Some(d) = t.total {
        check_duration(d, MAX_DURATION, "V-13", &format!("{base}.total"), report);
    }
}

fn check_duration(
    d: Duration,
    max: Duration,
    rule: &'static str,
    path: &str,
    report: &mut ValidationReport,
) {
    if !is_valid_duration(d, max) {
        report.error(
            rule,
            path,
            format!("duration `{d:?}` must be > 0 and <= {max:?}"),
            None,
        );
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::path::Path;

    use tempfile::NamedTempFile;

    use crate::config::load::load_str;
    use crate::config::validate::{ValidationMode, validate};

    #[test]
    fn covers_admin_token_file_and_route_edge_cases() {
        let mut short_file = NamedTempFile::new().unwrap();
        short_file.write_all(b"too-short").unwrap();

        let mut ok_file = NamedTempFile::new().unwrap();
        ok_file
            .write_all(b"0123456789abcdef0123456789abcdef_long_enough")
            .unwrap();

        let raw_bad = format!(
            r#"
[admin]
auth_token_env = "FERROGATE_TEST_SOME_ENV"
auth_token_file = "{}"

[defaults.timeouts]
connect = "10s"
total = "5s"

[[upstreams]]
name = "app"
backends = [{{ url = "http://127.0.0.1:3000" }}]

[[routes]]
name = "api"
upstream = "app"
max_request_body_bytes = 0
[routes.timeouts]
connect = "8s"
total = "4s"
[routes.rate_limit]
requests_per_second = 10
burst = 0
key = "header:X-Client-Id"
[routes.auth]
type = "api_key"
keys = []
[routes.transform.request_headers]
add = {{ "X-Bad" = "line1\nline2" }}
remove = ["Connection"]
[routes.transform.response_headers]
set = {{ "X-Ok" = "yes" }}
remove = ["Transfer-Encoding"]
"#,
            short_file.path().display()
        );

        let loaded = load_str(Path::new("edge.toml"), &raw_bad).unwrap();
        let report = validate(&loaded.config, ValidationMode::Run);
        let rules: Vec<&str> = report.errors().map(|d| d.rule).collect();
        assert!(rules.contains(&"V-12"));
        assert!(rules.contains(&"V-13"));
        assert!(rules.contains(&"V-21"));
        assert!(rules.contains(&"V-22"));
        assert!(rules.contains(&"V-23"));
        assert!(rules.contains(&"V-24"));
        assert!(rules.contains(&"V-29"));

        let raw_ok = format!(
            r#"
[admin]
listen = "0.0.0.0:9090"
auth_token_file = "{}"

[[upstreams]]
name = "app"
backends = [{{ url = "http://127.0.0.1:3000" }}]

[[routes]]
name = "api"
upstream = "app"
"#,
            ok_file.path().display()
        );
        let loaded_ok = load_str(Path::new("ok.toml"), &raw_ok).unwrap();
        let report_ok = validate(&loaded_ok.config, ValidationMode::Run);
        assert!(!report_ok.has_errors());
    }
}

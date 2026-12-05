//! Configuration reload loading, validation, and section diffing.

use std::path::Path;

use serde::Serialize;

use crate::config::diagnostics::{resolve_diagnostic_location, resolve_span_location};
use crate::config::load::{LoadError, LoadedConfig, load_file};
use crate::config::model::Config;
use crate::config::validate::{Severity, ValidationMode, validate};

/// Differences between the active configuration and a candidate reload.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigDiff {
    /// Configuration sections whose runtime behavior changed and were applied.
    pub changed: Vec<&'static str>,
    /// Fields that changed on disk but require a process restart to take effect.
    pub restart_required: Vec<&'static str>,
}

/// Structured error item returned when a reload fails loading or validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReloadErrorDetail {
    /// Logical configuration path (e.g., `upstreams[0].backends[0].url`).
    pub path: String,
    /// 1-based line number in the config file, when locatable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// 1-based column number in the config file, when locatable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
    /// Human-readable diagnostic message.
    pub message: String,
    /// Optional remediation hint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Load and semantically validate a configuration file from disk for hot reload.
///
/// # Errors
///
/// Returns a non-empty list of [`ReloadErrorDetail`] entries if reading,
/// parsing, or semantic validation produces errors.
pub fn load_and_validate_for_reload(path: &Path) -> Result<LoadedConfig, Vec<ReloadErrorDetail>> {
    let loaded = load_file(path).map_err(|err| vec![load_error_to_detail(&err)])?;
    let report = validate(&loaded.config, ValidationMode::Run);

    for warn_diag in report
        .diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Warning)
    {
        tracing::warn!(
            rule = warn_diag.rule,
            path = %warn_diag.path,
            message = %warn_diag.message,
            "configuration reload warning"
        );
    }

    if report.has_errors() {
        let errors = report
            .diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .map(|d| {
                let loc = resolve_diagnostic_location(&loaded.source, &d.path);
                ReloadErrorDetail {
                    path: d.path.clone(),
                    line: loc.map(|(line, _)| line),
                    column: loc.map(|(_, col)| col),
                    message: d.message.clone(),
                    hint: d.hint.clone(),
                }
            })
            .collect();
        return Err(errors);
    }

    Ok(loaded)
}

fn load_error_to_detail(err: &LoadError) -> ReloadErrorDetail {
    match err {
        LoadError::Parse {
            source_text,
            span,
            message,
            ..
        } => {
            let loc = span
                .as_ref()
                .and_then(|r| resolve_span_location(source_text, r.clone()));
            ReloadErrorDetail {
                path: "config".to_owned(),
                line: loc.map(|(line, _)| line),
                column: loc.map(|(_, col)| col),
                message: message.clone(),
                hint: Some("check TOML syntax and field names".to_owned()),
            }
        }
        LoadError::Io { .. } | LoadError::FileTooLarge { .. } | LoadError::InvalidUtf8 { .. } => {
            ReloadErrorDetail {
                path: "config".to_owned(),
                line: None,
                column: None,
                message: err.to_string(),
                hint: None,
            }
        }
    }
}

/// Compare `old` and `new` configurations, separating applied hot-reloadable
/// changes from changes that require a process restart.
#[must_use]
pub fn diff_config_sections(old: &Config, new: &Config) -> ConfigDiff {
    let mut changed = Vec::new();
    let mut restart_required = Vec::new();

    diff_server_section(old, new, &mut changed, &mut restart_required);
    diff_tls_section(old, new, &mut restart_required);
    diff_admin_and_logging(old, new, &mut changed, &mut restart_required);

    if old.upstreams != new.upstreams {
        changed.push("upstreams");
    }
    if old.routes != new.routes {
        changed.push("routes");
    }
    if old.defaults != new.defaults {
        changed.push("defaults");
    }

    ConfigDiff {
        changed,
        restart_required,
    }
}

fn diff_server_section(
    old: &Config,
    new: &Config,
    changed: &mut Vec<&'static str>,
    restart_required: &mut Vec<&'static str>,
) {
    if old.server.listen != new.server.listen {
        restart_required.push("server.listen");
    }
    if old.server.max_connections != new.server.max_connections {
        restart_required.push("server.max_connections");
    }
    if old.server.header_read_timeout != new.server.header_read_timeout {
        restart_required.push("server.header_read_timeout");
    }
    if old.server.keep_alive_timeout != new.server.keep_alive_timeout {
        restart_required.push("server.keep_alive_timeout");
    }
    if old.server.http2 != new.server.http2 {
        restart_required.push("server.http2");
    }

    let reloadable_server_changed = old.server.max_header_bytes != new.server.max_header_bytes
        || old.server.max_uri_bytes != new.server.max_uri_bytes
        || old.server.trusted_proxies != new.server.trusted_proxies
        || old.server.preserve_host != new.server.preserve_host
        || old.server.add_via != new.server.add_via
        || old.server.drain_timeout != new.server.drain_timeout;
    if reloadable_server_changed {
        changed.push("server");
    }
}

fn diff_tls_section(old: &Config, new: &Config, restart_required: &mut Vec<&'static str>) {
    match (&old.tls, &new.tls) {
        (None, None) => {}
        (Some(_), None) | (None, Some(_)) => restart_required.push("tls"),
        (Some(o), Some(n)) => {
            if o.listen != n.listen {
                restart_required.push("tls.listen");
            }
            if o.cert_file != n.cert_file {
                restart_required.push("tls.cert_file");
            }
            if o.key_file != n.key_file {
                restart_required.push("tls.key_file");
            }
            if o.min_version != n.min_version {
                restart_required.push("tls.min_version");
            }
            if o.handshake_timeout != n.handshake_timeout {
                restart_required.push("tls.handshake_timeout");
            }
            if o.reload_on_sighup != n.reload_on_sighup {
                restart_required.push("tls.reload_on_sighup");
            }
        }
    }
}

fn diff_admin_and_logging(
    old: &Config,
    new: &Config,
    changed: &mut Vec<&'static str>,
    restart_required: &mut Vec<&'static str>,
) {
    if old.admin.listen != new.admin.listen {
        restart_required.push("admin.listen");
    }
    if old.admin.auth_token_env != new.admin.auth_token_env {
        restart_required.push("admin.auth_token_env");
    }
    if old.admin.auth_token_file != new.admin.auth_token_file {
        restart_required.push("admin.auth_token_file");
    }

    if old.logging.format != new.logging.format {
        restart_required.push("logging.format");
    }
    if old.logging.level != new.logging.level {
        restart_required.push("logging.level");
    }
    if old.logging.access_log != new.logging.access_log
        || old.logging.log_query != new.logging.log_query
    {
        changed.push("logging");
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use super::*;

    #[test]
    fn diff_detects_restart_required_and_hot_reloadable_fields() {
        let old = Config::default();
        let mut new = Config::default();
        new.server.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999);
        new.server.preserve_host = true;
        new.logging.access_log = false;

        let diff = diff_config_sections(&old, &new);
        assert!(diff.restart_required.contains(&"server.listen"));
        assert!(diff.changed.contains(&"server"));
        assert!(diff.changed.contains(&"logging"));
    }
}

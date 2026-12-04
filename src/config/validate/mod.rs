//! Semantic configuration validation collecting all errors and warnings.

pub(crate) mod helpers;
mod rules;

use crate::config::model::Config;

/// Mode controlling whether missing environment variables are warnings or errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationMode {
    /// `ferrogate check`: missing `*_env` variables produce warnings.
    Check,
    /// `ferrogate run`: missing `*_env` variables produce errors.
    Run,
}

/// Severity of a validation diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// Configuration is invalid and cannot be applied.
    Error,
    /// Configuration is valid but has a potential operational issue.
    Warning,
}

/// A single validation error or warning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    /// Rule identifier from `DATABASE_SCHEMA.md` §4 (e.g. `"V-02"`).
    pub rule: &'static str,
    /// Diagnostic severity.
    pub severity: Severity,
    /// Logical TOML path (e.g. `"upstreams[0].name"`).
    pub path: String,
    /// Human-readable description of the problem.
    pub message: String,
    /// Optional actionable fix hint.
    pub hint: Option<String>,
}

/// Aggregated validation output containing all collected errors and warnings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidationReport {
    /// All diagnostics emitted during validation.
    pub diagnostics: Vec<Diagnostic>,
}

impl ValidationReport {
    /// Returns `true` if at least one [`Severity::Error`] diagnostic was recorded.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
    }

    /// Iterates over all error diagnostics.
    pub fn errors(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
    }

    /// Iterates over all warning diagnostics.
    pub fn warnings(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning)
    }

    pub(crate) fn error(
        &mut self,
        rule: &'static str,
        path: impl Into<String>,
        message: impl Into<String>,
        hint: Option<String>,
    ) {
        self.diagnostics.push(Diagnostic {
            rule,
            severity: Severity::Error,
            path: path.into(),
            message: message.into(),
            hint,
        });
    }

    pub(crate) fn warn(
        &mut self,
        rule: &'static str,
        path: impl Into<String>,
        message: impl Into<String>,
        hint: Option<String>,
    ) {
        self.diagnostics.push(Diagnostic {
            rule,
            severity: Severity::Warning,
            path: path.into(),
            message: message.into(),
            hint,
        });
    }
}

/// Validate a parsed [`Config`] against all semantic rules (`V-01`..`V-30`).
///
/// Collects every violation rather than failing on the first error.
#[must_use]
pub fn validate(config: &Config, mode: ValidationMode) -> ValidationReport {
    let mut report = ValidationReport::default();

    rules::validate_server(&config.server, &mut report);
    rules::validate_listen_uniqueness(config, &mut report);
    if let Some(tls) = &config.tls {
        rules::validate_tls(tls, &mut report);
    }
    rules::validate_admin(&config.admin, mode, &mut report);
    rules::validate_logging(&config.logging, &mut report);
    rules::validate_defaults(&config.defaults, &mut report);

    let upstream_map = rules::validate_upstreams(config, &mut report);
    rules::validate_routes(config, &upstream_map, &mut report);

    report
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::config::load::load_str;

    #[test]
    fn collects_multiple_validation_errors_in_one_pass() {
        let raw = r#"
[server]
trusted_proxies = ["0.0.0.0/0"]

[[upstreams]]
name = "BadName"
backends = []

[[routes]]
name = "r1"
path_prefix = "no-slash"
upstream = "missing"
"#;
        let loaded = load_str(Path::new("multi.toml"), raw).unwrap();
        let report = validate(&loaded.config, ValidationMode::Check);
        assert!(report.has_errors());
        let rules: Vec<&str> = report.errors().map(|d| d.rule).collect();
        assert!(rules.contains(&"V-25"));
        assert!(rules.contains(&"V-02"));
        assert!(rules.contains(&"V-05"));
        assert!(rules.contains(&"V-04"));
        assert!(rules.contains(&"V-17"));
    }
}

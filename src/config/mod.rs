//! Configuration loading, validation, redaction, and diagnostics.

pub mod diagnostics;
pub mod load;
pub mod model;
pub mod redact;
pub mod reload;
pub mod validate;

pub use diagnostics::{
    render_diagnostic, render_load_error, render_validation_report, resolve_diagnostic_location,
    resolve_span_location,
};
pub use load::{LoadError, LoadedConfig, MAX_CONFIG_BYTES, load_file, load_str};
pub use model::Config;
pub use redact::{REDACTED_PLACEHOLDER, Secret, redacted_config, render_redacted_toml};
pub use reload::{
    ConfigDiff, ReloadErrorDetail, diff_config_sections, load_and_validate_for_reload,
};
pub use validate::{Diagnostic, Severity, ValidationMode, ValidationReport, validate};

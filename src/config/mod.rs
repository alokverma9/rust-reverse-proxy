//! Configuration loading, validation, redaction, and diagnostics.

pub mod load;
pub mod model;
pub mod validate;

pub use load::{LoadError, LoadedConfig, MAX_CONFIG_BYTES, load_file, load_str};
pub use model::Config;
pub use validate::{Diagnostic, Severity, ValidationMode, ValidationReport, validate};

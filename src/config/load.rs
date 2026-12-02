//! TOML configuration file loader with size cap and span retention.

use std::fs::File;
use std::io::Read;
use std::ops::Range;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::config::model::Config;

/// Maximum permitted configuration file size (1 MiB, per V-30).
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;

/// A successfully parsed configuration along with its origin path and raw source.
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    /// Parsed configuration model.
    pub config: Config,
    /// Original file path (or `<stdin>` / `<memory>` in tests).
    pub path: PathBuf,
    /// Raw UTF-8 TOML source retained for span-accurate diagnostics.
    pub source: String,
}

/// Errors returned while reading or parsing a configuration file.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LoadError {
    /// Failed to open or read the configuration file.
    #[error("failed to read config file `{path}`: {source}")]
    Io {
        /// Path that failed to read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Configuration file exceeds `MAX_CONFIG_BYTES`.
    #[error("config file `{path}` exceeds maximum size of {max_bytes} bytes")]
    FileTooLarge {
        /// Path of the oversized file.
        path: PathBuf,
        /// Maximum allowed byte length.
        max_bytes: usize,
    },

    /// Configuration file is not valid UTF-8.
    #[error("config file `{path}` is not valid UTF-8: {source}")]
    InvalidUtf8 {
        /// Path of the non-UTF-8 file.
        path: PathBuf,
        /// UTF-8 decoding error.
        #[source]
        source: std::string::FromUtf8Error,
    },

    /// TOML syntax or schema deserialization error.
    #[error("failed to parse config file `{path}`: {message}")]
    Parse {
        /// Path of the config file.
        path: PathBuf,
        /// Raw TOML source text for span rendering.
        source_text: String,
        /// Byte span in `source_text`, if reported by the parser.
        span: Option<Range<usize>>,
        /// Human-readable parser error message.
        message: String,
    },
}

/// Load and parse a TOML configuration file from `path`.
///
/// Enforces a hard [`MAX_CONFIG_BYTES`] (1 MiB) read cap before parsing.
///
/// # Errors
///
/// Returns [`LoadError`] if the file cannot be read, exceeds 1 MiB, is not
/// valid UTF-8, or fails TOML/schema deserialization.
pub fn load_file(path: &Path) -> Result<LoadedConfig, LoadError> {
    let file = File::open(path).map_err(|source| LoadError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    let mut buf = Vec::new();
    let limit = (MAX_CONFIG_BYTES as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|source| LoadError::Io {
            path: path.to_path_buf(),
            source,
        })?;

    if buf.len() > MAX_CONFIG_BYTES {
        return Err(LoadError::FileTooLarge {
            path: path.to_path_buf(),
            max_bytes: MAX_CONFIG_BYTES,
        });
    }

    let raw = String::from_utf8(buf).map_err(|source| LoadError::InvalidUtf8 {
        path: path.to_path_buf(),
        source,
    })?;

    load_str(path, &raw)
}

/// Parse a TOML configuration from an in-memory string, retaining `path` and source.
///
/// # Errors
///
/// Returns [`LoadError::Parse`] if TOML deserialization fails.
pub fn load_str(path: &Path, raw: &str) -> Result<LoadedConfig, LoadError> {
    match toml::from_str::<Config>(raw) {
        Ok(config) => Ok(LoadedConfig {
            config,
            path: path.to_path_buf(),
            source: raw.to_owned(),
        }),
        Err(err) => Err(LoadError::Parse {
            path: path.to_path_buf(),
            source_text: raw.to_owned(),
            span: err.span(),
            message: err.message().to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::time::Duration;

    use tempfile::NamedTempFile;

    use super::*;

    #[test]
    fn loads_minimal_toml_with_humantime_durations() {
        let raw = r#"
[server]
header_read_timeout = "15s"

[[upstreams]]
name = "app"
backends = [{ url = "http://127.0.0.1:3000" }]

[[routes]]
name = "all"
upstream = "app"
"#;
        let loaded = load_str(Path::new("test.toml"), raw).unwrap();
        assert_eq!(
            loaded.config.server.header_read_timeout,
            Duration::from_secs(15)
        );
        assert_eq!(loaded.config.upstreams.len(), 1);
        assert_eq!(loaded.config.routes.len(), 1);
    }

    #[test]
    fn rejects_unknown_fields_with_span() {
        let raw = "[server]\nunknown_key = true\n";
        let err = load_str(Path::new("bad.toml"), raw).unwrap_err();
        assert!(matches!(
            &err,
            LoadError::Parse { span: Some(_), message, .. } if message.contains("unknown field")
        ));
    }

    #[test]
    fn rejects_files_larger_than_one_mib() {
        let mut tmp = NamedTempFile::new().unwrap();
        let oversized = vec![b' '; MAX_CONFIG_BYTES + 1];
        tmp.write_all(&oversized).unwrap();

        let err = load_file(tmp.path()).unwrap_err();
        assert!(matches!(err, LoadError::FileTooLarge { .. }));
    }

    #[test]
    fn rejects_invalid_utf8() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(&[0xff, 0xfe, 0x00]).unwrap();

        let err = load_file(tmp.path()).unwrap_err();
        assert!(matches!(err, LoadError::InvalidUtf8 { .. }));
    }
}

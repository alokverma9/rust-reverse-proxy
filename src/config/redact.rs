//! Secret wrapper and configuration redaction for safe printing and debugging.

use std::fmt;

use serde::Serialize;

use crate::config::model::Config;

/// Redacted placeholder emitted when formatting or serializing secrets.
pub const REDACTED_PLACEHOLDER: &str = "[REDACTED]";

/// Wrapper around a sensitive value whose `Debug` and `Serialize`
/// implementations always emit `[REDACTED]`.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret<T> {
    inner: T,
}

impl<T> Secret<T> {
    /// Wrap a sensitive value.
    #[must_use]
    pub const fn new(inner: T) -> Self {
        Self { inner }
    }

    /// Explicitly access the underlying secret value.
    #[must_use]
    pub const fn expose(&self) -> &T {
        &self.inner
    }
}

impl<T> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_PLACEHOLDER)
    }
}

impl<T> Serialize for Secret<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(REDACTED_PLACEHOLDER)
    }
}

/// Return a clone of `config` with sensitive fields replaced by `[REDACTED]`.
#[must_use]
pub fn redacted_config(config: &Config) -> Config {
    let mut cloned = config.clone();
    for route in &mut cloned.routes {
        if let Some(auth) = &mut route.auth {
            for key in &mut auth.keys {
                REDACTED_PLACEHOLDER.clone_into(&mut key.sha256);
            }
        }
    }
    cloned
}

/// Render the effective configuration as pretty TOML with sensitive fields redacted.
///
/// # Errors
///
/// Returns `toml::ser::Error` if TOML serialization fails.
pub fn render_redacted_toml(config: &Config) -> Result<String, toml::ser::Error> {
    toml::to_string_pretty(&redacted_config(config))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::config::load::load_str;

    #[test]
    fn secret_redacts_debug_and_serialize() {
        let secret = Secret::new("top-secret-token-value-1234567890");
        assert_eq!(format!("{secret:?}"), REDACTED_PLACEHOLDER);

        let serialized = toml::to_string(&serde_json_wrapper(&secret)).unwrap();
        assert!(!serialized.contains("top-secret-token-value"));
        assert!(serialized.contains(REDACTED_PLACEHOLDER));
        assert_eq!(*secret.expose(), "top-secret-token-value-1234567890");
    }

    #[derive(Serialize)]
    struct Wrapper<'a, T> {
        token: &'a Secret<T>,
    }

    fn serde_json_wrapper<T>(token: &Secret<T>) -> Wrapper<'_, T> {
        Wrapper { token }
    }

    #[test]
    fn render_redacted_toml_masks_api_key_digests() {
        let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let raw = format!(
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
        );
        let loaded = load_str(Path::new("redact.toml"), &raw).unwrap();
        let printed = render_redacted_toml(&loaded.config).unwrap();
        assert!(!printed.contains(digest));
        assert!(printed.contains(REDACTED_PLACEHOLDER));
        assert!(printed.contains("partner-a"));
    }
}

//! Constant-time bearer-token authentication for the admin plane.

use std::fs;
use std::path::PathBuf;

use subtle::ConstantTimeEq;

use crate::admin::AdminError;
use crate::config::Secret;
use crate::config::model::AdminConfig;

/// Minimum required length (in bytes) for an admin bearer token.
pub const MIN_ADMIN_TOKEN_LEN: usize = 32;

/// Load the configured admin bearer token from `auth_token_env` or `auth_token_file`.
///
/// Enforces that non-loopback admin listeners have a token configured and that
/// any configured token is at least [`MIN_ADMIN_TOKEN_LEN`] characters.
///
/// # Errors
///
/// Returns [`AdminError`] if a non-loopback bind lacks a token, a configured
/// token source cannot be read, or the token is shorter than 32 characters.
pub fn load_admin_token(cfg: &AdminConfig) -> Result<Option<Secret<String>>, AdminError> {
    let token = if let Some(env_name) = &cfg.auth_token_env {
        let val = std::env::var(env_name).map_err(|_| AdminError::MissingTokenEnv {
            env_name: env_name.clone(),
        })?;
        Some(val)
    } else if let Some(path) = &cfg.auth_token_file {
        let raw = fs::read_to_string(path).map_err(|source| AdminError::TokenFileRead {
            path: path.clone(),
            source,
        })?;
        Some(raw.trim_end_matches(['\r', '\n']).to_owned())
    } else {
        None
    };

    if let Some(ref tok) = token
        && tok.len() < MIN_ADMIN_TOKEN_LEN
    {
        return Err(AdminError::TokenTooShort {
            min_len: MIN_ADMIN_TOKEN_LEN,
        });
    }

    if !cfg.listen.ip().is_loopback() && token.is_none() {
        return Err(AdminError::NonLoopbackRequiresToken { addr: cfg.listen });
    }

    Ok(token.map(Secret::new))
}

/// Verify an `Authorization: Bearer <token>` header in constant time.
#[must_use]
pub fn verify_bearer_token(header_value: Option<&str>, expected: &str) -> bool {
    let Some(raw) = header_value else {
        return false;
    };
    let Some(candidate) = raw.strip_prefix("Bearer ") else {
        return false;
    };
    if candidate.len() != expected.len() {
        return false;
    }
    bool::from(candidate.as_bytes().ct_eq(expected.as_bytes()))
}

/// Helper to build a token file path error (used by tests/callers).
#[allow(dead_code)] // reason: kept for structured error construction
pub(crate) fn token_file_err(path: PathBuf, source: std::io::Error) -> AdminError {
    AdminError::TokenFileRead { path, source }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use super::*;

    #[test]
    fn verify_bearer_token_accepts_exact_match_and_rejects_mismatches() {
        let secret = "0123456789abcdef0123456789abcdef";
        assert!(verify_bearer_token(
            Some(&format!("Bearer {secret}")),
            secret
        ));
        assert!(!verify_bearer_token(None, secret));
        assert!(!verify_bearer_token(Some(secret), secret));
        assert!(!verify_bearer_token(Some("Basic abc"), secret));
        assert!(!verify_bearer_token(
            Some("Bearer 0123456789abcdef0123456789abcdeg"),
            secret
        ));
        assert!(!verify_bearer_token(Some("Bearer short"), secret));
    }

    #[test]
    fn non_loopback_bind_without_token_is_rejected() {
        let cfg = AdminConfig {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9090),
            auth_token_env: None,
            auth_token_file: None,
        };
        let err = load_admin_token(&cfg).unwrap_err();
        assert!(matches!(err, AdminError::NonLoopbackRequiresToken { .. }));
    }

    #[test]
    fn short_token_file_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tok");
        fs::write(&path, "too-short\n").unwrap();
        let cfg = AdminConfig {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9090),
            auth_token_env: None,
            auth_token_file: Some(path),
        };
        let err = load_admin_token(&cfg).unwrap_err();
        assert!(matches!(err, AdminError::TokenTooShort { .. }));
    }
}

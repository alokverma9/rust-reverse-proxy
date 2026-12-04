//! Idempotent pre-response retry policy for upstream connection failures.

use http::{HeaderMap, Method, header};

use crate::config::model::RetryConfig;

/// Compiled retry policy for an upstream pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total attempts allowed (`1..=3`), including the initial attempt.
    pub max_attempts: u8,
    /// HTTP methods eligible for automatic retry.
    pub methods: Vec<Method>,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self::from_config(&RetryConfig::default())
    }
}

impl RetryPolicy {
    /// Compile a [`RetryPolicy`] from [`RetryConfig`].
    #[must_use]
    pub fn from_config(cfg: &RetryConfig) -> Self {
        let methods = cfg
            .methods
            .iter()
            .filter_map(|m| Method::from_bytes(m.as_bytes()).ok())
            .collect();
        Self {
            max_attempts: cfg.max_attempts.clamp(1, 3),
            methods,
        }
    }

    /// Return `true` if a request with `method` and `has_body` may be retried on
    /// a pre-response connection failure.
    #[must_use]
    pub fn is_eligible(&self, method: &Method, has_body: bool) -> bool {
        self.max_attempts > 1 && !has_body && self.methods.iter().any(|m| m == method)
    }
}

/// Return `true` if request headers indicate a non-empty or chunked body.
#[must_use]
pub fn headers_indicate_body(headers: &HeaderMap) -> bool {
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return true;
    }
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .is_some_and(|len| len > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_allows_only_bodyless_safe_methods() {
        let policy = RetryPolicy::default();
        assert_eq!(policy.max_attempts, 2);
        assert!(policy.is_eligible(&Method::GET, false));
        assert!(policy.is_eligible(&Method::HEAD, false));
        assert!(policy.is_eligible(&Method::OPTIONS, false));
        assert!(!policy.is_eligible(&Method::GET, true));
        assert!(!policy.is_eligible(&Method::POST, false));
        assert!(!policy.is_eligible(&Method::PUT, false));
        assert!(!policy.is_eligible(&Method::DELETE, false));
    }

    #[test]
    fn clamps_max_attempts_to_three() {
        let policy = RetryPolicy::from_config(&RetryConfig {
            max_attempts: 99,
            methods: vec!["GET".to_owned()],
        });
        assert_eq!(policy.max_attempts, 3);
    }
}

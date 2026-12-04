//! Constant-time API-key authentication backed by SHA-256 digests.

use std::sync::Arc;

use http::{HeaderMap, HeaderName};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::model::AuthConfig;

/// Single compiled API key entry (stores only the key label and 32-byte SHA-256 digest).
#[derive(Clone)]
struct CompiledApiKey {
    name: Arc<str>,
    digest: [u8; 32],
}

impl std::fmt::Debug for CompiledApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledApiKey")
            .field("name", &self.name)
            .field("digest", &"[REDACTED]")
            .finish()
    }
}

/// Per-route API-key authenticator.
#[derive(Debug, Clone)]
pub struct ApiKeyStore {
    header: HeaderName,
    keys: Vec<CompiledApiKey>,
}

/// Successful authentication result containing only the non-secret key label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedKey {
    /// Human-readable key label from config (`auth.keys[].name`), never the raw secret.
    pub name: Arc<str>,
}

impl ApiKeyStore {
    /// Build an [`ApiKeyStore`] from a validated [`AuthConfig`].
    ///
    /// Invalid header names or malformed hex digests are skipped defensively
    /// (config validation rejects them before runtime).
    #[must_use]
    pub fn from_config(cfg: &AuthConfig) -> Self {
        let header = HeaderName::from_bytes(cfg.header.as_bytes())
            .unwrap_or_else(|_| HeaderName::from_static("x-api-key"));
        let mut keys = Vec::with_capacity(cfg.keys.len());
        for entry in &cfg.keys {
            if let Some(digest) = decode_sha256_hex(&entry.sha256) {
                keys.push(CompiledApiKey {
                    name: Arc::from(entry.name.as_str()),
                    digest,
                });
            }
        }
        Self { header, keys }
    }

    /// Authenticate an inbound request's headers in constant time.
    ///
    /// Every configured key digest is compared without early exit so timing
    /// does not leak which key matched or how many keys exist before a match.
    /// Returns `None` if the credential header is missing, non-UTF-8, empty, or
    /// does not match any configured key.
    #[must_use]
    pub fn authenticate(&self, headers: &HeaderMap) -> Option<AuthenticatedKey> {
        let raw = headers.get(&self.header)?.to_str().ok()?.trim();
        if raw.is_empty() {
            return None;
        }

        let candidate: [u8; 32] = Sha256::digest(raw.as_bytes()).into();
        let mut matched_idx: Option<usize> = None;

        // Compare all digests without early return to avoid leaking match position.
        for (idx, entry) in self.keys.iter().enumerate() {
            if bool::from(candidate.ct_eq(&entry.digest)) {
                matched_idx = Some(idx);
            }
        }

        matched_idx.map(|idx| AuthenticatedKey {
            name: Arc::clone(&self.keys[idx].name),
        })
    }

    /// Configured credential header name.
    #[must_use]
    pub const fn header_name(&self) -> &HeaderName {
        &self.header
    }
}

/// Decode a 64-character hex string (optionally prefixed with `sha256:`) into 32 bytes.
#[must_use]
pub fn decode_sha256_hex(raw: &str) -> Option<[u8; 32]> {
    let hex = raw.strip_prefix("sha256:").unwrap_or(raw);
    if hex.len() != 64 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0_u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use crate::config::model::{ApiKeyEntry, AuthType};

    use super::*;

    fn sha256_hex(input: &str) -> String {
        let digest: [u8; 32] = Sha256::digest(input.as_bytes()).into();
        let mut s = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    fn store_with(header: &str, keys: &[(&str, &str)]) -> ApiKeyStore {
        let cfg = AuthConfig {
            kind: AuthType::ApiKey,
            header: header.to_owned(),
            keys: keys
                .iter()
                .map(|(name, raw)| ApiKeyEntry {
                    name: (*name).to_owned(),
                    sha256: sha256_hex(raw),
                })
                .collect(),
        };
        ApiKeyStore::from_config(&cfg)
    }

    #[test]
    fn accepts_valid_key_and_rejects_missing_or_wrong_key() {
        let store = store_with(
            "X-Api-Key",
            &[
                ("partner-a", "super-secret-key-alpha-12345"),
                ("partner-b", "super-secret-key-beta-67890"),
            ],
        );

        let empty = HeaderMap::new();
        assert!(store.authenticate(&empty).is_none());

        let mut wrong = HeaderMap::new();
        wrong.insert("x-api-key", HeaderValue::from_static("wrong-key"));
        assert!(store.authenticate(&wrong).is_none());

        let mut valid_b = HeaderMap::new();
        valid_b.insert(
            "x-api-key",
            HeaderValue::from_static("super-secret-key-beta-67890"),
        );
        let auth = store.authenticate(&valid_b).unwrap();
        assert_eq!(auth.name.as_ref(), "partner-b");
    }

    #[test]
    fn custom_header_name_is_respected() {
        let store = store_with("Authorization-Key", &[("svc", "tok-1234567890")]);
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization-key",
            HeaderValue::from_static("tok-1234567890"),
        );
        assert_eq!(store.authenticate(&headers).unwrap().name.as_ref(), "svc");
    }

    #[test]
    fn debug_representation_redacts_digest() {
        let store = store_with("X-Api-Key", &[("partner-a", "canary-secret-value")]);
        let dbg = format!("{store:?}");
        assert!(dbg.contains("partner-a"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&sha256_hex("canary-secret-value")));
    }
}

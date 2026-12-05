//! Request path normalization to prevent route-bypass and path-traversal attacks.

use thiserror::Error;

/// Errors returned when normalizing an inbound request path.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PathError {
    /// Path does not begin with `/`.
    #[error("path must start with `/`")]
    MustStartWithSlash,

    /// Path contains a raw or percent-encoded NUL byte (`\0` / `%00`).
    #[error("path contains a NUL byte")]
    NullByte,

    /// Path contains an ASCII or Unicode control character.
    #[error("path contains a control character")]
    ControlChar,

    /// Path contains malformed percent-encoding (e.g. `%ZZ` or truncated `%2`).
    #[error("path contains invalid percent-encoding")]
    InvalidPercentEncoding,

    /// Path contains a `..` traversal segment after decoding unreserved characters.
    #[error("path contains a `..` traversal segment")]
    PathTraversal,
}

/// Normalize an inbound HTTP request path before route matching and forwarding.
///
/// Normalization rules:
/// 1. Path must start with `/`.
/// 2. Raw or percent-encoded NUL bytes and ASCII control characters are rejected.
/// 3. Percent-encoded **unreserved** characters (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`)
///    are decoded; reserved percent-encodings are preserved with uppercase hex digits.
/// 4. Consecutive slashes (`//`) and `.` segments are collapsed.
/// 5. Any `..` segment after decoding is rejected as [`PathError::PathTraversal`].
///
/// # Errors
///
/// Returns [`PathError`] if the path is malformed, contains NUL/control bytes,
/// or attempts `..` traversal.
pub fn normalize_path(raw: &str) -> Result<String, PathError> {
    if !raw.starts_with('/') {
        return Err(PathError::MustStartWithSlash);
    }

    let decoded = decode_unreserved(raw)?;
    let trailing_slash = decoded.ends_with('/') || decoded.ends_with("/.");

    let mut segments: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        match seg {
            "" | "." => {}
            ".." => return Err(PathError::PathTraversal),
            other => segments.push(other),
        }
    }

    if segments.is_empty() {
        return Ok("/".to_owned());
    }

    let mut out = String::with_capacity(decoded.len());
    for seg in segments {
        out.push('/');
        out.push_str(seg);
    }
    if trailing_slash {
        out.push('/');
    }
    Ok(out)
}

fn decode_unreserved(raw: &str) -> Result<String, PathError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b == 0 {
            return Err(PathError::NullByte);
        }
        if b.is_ascii_control() {
            return Err(PathError::ControlChar);
        }
        if b == b'%' {
            let Some(&h1) = bytes.get(i + 1) else {
                return Err(PathError::InvalidPercentEncoding);
            };
            let Some(&h2) = bytes.get(i + 2) else {
                return Err(PathError::InvalidPercentEncoding);
            };
            let (Some(d1), Some(d2)) = (hex_val(h1), hex_val(h2)) else {
                return Err(PathError::InvalidPercentEncoding);
            };
            let decoded = (d1 << 4) | d2;
            if decoded == 0 {
                return Err(PathError::NullByte);
            }
            if is_unreserved(decoded) {
                out.push(decoded);
            } else {
                out.push(b'%');
                out.push(h1.to_ascii_uppercase());
                out.push(h2.to_ascii_uppercase());
            }
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }

    // Input was valid UTF-8 and we only transformed ASCII bytes (< 0x80).
    let decoded = String::from_utf8(out).map_err(|_| PathError::InvalidPercentEncoding)?;
    if decoded.chars().any(char::is_control) {
        return Err(PathError::ControlChar);
    }
    Ok(decoded)
}

const fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn normalizes_slashes_dots_and_unreserved_encodings() {
        assert_eq!(normalize_path("/"), Ok("/".to_owned()));
        assert_eq!(normalize_path("///"), Ok("/".to_owned()));
        assert_eq!(normalize_path("/api//v1/"), Ok("/api/v1/".to_owned()));
        assert_eq!(normalize_path("/api/./v1"), Ok("/api/v1".to_owned()));
        assert_eq!(normalize_path("/api/."), Ok("/api/".to_owned()));
        assert_eq!(normalize_path("/%61pi/%761"), Ok("/api/v1".to_owned()));
        assert_eq!(normalize_path("/a%2fb"), Ok("/a%2Fb".to_owned()));
        assert_eq!(normalize_path("/foo..bar"), Ok("/foo..bar".to_owned()));
    }

    #[test]
    fn rejects_traversal_nul_and_malformed_encodings() {
        assert_eq!(normalize_path(""), Err(PathError::MustStartWithSlash));
        assert_eq!(normalize_path("api"), Err(PathError::MustStartWithSlash));
        assert_eq!(
            normalize_path("/api/../admin"),
            Err(PathError::PathTraversal)
        );
        assert_eq!(
            normalize_path("/%2e%2e/admin"),
            Err(PathError::PathTraversal)
        );
        assert_eq!(normalize_path("/api/%2E%2E"), Err(PathError::PathTraversal));
        assert_eq!(normalize_path("/api\0"), Err(PathError::NullByte));
        assert_eq!(normalize_path("/api%00"), Err(PathError::NullByte));
        assert_eq!(
            normalize_path("//\u{0096}admin"),
            Err(PathError::ControlChar)
        );
        assert_eq!(
            normalize_path("/api%ZZ"),
            Err(PathError::InvalidPercentEncoding)
        );
        assert_eq!(
            normalize_path("/api%2"),
            Err(PathError::InvalidPercentEncoding)
        );
    }

    proptest! {
        #[test]
        fn normalization_is_idempotent_and_never_has_dot_dot_segment(
            raw in "/[a-zA-Z0-9._~/%-]{0,64}"
        ) {
            if let Ok(norm) = normalize_path(&raw) {
                prop_assert!(norm.starts_with('/'));
                prop_assert!(!norm.split('/').any(|s| s == ".."));
                prop_assert!(!norm.contains("//"));
                prop_assert_eq!(normalize_path(&norm), Ok(norm));
            }
        }
    }
}

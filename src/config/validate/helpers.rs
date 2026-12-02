//! Pure helper validators for configuration fields.

use std::net::Ipv6Addr;
use std::time::Duration;

/// Maximum standard timeout duration (1 hour, per V-13).
pub const MAX_DURATION: Duration = Duration::from_secs(3600);

/// Maximum drain timeout duration (10 minutes, per V-13).
pub const MAX_DRAIN_DURATION: Duration = Duration::from_secs(600);

/// Maximum request body size (1 GiB, per V-24).
pub const MAX_BODY_BYTES: u64 = 1024 * 1024 * 1024;

/// Hop-by-hop and forbidden header names (lowercase) per RFC 9110 §7.6.1 and V-22/V-23.
const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Validate an upstream or route identifier: `^[a-z0-9][a-z0-9_-]{0,62}$`.
pub fn is_valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

/// Validate an environment variable name: `^[A-Z_][A-Z0-9_]*$`.
pub fn is_valid_env_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_uppercase() || first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

/// Validate a backend URL per V-06: `http://` or `https://`, host, optional valid port,
/// and no userinfo, path, query, or fragment.
pub fn validate_backend_url(raw: &str) -> Result<(), &'static str> {
    let rest = if let Some(r) = raw.strip_prefix("http://") {
        r
    } else if let Some(r) = raw.strip_prefix("https://") {
        r
    } else {
        return Err("backend URL must start with `http://` or `https://`");
    };

    if rest.is_empty() {
        return Err("backend URL is missing a host");
    }
    if rest.contains('@') {
        return Err("backend URL must not contain userinfo (`@`)");
    }
    if rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return Err("backend URL must not contain a path, query, or fragment");
    }

    if let Some(after_bracket) = rest.strip_prefix('[') {
        let Some((addr_str, port_part)) = after_bracket.split_once(']') else {
            return Err("unclosed IPv6 bracket in backend URL");
        };
        if addr_str.parse::<Ipv6Addr>().is_err() {
            return Err("invalid IPv6 address in backend URL");
        }
        if !port_part.is_empty() {
            let Some(port_str) = port_part.strip_prefix(':') else {
                return Err("unexpected characters after IPv6 address in backend URL");
            };
            validate_port(port_str)?;
        }
        return Ok(());
    }

    let (host, port_opt) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return Err("backend URL has an empty or invalid host");
    }
    if let Some(port_str) = port_opt {
        if port_str.contains(':') {
            return Err("IPv6 addresses in backend URLs must be bracketed (`[::1]:port`)");
        }
        validate_port(port_str)?;
    }
    Ok(())
}

fn validate_port(port_str: &str) -> Result<(), &'static str> {
    if port_str.is_empty() {
        return Err("backend URL has an empty port after `:`");
    }
    match port_str.parse::<u16>() {
        Ok(0) => Err("backend URL port must be in 1..=65535"),
        Ok(_) => Ok(()),
        Err(_) => Err("backend URL port must be a valid 16-bit integer (1..=65535)"),
    }
}

/// Validate a duration is within `(Duration::ZERO, max]`.
pub fn is_valid_duration(d: Duration, max: Duration) -> bool {
    d > Duration::ZERO && d <= max
}

/// Validate a health-check path per V-14.
pub fn is_valid_health_path(path: &str) -> bool {
    path.starts_with('/') && !path.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// Validate `expected_status` expression per V-14 (e.g. `"200"`, `"200-299"`, `"200,204"`).
pub fn is_valid_expected_status(expr: &str) -> bool {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return false;
    }
    trimmed.split(',').all(|part| {
        let p = part.trim();
        if let Some((lo_s, hi_s)) = p.split_once('-') {
            let (Ok(lo), Ok(hi)) = (lo_s.trim().parse::<u16>(), hi_s.trim().parse::<u16>()) else {
                return false;
            };
            (100..=599).contains(&lo) && (100..=599).contains(&hi) && lo <= hi
        } else {
            let Ok(code) = p.parse::<u16>() else {
                return false;
            };
            (100..=599).contains(&code)
        }
    })
}

/// Validate a route `path_prefix` per V-17.
pub fn validate_path_prefix(prefix: &str) -> Result<(), &'static str> {
    if !prefix.starts_with('/') {
        return Err("path_prefix must start with `/`");
    }
    if prefix.contains("//") {
        return Err("path_prefix must not contain `//`");
    }
    if prefix.contains("..") {
        return Err("path_prefix must not contain `..`");
    }
    if prefix.contains('?') || prefix.contains('#') {
        return Err("path_prefix must not contain `?` or `#`");
    }
    if prefix.len() > 1 && prefix.ends_with('/') {
        return Err("path_prefix must not have a trailing `/` (except root `/`)");
    }
    if prefix.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("path_prefix must not contain whitespace or control characters");
    }
    Ok(())
}

/// Check whether `strip_prefix` is a segment-boundary prefix of `path_prefix` per V-20.
pub fn is_segment_prefix(strip: &str, path: &str) -> bool {
    if strip == "/" {
        return true;
    }
    if path == strip {
        return true;
    }
    path.strip_prefix(strip)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Validate a route `host` pattern per V-18 (lowercase DNS name or single leading `*.`).
pub fn validate_host_pattern(host: &str) -> Result<(), &'static str> {
    if host.is_empty() || host.len() > 253 {
        return Err("host must be 1..=253 characters");
    }
    if host.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err("host must be lowercase");
    }
    let domain = if let Some(rest) = host.strip_prefix("*.") {
        if rest.is_empty() || rest.contains('*') {
            return Err("wildcard host may only have a single leading `*.`");
        }
        rest
    } else {
        if host.contains('*') {
            return Err("wildcard `*` is only permitted as a leading `*.`");
        }
        host
    };

    if domain.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }) {
        return Err("host must be a valid lowercase DNS name");
    }
    Ok(())
}

/// Validate an HTTP header name token per RFC 9110 §5.6.2 (`tchar`).
pub fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Validate an HTTP header value per V-23 (visible ASCII + SP/HTAB, no CR/LF/NUL).
pub fn is_valid_header_value(val: &str) -> bool {
    val.bytes()
        .all(|b| b == b'\t' || (0x20..=0x7E).contains(&b))
}

/// Return true if `name` (case-insensitive) is a hop-by-hop header.
pub fn is_hop_by_hop_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    HOP_BY_HOP_HEADERS.contains(&lower.as_str())
}

/// Return true if `name` (case-insensitive) is forbidden in auth/transform configs.
pub fn is_forbidden_header(name: &str, forbid_content_length: bool) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == "host" || is_hop_by_hop_header(&lower) {
        return true;
    }
    forbid_content_length && lower == "content-length"
}

/// Validate a 64-character hex SHA-256 digest string.
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_url_edge_cases() {
        assert!(validate_backend_url("https://[::1]:8443").is_ok());
        assert!(validate_backend_url("http://[::1]").is_ok());
        assert!(validate_backend_url("ftp://127.0.0.1").is_err());
        assert!(validate_backend_url("http://").is_err());
        assert!(validate_backend_url("http://[::1").is_err());
        assert!(validate_backend_url("http://[not-ip]:80").is_err());
        assert!(validate_backend_url("http://[::1]abc").is_err());
        assert!(validate_backend_url("http://::1:80").is_err());
        assert!(validate_backend_url("http://127.0.0.1:").is_err());
        assert!(validate_backend_url("http://127.0.0.1:0").is_err());
        assert!(validate_backend_url("http://127.0.0.1:99999").is_err());
    }

    #[test]
    fn expected_status_and_path_edge_cases() {
        assert!(is_valid_expected_status("200,204,300-304"));
        assert!(!is_valid_expected_status(""));
        assert!(!is_valid_expected_status("abc"));
        assert!(!is_valid_expected_status("300-200"));
        assert!(!is_valid_expected_status("99-200"));

        assert!(validate_path_prefix("/").is_ok());
        assert!(validate_path_prefix("/api/v1").is_ok());
        assert!(validate_path_prefix("api").is_err());
        assert!(validate_path_prefix("/api//v1").is_err());
        assert!(validate_path_prefix("/api/../v1").is_err());
        assert!(validate_path_prefix("/api?x=1").is_err());
        assert!(validate_path_prefix("/api v1").is_err());

        assert!(is_segment_prefix("/", "/api"));
        assert!(is_segment_prefix("/api", "/api"));
        assert!(is_segment_prefix("/api", "/api/v1"));
        assert!(!is_segment_prefix("/ap", "/api/v1"));
    }

    #[test]
    fn host_and_header_edge_cases() {
        assert!(validate_host_pattern("*.example.com").is_ok());
        assert!(validate_host_pattern("").is_err());
        assert!(validate_host_pattern("*.").is_err());
        assert!(validate_host_pattern("a.*.com").is_err());
        assert!(validate_host_pattern("-bad.com").is_err());
        assert!(validate_host_pattern("bad-.com").is_err());

        assert!(is_valid_header_value("hello\tworld"));
        assert!(!is_valid_header_value("bad\nvalue"));
    }
}

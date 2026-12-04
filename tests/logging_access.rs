//! Tests for structured access-log sanitization and control-character escaping.

use ferrogate::proxy::handler::{MAX_LOG_FIELD_BYTES, sanitize_log_field};

#[test]
fn sanitize_log_field_escapes_crlf_and_control_characters() {
    let malicious = "ok\r\n{\"injected\":true}\x00\t";
    let sanitized = sanitize_log_field(malicious);
    assert!(!sanitized.contains('\r'));
    assert!(!sanitized.contains('\n'));
    assert!(!sanitized.contains('\0'));
    assert!(!sanitized.contains('\t'));
    assert!(sanitized.contains("\\r\\n"));
    assert!(sanitized.contains("\\t"));
}

#[test]
fn sanitize_log_field_truncates_at_max_bytes_on_utf8_boundary() {
    let long = "é".repeat(2000); // 4000 bytes
    let sanitized = sanitize_log_field(&long);
    assert!(sanitized.len() <= MAX_LOG_FIELD_BYTES);
    assert!(sanitized.is_char_boundary(sanitized.len()));
}

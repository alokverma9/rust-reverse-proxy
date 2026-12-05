#![no_main]

use std::net::{IpAddr, Ipv4Addr};

use ferrogate::observability::request_id::RequestId;
use ferrogate::proxy::handler::{MAX_LOG_FIELD_BYTES, sanitize_log_field};
use ferrogate::proxy::headers::{
    RequestHeaderPolicy, rewrite_request_headers, rewrite_response_headers, strip_hop_by_hop,
};
use http::{HeaderMap, HeaderName, HeaderValue, header};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut headers = HeaderMap::new();
    for chunk in data.split(|&b| b == b'\n').take(32) {
        let mut parts = chunk.splitn(2, |&b| b == b':');
        let Some(raw_name) = parts.next() else {
            continue;
        };
        let Some(raw_val) = parts.next() else {
            continue;
        };
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(raw_name),
            HeaderValue::from_bytes(raw_val),
        ) {
            headers.append(name, val);
        }
    }

    let mut stripped = headers.clone();
    strip_hop_by_hop(&mut stripped);
    assert!(!stripped.contains_key(header::CONNECTION));
    assert!(!stripped.contains_key(header::TRANSFER_ENCODING));
    assert!(!stripped.contains_key(header::UPGRADE));

    let req_id = RequestId::from_headers_or_generate(&headers);
    let mut req_headers = headers.clone();
    rewrite_request_headers(
        &mut req_headers,
        &req_id,
        RequestHeaderPolicy {
            peer_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            proto: "https",
            original_host: Some("api.example.com"),
            backend_authority: "127.0.0.1:3000",
            preserve_host: false,
            add_via: true,
        },
    );
    assert!(!req_headers.contains_key(header::CONNECTION));
    assert!(!req_headers.contains_key(header::TRANSFER_ENCODING));

    let mut resp_headers = headers;
    rewrite_response_headers(&mut resp_headers, &req_id, true);
    assert!(!resp_headers.contains_key(header::CONNECTION));

    let text = String::from_utf8_lossy(data);
    let sanitized = sanitize_log_field(&text);
    assert!(sanitized.len() <= MAX_LOG_FIELD_BYTES);
    assert!(!sanitized.chars().any(char::is_control));
});

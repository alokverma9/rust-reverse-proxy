//! Hop-by-hop header stripping, `Host` policy, and `X-Forwarded-*` rewriting.

use std::io::Write;
use std::net::IpAddr;

use http::{HeaderMap, HeaderName, HeaderValue, header};

use crate::observability::request_id::RequestId;

const PROXY_CONNECTION: HeaderName = HeaderName::from_static("proxy-connection");
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const VIA_TOKEN: &str = "1.1 ferrogate";

const HOP_BY_HOP_HEADERS: [HeaderName; 9] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
    PROXY_CONNECTION,
];

/// Strip RFC 9110 hop-by-hop headers and any headers nominated in `Connection`.
pub fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let mut nominated: Vec<HeaderName> = Vec::new();
    for value in headers.get_all(header::CONNECTION) {
        if let Ok(text) = value.to_str() {
            for token in text.split(',') {
                let trimmed = token.trim();
                if !trimmed.is_empty()
                    && let Ok(name) = HeaderName::from_bytes(trimmed.as_bytes())
                {
                    nominated.push(name);
                }
            }
        }
    }

    for name in &HOP_BY_HOP_HEADERS {
        headers.remove(name);
    }
    for name in nominated {
        headers.remove(&name);
    }
}

/// Parameters for rewriting inbound request headers before forwarding upstream.
#[derive(Debug, Clone, Copy)]
pub struct RequestHeaderPolicy<'a> {
    /// Remote peer IP address of the client connection.
    pub peer_ip: IpAddr,
    /// Inbound protocol (`"http"` or `"https"`).
    pub proto: &'a str,
    /// Validated inbound authority (`Host` or HTTP/2 `:authority`), if already extracted.
    pub original_host: Option<&'a str>,
    /// Backend authority (`host:port`) used when `preserve_host` is false.
    pub backend_authority: &'a str,
    /// Preserve the inbound `Host` header instead of replacing with `backend_authority`.
    pub preserve_host: bool,
    /// Append `1.1 ferrogate` to `Via`.
    pub add_via: bool,
}

/// Sanitize hop-by-hop headers, apply `Host` policy, set `X-Forwarded-*` and
/// `X-Request-Id`, and optionally append `Via` on an outbound upstream request.
pub fn rewrite_request_headers(
    headers: &mut HeaderMap,
    request_id: &RequestId,
    policy: RequestHeaderPolicy<'_>,
) {
    let owned_host: Option<String> = if policy.original_host.is_none() {
        headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    } else {
        None
    };
    let original_host: Option<&str> = policy.original_host.or(owned_host.as_deref());

    strip_hop_by_hop(headers);

    if !policy.preserve_host
        && let Ok(authority) = HeaderValue::from_str(policy.backend_authority)
    {
        headers.insert(header::HOST, authority);
    } else if !headers.contains_key(header::HOST) {
        let fallback_host = original_host.unwrap_or(policy.backend_authority);
        if let Ok(authority) = HeaderValue::from_str(fallback_host) {
            headers.insert(header::HOST, authority);
        }
    }

    append_forwarded_for(headers, policy.peer_ip);

    let proto_val = match policy.proto {
        "http" => Some(HeaderValue::from_static("http")),
        "https" => Some(HeaderValue::from_static("https")),
        other => HeaderValue::from_str(other).ok(),
    };
    if let Some(proto) = proto_val {
        headers.insert(X_FORWARDED_PROTO, proto);
    }

    if let Some(host) = original_host
        && let Ok(host_val) = HeaderValue::from_str(host)
    {
        headers.insert(X_FORWARDED_HOST, host_val);
    }

    request_id.apply_to_headers(headers);

    if policy.add_via {
        append_via(headers);
    }
}

/// Sanitize hop-by-hop headers on an upstream response, echo `X-Request-Id`,
/// and optionally append `Via`.
pub fn rewrite_response_headers(headers: &mut HeaderMap, request_id: &RequestId, add_via: bool) {
    strip_hop_by_hop(headers);
    request_id.apply_to_headers(headers);
    if add_via {
        append_via(headers);
    }
}

fn append_forwarded_for(headers: &mut HeaderMap, peer_ip: IpAddr) {
    if !headers.contains_key(&X_FORWARDED_FOR) {
        let mut buf = [0u8; 64];
        let mut cursor = std::io::Cursor::new(&mut buf[..]);
        if write!(cursor, "{peer_ip}").is_ok() {
            let len = usize::try_from(cursor.position()).unwrap_or(0);
            if let Ok(value) = HeaderValue::from_bytes(&buf[..len]) {
                headers.insert(X_FORWARDED_FOR, value);
                return;
            }
        }
    }

    let mut joined = String::new();
    for value in headers.get_all(&X_FORWARDED_FOR) {
        if let Ok(text) = value.to_str() {
            for item in text.split(',') {
                let trimmed = item.trim();
                if !trimmed.is_empty() {
                    if !joined.is_empty() {
                        joined.push_str(", ");
                    }
                    joined.push_str(trimmed);
                }
            }
        }
    }
    if !joined.is_empty() {
        joined.push_str(", ");
    }
    let _ = std::fmt::Write::write_fmt(&mut joined, format_args!("{peer_ip}"));
    if let Ok(value) = HeaderValue::from_str(&joined) {
        headers.insert(X_FORWARDED_FOR, value);
    }
}

fn append_via(headers: &mut HeaderMap) {
    if !headers.contains_key(header::VIA) {
        headers.insert(header::VIA, HeaderValue::from_static(VIA_TOKEN));
        return;
    }
    let mut joined = String::new();
    for value in headers.get_all(header::VIA) {
        if let Ok(text) = value.to_str() {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                if !joined.is_empty() {
                    joined.push_str(", ");
                }
                joined.push_str(trimmed);
            }
        }
    }
    if !joined.is_empty() {
        joined.push_str(", ");
    }
    joined.push_str(VIA_TOKEN);
    if let Ok(value) = HeaderValue::from_str(&joined) {
        headers.insert(header::VIA, value);
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use proptest::prelude::*;

    use super::*;

    #[test]
    fn strips_standard_and_connection_nominated_hop_by_hop_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("x-custom-hop, keep-alive"),
        );
        headers.insert(
            HeaderName::from_static("x-custom-hop"),
            HeaderValue::from_static("secret"),
        );
        headers.insert(
            HeaderName::from_static("keep-alive"),
            HeaderValue::from_static("timeout=5"),
        );
        headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert(
            HeaderName::from_static("x-app-header"),
            HeaderValue::from_static("keep-me"),
        );

        strip_hop_by_hop(&mut headers);

        assert!(!headers.contains_key(header::CONNECTION));
        assert!(!headers.contains_key("x-custom-hop"));
        assert!(!headers.contains_key("keep-alive"));
        assert!(!headers.contains_key(header::TRANSFER_ENCODING));
        assert!(!headers.contains_key(header::UPGRADE));
        assert_eq!(headers.get("x-app-header").unwrap(), "keep-me");
    }

    #[test]
    fn rewrites_host_and_sets_forwarding_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("api.example.com"));
        headers.append(X_FORWARDED_FOR, HeaderValue::from_static("203.0.113.10"));
        headers.append(X_FORWARDED_FOR, HeaderValue::from_static("198.51.100.2"));

        let req_id = RequestId::generate();
        rewrite_request_headers(
            &mut headers,
            &req_id,
            RequestHeaderPolicy {
                peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                proto: "http",
                original_host: None,
                backend_authority: "127.0.0.1:9000",
                preserve_host: false,
                add_via: true,
            },
        );

        assert_eq!(headers.get(header::HOST).unwrap(), "127.0.0.1:9000");
        assert_eq!(headers.get(X_FORWARDED_HOST).unwrap(), "api.example.com");
        assert_eq!(headers.get(X_FORWARDED_PROTO).unwrap(), "http");
        assert_eq!(
            headers.get_all(X_FORWARDED_FOR).iter().count(),
            1,
            "XFF must be collapsed to a single header"
        );
        assert_eq!(
            headers.get(X_FORWARDED_FOR).unwrap(),
            "203.0.113.10, 198.51.100.2, 10.0.0.5"
        );
        assert_eq!(headers.get(header::VIA).unwrap(), "1.1 ferrogate");
    }

    #[test]
    fn preserves_host_when_configured() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("api.example.com"));

        let req_id = RequestId::generate();
        rewrite_request_headers(
            &mut headers,
            &req_id,
            RequestHeaderPolicy {
                peer_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
                proto: "https",
                original_host: None,
                backend_authority: "127.0.0.1:9000",
                preserve_host: true,
                add_via: false,
            },
        );

        assert_eq!(headers.get(header::HOST).unwrap(), "api.example.com");
        assert_eq!(headers.get(X_FORWARDED_PROTO).unwrap(), "https");
        assert_eq!(headers.get(X_FORWARDED_FOR).unwrap(), "::1");
        assert!(!headers.contains_key(header::VIA));
    }

    proptest! {
        #[test]
        fn prop_no_hop_by_hop_or_nominated_header_survives(
            nominated in prop::collection::vec("[a-z][a-z0-9-]{1,12}", 0..5),
            safe_headers in prop::collection::vec(("[x]-[a-z]{2,8}", "[a-z0-9]{1,16}"), 0..5),
        ) {
            let mut headers = HeaderMap::new();
            for name in &HOP_BY_HOP_HEADERS {
                headers.insert(name.clone(), HeaderValue::from_static("v"));
            }
            if !nominated.is_empty() {
                let conn_val = nominated.join(", ");
                headers.insert(header::CONNECTION, HeaderValue::from_str(&conn_val).unwrap());
                for name in &nominated {
                    let hname = HeaderName::from_bytes(name.as_bytes()).unwrap();
                    headers.insert(hname, HeaderValue::from_static("hop"));
                }
            }
            for (k, v) in &safe_headers {
                if !nominated.contains(k) {
                    let hname = HeaderName::from_bytes(k.as_bytes()).unwrap();
                    headers.insert(hname, HeaderValue::from_str(v).unwrap());
                }
            }

            strip_hop_by_hop(&mut headers);

            for name in &HOP_BY_HOP_HEADERS {
                prop_assert!(!headers.contains_key(name));
            }
            for name in &nominated {
                let hname = HeaderName::from_bytes(name.as_bytes()).unwrap();
                prop_assert!(!headers.contains_key(&hname));
            }
            for (k, _) in &safe_headers {
                if !nominated.contains(k) {
                    let hname = HeaderName::from_bytes(k.as_bytes()).unwrap();
                    prop_assert!(headers.contains_key(&hname));
                }
            }
        }

        #[test]
        fn prop_xff_appends_cleanly_without_duplicates(
            existing in prop::collection::vec("[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}", 0..4),
            octet in 1_u8..=254_u8,
        ) {
            let mut headers = HeaderMap::new();
            for ip in &existing {
                headers.append(X_FORWARDED_FOR, HeaderValue::from_str(ip).unwrap());
            }
            let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet));
            append_forwarded_for(&mut headers, peer);

            prop_assert_eq!(headers.get_all(X_FORWARDED_FOR).iter().count(), 1);
            let final_val = headers.get(X_FORWARDED_FOR).unwrap().to_str().unwrap();
            let segments: Vec<&str> = final_val.split(", ").collect();
            prop_assert_eq!(segments.len(), existing.len() + 1);
            prop_assert_eq!(*segments.last().unwrap(), peer.to_string());
        }
    }
}

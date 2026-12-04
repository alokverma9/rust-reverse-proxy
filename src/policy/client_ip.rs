//! Trusted-proxy client IP resolution and IPv6 `/64` aggregation.

use std::net::{IpAddr, Ipv6Addr};

use http::{HeaderMap, HeaderName};
use ipnet::IpNet;

const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");

/// Resolve the effective client IP address for policy decisions (e.g. rate limiting).
///
/// If `peer_ip` is **not** contained in `trusted_proxies`, any inbound
/// `X-Forwarded-For` header is ignored and `peer_ip` is returned directly.
///
/// If `peer_ip` **is** in `trusted_proxies`, `X-Forwarded-For` entries are
/// walked right-to-left and the right-most untrusted valid IP is returned.
/// If all hops are trusted, the left-most valid hop is returned; if the
/// header is absent or contains no valid hops before a malformed entry,
/// `peer_ip` is returned.
#[must_use]
pub fn resolve_client_ip(
    peer_ip: IpAddr,
    headers: &HeaderMap,
    trusted_proxies: &[IpNet],
) -> IpAddr {
    let is_trusted = |ip: IpAddr| trusted_proxies.iter().any(|net| net.contains(&ip));
    if !is_trusted(peer_ip) {
        return peer_ip;
    }

    let hops: Vec<&str> = headers
        .get_all(&X_FORWARDED_FOR)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    let mut leftmost_valid: Option<IpAddr> = None;
    for raw in hops.into_iter().rev() {
        let Ok(ip) = raw.parse::<IpAddr>() else {
            // Stop at malformed entries; do not trust anything further left.
            return leftmost_valid.unwrap_or(peer_ip);
        };
        if !is_trusted(ip) {
            return ip;
        }
        leftmost_valid = Some(ip);
    }

    leftmost_valid.unwrap_or(peer_ip)
}

/// Normalize an IP address for rate-limit keying.
///
/// IPv4 addresses are returned unchanged; IPv6 addresses are masked to their
/// `/64` prefix so a single residential `/64` allocation shares one bucket.
#[must_use]
pub const fn normalize_rate_limit_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            let masked =
                u128::from_be_bytes(v6.octets()) & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000;
            IpAddr::V6(Ipv6Addr::from_bits(masked))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use http::HeaderValue;
    use proptest::prelude::*;

    use super::*;

    fn cidr(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn untrusted_peer_ignores_spoofed_xff() {
        let mut headers = HeaderMap::new();
        headers.insert(
            X_FORWARDED_FOR,
            HeaderValue::from_static("198.51.100.1, 10.0.0.2"),
        );
        let trusted = [cidr("10.0.0.0/8")];
        let peer = ip("203.0.113.99");

        assert_eq!(resolve_client_ip(peer, &headers, &trusted), peer);
    }

    #[test]
    fn empty_trusted_proxies_always_returns_peer() {
        let mut headers = HeaderMap::new();
        headers.insert(X_FORWARDED_FOR, HeaderValue::from_static("198.51.100.1"));
        let peer = ip("10.0.0.1");

        assert_eq!(resolve_client_ip(peer, &headers, &[]), peer);
    }

    #[test]
    fn trusted_peer_picks_rightmost_untrusted_hop() {
        let mut headers = HeaderMap::new();
        headers.insert(
            X_FORWARDED_FOR,
            HeaderValue::from_static("198.51.100.10, 203.0.113.42, 10.0.0.5"),
        );
        let trusted = [cidr("10.0.0.0/8")];
        let peer = ip("10.0.0.1");

        assert_eq!(
            resolve_client_ip(peer, &headers, &trusted),
            ip("203.0.113.42")
        );
    }

    #[test]
    fn trusted_peer_handles_multiple_xff_headers() {
        let mut headers = HeaderMap::new();
        headers.append(X_FORWARDED_FOR, HeaderValue::from_static("198.51.100.10"));
        headers.append(
            X_FORWARDED_FOR,
            HeaderValue::from_static("203.0.113.42, 10.0.0.5"),
        );
        let trusted = [cidr("10.0.0.0/8")];
        let peer = ip("10.0.0.1");

        assert_eq!(
            resolve_client_ip(peer, &headers, &trusted),
            ip("203.0.113.42")
        );
    }

    #[test]
    fn all_trusted_hops_returns_leftmost_hop() {
        let mut headers = HeaderMap::new();
        headers.insert(
            X_FORWARDED_FOR,
            HeaderValue::from_static("10.0.0.9, 10.0.0.5"),
        );
        let trusted = [cidr("10.0.0.0/8")];
        let peer = ip("10.0.0.1");

        assert_eq!(resolve_client_ip(peer, &headers, &trusted), ip("10.0.0.9"));
    }

    #[test]
    fn malformed_hop_stops_right_to_left_walk() {
        let mut headers = HeaderMap::new();
        headers.insert(
            X_FORWARDED_FOR,
            HeaderValue::from_static("203.0.113.1, not-an-ip, 10.0.0.5"),
        );
        let trusted = [cidr("10.0.0.0/8")];
        let peer = ip("10.0.0.1");

        // `10.0.0.5` was valid & trusted; `not-an-ip` stops the walk before `203.0.113.1`.
        assert_eq!(resolve_client_ip(peer, &headers, &trusted), ip("10.0.0.5"));
    }

    #[test]
    fn ipv6_normalizes_to_64_prefix() {
        let a = ip("2001:db8:abcd:1234::1");
        let b = ip("2001:db8:abcd:1234:ffff:ffff:ffff:ffff");
        let c = ip("2001:db8:abcd:1235::1");

        assert_eq!(normalize_rate_limit_ip(a), normalize_rate_limit_ip(b));
        assert_ne!(normalize_rate_limit_ip(a), normalize_rate_limit_ip(c));
        assert_eq!(normalize_rate_limit_ip(ip("192.0.2.5")), ip("192.0.2.5"));
    }

    proptest! {
        #[test]
        fn prop_untrusted_peer_never_uses_xff(
            peer_last in 1_u8..=254_u8,
            spoofed_ips in prop::collection::vec(any::<[u8; 4]>(), 0..5),
        ) {
            let mut headers = HeaderMap::new();
            if !spoofed_ips.is_empty() {
                let xff = spoofed_ips
                    .iter()
                    .map(|o| Ipv4Addr::new(o[0], o[1], o[2], o[3]).to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                headers.insert(X_FORWARDED_FOR, HeaderValue::from_str(&xff).unwrap());
            }
            let trusted = [cidr("10.0.0.0/8")];
            let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, peer_last));

            prop_assert_eq!(resolve_client_ip(peer, &headers, &trusted), peer);
        }

        #[test]
        fn prop_trusted_peer_ignores_spoofed_left_of_real_client(
            spoofed in prop::collection::vec(1_u8..=254_u8, 0..4),
            real_client in 1_u8..=254_u8,
            proxy_hops in prop::collection::vec(1_u8..=254_u8, 0..3),
        ) {
            let mut parts: Vec<String> = spoofed
                .into_iter()
                .map(|o| format!("198.51.100.{o}"))
                .collect();
            let expected = IpAddr::V4(Ipv4Addr::new(203, 0, 113, real_client));
            parts.push(expected.to_string());
            for o in proxy_hops {
                parts.push(format!("10.0.0.{o}"));
            }

            let mut headers = HeaderMap::new();
            headers.insert(X_FORWARDED_FOR, HeaderValue::from_str(&parts.join(", ")).unwrap());
            let trusted = [cidr("10.0.0.0/8")];
            let peer = ip("10.0.0.1");

            prop_assert_eq!(resolve_client_ip(peer, &headers, &trusted), expected);
        }
    }
}

//! Host and longest-prefix path route matching.

use std::sync::Arc;

use http::{Request, header};

use crate::config::model::{RouteConfig, TimeoutOverrides};

/// Host matching rule compiled from [`RouteConfig::host`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostPattern {
    /// Exact lowercase hostname match (e.g. `api.example.com`).
    Exact(Box<str>),
    /// Single-label leading wildcard suffix (e.g. `.example.com` for `*.example.com`).
    WildcardSuffix(Box<str>),
    /// Matches any `Host` (including requests without a `Host` header).
    Any,
}

impl HostPattern {
    /// Compile a configured host pattern string into a [`HostPattern`].
    #[must_use]
    pub fn parse(host: Option<&str>) -> Self {
        match host {
            None => Self::Any,
            Some(h) => {
                let lower = h.to_ascii_lowercase();
                if let Some(rest) = lower.strip_prefix('*') {
                    // `validate_host_pattern` guarantees leading `*.` so `rest` starts with `.`.
                    Self::WildcardSuffix(rest.into())
                } else {
                    Self::Exact(lower.into())
                }
            }
        }
    }

    /// Return `true` if `req_host` (already lowercased, without port) matches this pattern.
    #[must_use]
    pub fn matches(&self, req_host: Option<&str>) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(expected) => req_host.is_some_and(|h| h == expected.as_ref()),
            Self::WildcardSuffix(suffix) => req_host.is_some_and(|h| {
                h.strip_suffix(suffix.as_ref())
                    .is_some_and(|label| !label.is_empty() && !label.contains('.'))
            }),
        }
    }
}

/// Pre-compiled route entry used by [`Router`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledRoute {
    /// Route identifier from config.
    pub name: Arc<str>,
    /// Compiled host matcher.
    pub host: HostPattern,
    /// Segment-boundary path prefix (e.g. `/api/v1` or `/`).
    pub path_prefix: Box<str>,
    /// Target upstream pool name.
    pub upstream: Arc<str>,
    /// Optional prefix to strip before forwarding.
    pub strip_prefix: Option<Box<str>>,
    /// Optional prefix to prepend after stripping.
    pub rewrite_prefix: Option<Box<str>>,
    /// Optional per-route request body limit override.
    pub max_request_body_bytes: Option<u64>,
    /// Optional per-route timeout overrides.
    pub timeouts: TimeoutOverrides,
}

/// Immutable compiled routing table.
///
/// Matches routes in strict precedence order:
/// 1. Host tier: exact host → wildcard `*.domain` (longest suffix first) → any host.
/// 2. Within a host tier: longest `path_prefix` on a segment boundary.
#[derive(Debug, Clone, Default)]
pub struct Router {
    exact: Vec<CompiledRoute>,
    wildcard: Vec<CompiledRoute>,
    any: Vec<CompiledRoute>,
}

impl Router {
    /// Compile a [`Router`] from configured [`RouteConfig`] entries.
    #[must_use]
    pub fn from_routes(routes: &[RouteConfig]) -> Self {
        let mut exact = Vec::new();
        let mut wildcard = Vec::new();
        let mut any = Vec::new();

        for r in routes {
            let compiled = CompiledRoute {
                name: Arc::from(r.name.as_str()),
                host: HostPattern::parse(r.host.as_deref()),
                path_prefix: r.path_prefix.as_str().into(),
                upstream: Arc::from(r.upstream.as_str()),
                strip_prefix: r.strip_prefix.as_deref().map(Into::into),
                rewrite_prefix: r.rewrite_prefix.as_deref().map(Into::into),
                max_request_body_bytes: r.max_request_body_bytes,
                timeouts: r.timeouts.clone(),
            };
            match &compiled.host {
                HostPattern::Exact(_) => exact.push(compiled),
                HostPattern::WildcardSuffix(_) => wildcard.push(compiled),
                HostPattern::Any => any.push(compiled),
            }
        }

        // Longest path prefix wins; break ties deterministically by route name.
        exact.sort_by(|a, b| {
            b.path_prefix
                .len()
                .cmp(&a.path_prefix.len())
                .then_with(|| a.name.cmp(&b.name))
        });
        wildcard.sort_by(|a, b| {
            let suffix_len = |h: &HostPattern| match h {
                HostPattern::WildcardSuffix(s) => s.len(),
                _ => 0,
            };
            suffix_len(&b.host)
                .cmp(&suffix_len(&a.host))
                .then_with(|| b.path_prefix.len().cmp(&a.path_prefix.len()))
                .then_with(|| a.name.cmp(&b.name))
        });
        any.sort_by(|a, b| {
            b.path_prefix
                .len()
                .cmp(&a.path_prefix.len())
                .then_with(|| a.name.cmp(&b.name))
        });

        Self {
            exact,
            wildcard,
            any,
        }
    }

    /// Match an inbound request's `host` and `normalized_path` against the routing table.
    #[must_use]
    pub fn match_request(
        &self,
        host: Option<&str>,
        normalized_path: &str,
    ) -> Option<&CompiledRoute> {
        let normalized_host = host.and_then(normalize_host);
        let req_host = normalized_host.as_deref();

        if let Some(route) = self
            .exact
            .iter()
            .find(|r| r.host.matches(req_host) && matches_prefix(&r.path_prefix, normalized_path))
        {
            return Some(route);
        }

        if let Some(route) = self
            .wildcard
            .iter()
            .find(|r| r.host.matches(req_host) && matches_prefix(&r.path_prefix, normalized_path))
        {
            return Some(route);
        }

        self.any
            .iter()
            .find(|r| matches_prefix(&r.path_prefix, normalized_path))
    }

    /// Return the total number of compiled routes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.exact.len() + self.wildcard.len() + self.any.len()
    }

    /// Return `true` if no routes are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Validated inbound host information extracted from `Host` and/or HTTP/2 `:authority`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedHost {
    /// Original validated authority string (`host` or `host:port`).
    pub raw: String,
    /// Lowercase hostname without port, used for route matching.
    pub hostname: String,
}

/// Validate a `Host` header or `:authority` value per RFC 9110 §7.2 / SEC-06.
///
/// Rejects empty values, whitespace, control characters, userinfo (`@`),
/// path/query/fragment delimiters (`/`, `?`, `#`, `\`), invalid IPv6 literals,
/// and non-numeric or zero ports. Returns the lowercase hostname without port.
///
/// # Errors
///
/// Returns a static error description if `raw` is not a valid authority.
pub fn validate_host_authority(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty() {
        return Err("Host header must not be empty");
    }
    if raw.bytes().any(|b| {
        b.is_ascii_whitespace()
            || b.is_ascii_control()
            || matches!(b, b'@' | b'/' | b'?' | b'#' | b'\\')
    }) {
        return Err("Host header contains invalid authority characters");
    }

    let auth: http::uri::Authority = raw
        .parse()
        .map_err(|_| "Host header is not a valid authority")?;
    if auth.as_str() != raw {
        return Err("Host header is not a canonical authority");
    }

    let host_only = if let Some(after_bracket) = raw.strip_prefix('[') {
        let Some((ip_str, rest)) = after_bracket.split_once(']') else {
            return Err("Host header has unclosed IPv6 bracket");
        };
        if ip_str.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("Host header contains invalid IPv6 literal");
        }
        if !rest.is_empty() {
            let Some(port_str) = rest.strip_prefix(':') else {
                return Err("Host header has unexpected trailing characters after IPv6 literal");
            };
            validate_host_port(port_str)?;
        }
        &raw[..=ip_str.len() + 1]
    } else if let Some((h, port_str)) = raw.split_once(':') {
        if h.is_empty() || h.contains(':') || h.contains('[') || h.contains(']') {
            return Err("Host header has invalid host/port syntax");
        }
        validate_host_port(port_str)?;
        h
    } else {
        if raw.contains('[') || raw.contains(']') {
            return Err("Host header contains stray IPv6 bracket");
        }
        raw
    };

    if host_only.is_empty() {
        return Err("Host header hostname must not be empty");
    }
    if !host_only.starts_with('[')
        && !host_only
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err("Host header contains unsupported hostname characters");
    }

    Ok(host_only.to_ascii_lowercase())
}

fn validate_host_port(port_str: &str) -> Result<u16, &'static str> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Host header port must be numeric");
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| "Host header port out of range")?;
    if port == 0 {
        return Err("Host header port must be non-zero");
    }
    Ok(port)
}

fn canonical_authority_for_cmp(raw: &str) -> Option<(String, Option<u16>)> {
    let host = validate_host_authority(raw).ok()?;
    let port = raw
        .parse::<http::uri::Authority>()
        .ok()
        .and_then(|a| a.port_u16());
    Some((host, port))
}

/// Validate inbound `Host` header(s) and HTTP/2 `:authority` per SEC-06.
///
/// Enforces:
/// - At most one `Host` header (duplicate `Host` headers are rejected).
/// - Any `Host` header present is a valid `host[:port]` authority.
/// - HTTP/1.x requests MUST include a `Host` header.
/// - HTTP/2 requests MUST include `:authority` or `Host`; if both are present,
///   they must refer to the same host and port.
///
/// # Errors
///
/// Returns a static error reason suitable for a `400 Bad Request` response.
pub fn validate_request_host<B>(req: &Request<B>) -> Result<ValidatedHost, &'static str> {
    let mut host_iter = req.headers().get_all(header::HOST).iter();
    let header_host = match (host_iter.next(), host_iter.next()) {
        (_, Some(_)) => return Err("duplicate Host header"),
        (Some(val), None) => {
            let s = val.to_str().map_err(|_| "Host header is not valid ASCII")?;
            let hostname = validate_host_authority(s)?;
            Some((s.to_owned(), hostname))
        }
        (None, None) => None,
    };

    if req.version() == http::Version::HTTP_2 {
        let uri_auth = match req.uri().authority() {
            Some(auth) => {
                let s = auth.as_str();
                let hostname = validate_host_authority(s)?;
                Some((s.to_owned(), hostname))
            }
            None => None,
        };

        return match (header_host, uri_auth) {
            (Some((h_raw, h_name)), Some((u_raw, _))) => {
                if canonical_authority_for_cmp(&h_raw) != canonical_authority_for_cmp(&u_raw) {
                    return Err("conflicting Host header and :authority");
                }
                Ok(ValidatedHost {
                    raw: h_raw,
                    hostname: h_name,
                })
            }
            (Some((h_raw, h_name)), None) => Ok(ValidatedHost {
                raw: h_raw,
                hostname: h_name,
            }),
            (None, Some((u_raw, u_name))) => Ok(ValidatedHost {
                raw: u_raw,
                hostname: u_name,
            }),
            (None, None) => Err("missing :authority or Host header"),
        };
    }

    let Some((raw, hostname)) = header_host else {
        return Err("missing Host header");
    };
    Ok(ValidatedHost { raw, hostname })
}

/// Extract the lowercase hostname (without port) from an HTTP request's `Host`
/// header or URI authority.
#[must_use]
pub fn extract_request_host<B>(req: &Request<B>) -> Option<String> {
    if let Some(val) = req.headers().get(header::HOST)
        && let Ok(s) = val.to_str()
        && let Some(host) = normalize_host(s)
    {
        return Some(host);
    }
    req.uri()
        .authority()
        .and_then(|a| normalize_host(a.as_str()))
}

/// Normalize a `Host` header value by stripping any `:port` suffix and lowercasing ASCII.
#[must_use]
pub fn normalize_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let host_only = if let Some(after_bracket) = trimmed.strip_prefix('[') {
        let end = after_bracket.find(']')?;
        &trimmed[..=end + 1]
    } else if let Some((h, _port)) = trimmed.split_once(':') {
        h
    } else {
        trimmed
    };
    if host_only.is_empty() {
        return None;
    }
    Some(host_only.to_ascii_lowercase())
}

/// Return `true` if `path` matches `prefix` on a segment boundary.
#[must_use]
pub fn matches_prefix(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn route(name: &str, host: Option<&str>, path_prefix: &str, upstream: &str) -> RouteConfig {
        RouteConfig {
            name: name.to_owned(),
            host: host.map(str::to_owned),
            path_prefix: path_prefix.to_owned(),
            upstream: upstream.to_owned(),
            strip_prefix: None,
            rewrite_prefix: None,
            max_request_body_bytes: None,
            timeouts: crate::config::model::TimeoutOverrides::default(),
            rate_limit: None,
            auth: None,
            transform: crate::config::model::TransformConfig::default(),
        }
    }

    #[test]
    fn segment_boundary_prevents_partial_segment_match() {
        let router = Router::from_routes(&[route("api", None, "/api", "api_pool")]);
        assert!(router.match_request(None, "/api").is_some());
        assert!(router.match_request(None, "/api/").is_some());
        assert!(router.match_request(None, "/api/users").is_some());
        assert!(router.match_request(None, "/apix").is_none());
        assert!(router.match_request(None, "/apix/users").is_none());
    }

    #[test]
    fn host_precedence_exact_then_wildcard_then_any() {
        let router = Router::from_routes(&[
            route("any_api", None, "/api", "any_pool"),
            route("wild", Some("*.example.com"), "/", "wild_pool"),
            route("exact", Some("api.example.com"), "/", "exact_pool"),
        ]);

        assert_eq!(
            router
                .match_request(Some("API.Example.Com:8080"), "/api/v1")
                .map(|r| r.upstream.as_ref()),
            Some("exact_pool")
        );
        assert_eq!(
            router
                .match_request(Some("web.example.com"), "/api/v1")
                .map(|r| r.upstream.as_ref()),
            Some("wild_pool")
        );
        assert_eq!(
            router
                .match_request(Some("other.org"), "/api/v1")
                .map(|r| r.upstream.as_ref()),
            Some("any_pool")
        );
        assert!(router.match_request(Some("other.org"), "/home").is_none());
    }

    #[test]
    fn wildcard_does_not_match_apex_or_multi_level_subdomain() {
        let router = Router::from_routes(&[route("wild", Some("*.example.com"), "/", "wild_pool")]);
        assert!(router.match_request(Some("a.example.com"), "/").is_some());
        assert!(router.match_request(Some("example.com"), "/").is_none());
        assert!(router.match_request(Some("a.b.example.com"), "/").is_none());
    }

    #[test]
    fn host_validation_enforces_single_valid_authority_and_h2_consistency() {
        assert_eq!(
            validate_host_authority("API.Example.Com:8080"),
            Ok("api.example.com".to_owned())
        );
        assert_eq!(
            validate_host_authority("[::1]:8443"),
            Ok("[::1]".to_owned())
        );
        for bad in [
            "",
            "bad host",
            "user@evil.test",
            "example.com/path",
            "example.com:0",
            "example.com:99999",
            "example.com:abc",
            "example.com:",
            "[::1",
        ] {
            assert!(
                validate_host_authority(bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }

        let missing_h1 = Request::builder().uri("/").body(()).unwrap();
        assert!(validate_request_host(&missing_h1).is_err());

        let dup_h1 = Request::builder()
            .uri("/")
            .header(header::HOST, "a.example")
            .header(header::HOST, "b.example")
            .body(())
            .unwrap();
        assert!(validate_request_host(&dup_h1).is_err());

        let h2_ok = Request::builder()
            .version(http::Version::HTTP_2)
            .uri("https://Api.Example.com:8443/v1")
            .body(())
            .unwrap();
        let validated = validate_request_host(&h2_ok).unwrap();
        assert_eq!(validated.raw, "Api.Example.com:8443");
        assert_eq!(validated.hostname, "api.example.com");

        let h2_conflict = Request::builder()
            .version(http::Version::HTTP_2)
            .uri("https://a.example/v1")
            .header(header::HOST, "b.example")
            .body(())
            .unwrap();
        assert!(validate_request_host(&h2_conflict).is_err());
    }

    proptest! {
        #[test]
        fn longest_prefix_wins_regardless_of_declaration_order(
            path in "/[a-z]{1,6}(/[a-z]{1,6}){0,4}"
        ) {
            let r1 = route("root", None, "/", "u_root");
            let r2 = route("short", None, "/a", "u_short");
            let r3 = route("long", None, "/a/b", "u_long");

            let forward = Router::from_routes(&[r1.clone(), r2.clone(), r3.clone()]);
            let reverse = Router::from_routes(&[r3, r2, r1]);

            let m1 = forward.match_request(None, &path).map(|r| r.name.as_ref());
            let m2 = reverse.match_request(None, &path).map(|r| r.name.as_ref());
            prop_assert_eq!(m1, m2);

            if let Some(matched) = forward.match_request(None, &path) {
                let prefix = matched.path_prefix.as_ref();
                if prefix != "/" {
                    let slash_prefix = format!("{prefix}/");
                    prop_assert!(path == prefix || path.starts_with(&slash_prefix));
                }
            }
        }
    }
}

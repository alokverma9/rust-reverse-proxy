//! Request/response header and path prefix transformations.

use http::{HeaderMap, HeaderName, HeaderValue};

use crate::config::model::RouteConfig;
use crate::config::validate::helpers::is_forbidden_header;

/// Pre-compiled per-route header and path transformations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompiledTransforms {
    req_set: Vec<(HeaderName, HeaderValue)>,
    req_add: Vec<(HeaderName, HeaderValue)>,
    req_remove: Vec<HeaderName>,
    resp_set: Vec<(HeaderName, HeaderValue)>,
    resp_remove: Vec<HeaderName>,
    strip_prefix: Option<Box<str>>,
    rewrite_prefix: Option<Box<str>>,
}

impl CompiledTransforms {
    /// Compile transforms from a [`RouteConfig`].
    ///
    /// Any invalid or forbidden headers (`Host`, `Content-Length`, hop-by-hop)
    /// are defensively skipped (config validation rejects them before runtime).
    #[must_use]
    pub fn from_route(route: &RouteConfig) -> Self {
        let t = &route.transform;

        let req_set = compile_kv(&t.request_headers.set);
        let req_add = compile_kv(&t.request_headers.add);
        let req_remove = compile_names(&t.request_headers.remove);
        let resp_set = compile_kv(&t.response_headers.set);
        let resp_remove = compile_names(&t.response_headers.remove);

        Self {
            req_set,
            req_add,
            req_remove,
            resp_set,
            resp_remove,
            strip_prefix: route.strip_prefix.as_deref().map(Into::into),
            rewrite_prefix: route.rewrite_prefix.as_deref().map(Into::into),
        }
    }

    /// Apply configured request header mutations (`remove`, then `set`, then `add`).
    pub fn apply_request_headers(&self, headers: &mut HeaderMap) {
        for name in &self.req_remove {
            headers.remove(name);
        }
        for (name, val) in &self.req_set {
            headers.insert(name, val.clone());
        }
        for (name, val) in &self.req_add {
            headers.append(name, val.clone());
        }
    }

    /// Apply configured response header mutations (`remove`, then `set`).
    pub fn apply_response_headers(&self, headers: &mut HeaderMap) {
        for name in &self.resp_remove {
            headers.remove(name);
        }
        for (name, val) in &self.resp_set {
            headers.insert(name, val.clone());
        }
    }

    /// Rewrite a normalized request path according to `strip_prefix` and `rewrite_prefix`.
    ///
    /// Returns `None` if neither `strip_prefix` nor `rewrite_prefix` is configured.
    #[must_use]
    pub fn rewrite_path(&self, normalized_path: &str) -> Option<String> {
        if self.strip_prefix.is_none() && self.rewrite_prefix.is_none() {
            return None;
        }

        let rest = if let Some(strip) = self.strip_prefix.as_deref() {
            if strip == "/" {
                normalized_path
            } else if normalized_path == strip {
                ""
            } else {
                normalized_path
                    .strip_prefix(strip)
                    .unwrap_or(normalized_path)
            }
        } else {
            normalized_path
        };

        let rewritten = match self.rewrite_prefix.as_deref() {
            Some(prefix) => {
                let prefix = prefix.trim_end_matches('/');
                if prefix.is_empty() {
                    if rest.is_empty() {
                        "/".to_owned()
                    } else {
                        rest.to_owned()
                    }
                } else if rest.is_empty() {
                    prefix.to_owned()
                } else if rest.starts_with('/') {
                    format!("{prefix}{rest}")
                } else {
                    format!("{prefix}/{rest}")
                }
            }
            None => {
                if rest.is_empty() {
                    "/".to_owned()
                } else {
                    rest.to_owned()
                }
            }
        };

        Some(rewritten)
    }
}

fn compile_kv(map: &std::collections::BTreeMap<String, String>) -> Vec<(HeaderName, HeaderValue)> {
    let mut out = Vec::with_capacity(map.len());
    for (k, v) in map {
        if is_forbidden_header(k, true) {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            out.push((name, val));
        }
    }
    out
}

fn compile_names(list: &[String]) -> Vec<HeaderName> {
    let mut out = Vec::with_capacity(list.len());
    for k in list {
        if is_forbidden_header(k, true) {
            continue;
        }
        if let Ok(name) = HeaderName::from_bytes(k.as_bytes()) {
            out.push(name);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::config::model::{
        RequestHeaderTransform, ResponseHeaderTransform, TimeoutOverrides, TransformConfig,
    };

    use super::*;

    fn base_route() -> RouteConfig {
        RouteConfig {
            name: "r".to_owned(),
            host: None,
            path_prefix: "/api".to_owned(),
            upstream: "app".to_owned(),
            strip_prefix: None,
            rewrite_prefix: None,
            max_request_body_bytes: None,
            timeouts: TimeoutOverrides::default(),
            rate_limit: None,
            auth: None,
            transform: TransformConfig::default(),
        }
    }

    #[test]
    fn request_and_response_header_transforms_work_and_skip_forbidden() {
        let mut route = base_route();
        route.transform = TransformConfig {
            request_headers: RequestHeaderTransform {
                set: [
                    ("X-Gateway".to_owned(), "ferrogate".to_owned()),
                    ("Host".to_owned(), "evil.test".to_owned()),
                    ("Content-Length".to_owned(), "999".to_owned()),
                ]
                .into_iter()
                .collect(),
                add: [("X-Tag".to_owned(), "v2".to_owned())]
                    .into_iter()
                    .collect(),
                remove: vec!["X-Debug".to_owned(), "Connection".to_owned()],
            },
            response_headers: ResponseHeaderTransform {
                set: [("X-Proxy".to_owned(), "ferrogate".to_owned())]
                    .into_iter()
                    .collect(),
                remove: vec!["Server".to_owned()],
            },
        };

        let compiled = CompiledTransforms::from_route(&route);

        let mut req_headers = HeaderMap::new();
        req_headers.insert("host", HeaderValue::from_static("api.example.com"));
        req_headers.insert("connection", HeaderValue::from_static("keep-alive"));
        req_headers.insert("x-debug", HeaderValue::from_static("1"));
        req_headers.insert("x-tag", HeaderValue::from_static("v1"));

        compiled.apply_request_headers(&mut req_headers);
        assert_eq!(req_headers["host"], "api.example.com");
        assert!(req_headers.contains_key("connection"));
        assert!(!req_headers.contains_key("x-debug"));
        assert_eq!(req_headers["x-gateway"], "ferrogate");
        let tags: Vec<&str> = req_headers
            .get_all("x-tag")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(tags, vec!["v1", "v2"]);

        let mut resp_headers = HeaderMap::new();
        resp_headers.insert("server", HeaderValue::from_static("internal-svc"));
        compiled.apply_response_headers(&mut resp_headers);
        assert!(!resp_headers.contains_key("server"));
        assert_eq!(resp_headers["x-proxy"], "ferrogate");
    }

    #[test]
    fn strip_and_rewrite_prefix_cases() {
        let mut r1 = base_route();
        r1.strip_prefix = Some("/api".to_owned());
        let t1 = CompiledTransforms::from_route(&r1);
        assert_eq!(t1.rewrite_path("/api").as_deref(), Some("/"));
        assert_eq!(t1.rewrite_path("/api/users").as_deref(), Some("/users"));

        let mut r2 = base_route();
        r2.strip_prefix = Some("/api".to_owned());
        r2.rewrite_prefix = Some("/v2".to_owned());
        let t2 = CompiledTransforms::from_route(&r2);
        assert_eq!(t2.rewrite_path("/api").as_deref(), Some("/v2"));
        assert_eq!(t2.rewrite_path("/api/users").as_deref(), Some("/v2/users"));

        let mut r3 = base_route();
        r3.rewrite_prefix = Some("/internal".to_owned());
        let t3 = CompiledTransforms::from_route(&r3);
        assert_eq!(
            t3.rewrite_path("/api/users").as_deref(),
            Some("/internal/api/users")
        );

        let r4 = base_route();
        let t4 = CompiledTransforms::from_route(&r4);
        assert_eq!(t4.rewrite_path("/api/users"), None);
    }
}

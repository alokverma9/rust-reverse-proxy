//! Pooled HTTP upstream client built on `hyper_util::client::legacy`.

use std::net::IpAddr;

use bytes::Bytes;
use http::uri::PathAndQuery;
use http::{Method, Request, Response, Uri};
use http_body_util::BodyExt;
use http_body_util::combinators::BoxBody;
use hyper::body::Incoming;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use thiserror::Error;

use crate::config::model::PoolConfig;
use crate::observability::request_id::RequestId;
use crate::proxy::headers::{
    RequestHeaderPolicy, rewrite_request_headers, rewrite_response_headers,
};

/// Type-erased streaming HTTP body used across the proxy pipeline.
pub type ProxyBody = BoxBody<Bytes, hyper::Error>;

/// Errors produced when building or invoking the upstream HTTP client.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ClientError {
    /// The configured backend URL is invalid or missing scheme/authority.
    #[error("invalid backend URL `{url}`: {reason}")]
    InvalidBackendUrl {
        /// Configured backend URL string.
        url: String,
        /// Reason the URL could not be used.
        reason: &'static str,
    },

    /// `CONNECT` tunneling is not supported by this reverse proxy.
    #[error("CONNECT method is not supported")]
    MethodNotAllowed,

    /// Failed to construct the rewritten upstream request URI.
    #[error("failed to build upstream URI: {0}")]
    InvalidUpstreamUri(#[from] http::Error),

    /// Upstream connection or protocol failure before response headers arrived.
    #[error("upstream request failed: {0}")]
    Upstream(#[from] hyper_util::client::legacy::Error),
}

/// Pooled HTTP client for forwarding requests to upstream backends.
#[derive(Debug, Clone)]
pub struct UpstreamClient {
    inner: Client<HttpConnector, ProxyBody>,
}

impl UpstreamClient {
    /// Create a new pooled client honoring [`PoolConfig`] idle settings.
    #[must_use]
    pub fn new(pool: &PoolConfig) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);

        let inner = Client::builder(TokioExecutor::new())
            .timer(TokioTimer::new())
            .pool_idle_timeout(pool.idle_timeout)
            .pool_max_idle_per_host(pool.idle_per_host as usize)
            .build(connector);

        Self { inner }
    }

    /// Forward an inbound HTTP request to `backend`, rewriting headers and
    /// preserving streaming request/response bodies.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::MethodNotAllowed`] for `CONNECT` requests,
    /// [`ClientError::InvalidUpstreamUri`] if the target URI cannot be built,
    /// or [`ClientError::Upstream`] if connecting or sending headers fails.
    pub async fn forward(
        &self,
        mut req: Request<Incoming>,
        backend: &BackendTarget,
        peer_ip: IpAddr,
        request_id: &RequestId,
        preserve_host: bool,
        add_via: bool,
    ) -> Result<Response<ProxyBody>, ClientError> {
        if req.method() == Method::CONNECT {
            return Err(ClientError::MethodNotAllowed);
        }

        let target_uri = build_upstream_uri(backend, req.uri())?;
        *req.uri_mut() = target_uri;

        rewrite_request_headers(
            req.headers_mut(),
            request_id,
            RequestHeaderPolicy {
                peer_ip,
                proto: "http",
                backend_authority: &backend.authority,
                preserve_host,
                add_via,
            },
        );

        let outbound = req.map(BodyExt::boxed);
        let resp = self.inner.request(outbound).await?;

        let (mut parts, body) = resp.into_parts();
        rewrite_response_headers(&mut parts.headers, request_id, add_via);
        Ok(Response::from_parts(parts, body.boxed()))
    }
}

/// Parsed backend target address and authority for fast per-request URI assembly.
#[derive(Debug, Clone)]
pub struct BackendTarget {
    scheme: http::uri::Scheme,
    authority: String,
    http_authority: http::uri::Authority,
}

impl BackendTarget {
    /// Parse a backend URL (e.g. `http://127.0.0.1:9000`) into a [`BackendTarget`].
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidBackendUrl`] if the URL cannot be parsed
    /// or lacks a scheme or authority.
    pub fn parse(url: &str) -> Result<Self, ClientError> {
        let uri: Uri = url.parse().map_err(|_| ClientError::InvalidBackendUrl {
            url: url.to_owned(),
            reason: "invalid URI syntax",
        })?;
        let scheme = uri
            .scheme()
            .cloned()
            .ok_or_else(|| ClientError::InvalidBackendUrl {
                url: url.to_owned(),
                reason: "missing URI scheme",
            })?;
        let http_authority =
            uri.authority()
                .cloned()
                .ok_or_else(|| ClientError::InvalidBackendUrl {
                    url: url.to_owned(),
                    reason: "missing host/port authority",
                })?;
        let authority = http_authority.as_str().to_owned();

        Ok(Self {
            scheme,
            authority,
            http_authority,
        })
    }

    /// Return the backend authority string (`host` or `host:port`).
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }
}

/// Build the full upstream [`Uri`] by combining `backend`'s scheme/authority
/// with `inbound_uri`'s path and query.
///
/// # Errors
///
/// Returns [`ClientError::InvalidUpstreamUri`] if the resulting URI is invalid.
pub fn build_upstream_uri(backend: &BackendTarget, inbound_uri: &Uri) -> Result<Uri, ClientError> {
    let path_and_query = inbound_uri
        .path_and_query()
        .map_or_else(|| PathAndQuery::from_static("/"), Clone::clone);

    Ok(Uri::builder()
        .scheme(backend.scheme.clone())
        .authority(backend.http_authority.clone())
        .path_and_query(path_and_query)
        .build()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_upstream_uri_preserving_path_and_query() {
        let backend = BackendTarget::parse("http://127.0.0.1:9000").unwrap();
        let inbound: Uri = "/v1/items?limit=10&sort=asc".parse().unwrap();
        let built = build_upstream_uri(&backend, &inbound).unwrap();
        assert_eq!(
            built.to_string(),
            "http://127.0.0.1:9000/v1/items?limit=10&sort=asc"
        );
    }

    #[test]
    fn builds_upstream_uri_defaults_to_root_slash() {
        let backend = BackendTarget::parse("http://127.0.0.1:9000").unwrap();
        let inbound: Uri = "http://example.com".parse().unwrap();
        let built = build_upstream_uri(&backend, &inbound).unwrap();
        assert_eq!(built.to_string(), "http://127.0.0.1:9000/");
    }

    #[test]
    fn rejects_invalid_backend_target() {
        assert!(BackendTarget::parse("/relative/only").is_err());
        assert!(BackendTarget::parse("http://").is_err());
    }
}

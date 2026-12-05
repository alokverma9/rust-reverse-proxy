//! Pooled HTTP upstream client built on `hyper_util::client::legacy`.

use std::error::Error as StdError;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::time::Duration;

use bytes::Bytes;
use http::uri::PathAndQuery;
use http::{Method, Request, Response, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, LengthLimitError};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use thiserror::Error;
use tokio::time::Instant;

use crate::config::model::{PoolConfig, UpstreamTlsConfig};
use crate::observability::request_id::RequestId;
use crate::policy::CompiledTransforms;
use crate::proxy::headers::{
    RequestHeaderPolicy, rewrite_request_headers, rewrite_response_headers,
};
use crate::resilience::{EffectiveTimeouts, IdleTimeoutBody};
use crate::tls::{TlsError, build_upstream_connector};

/// Maximum total upstream response header bytes accepted before returning `502 Bad Gateway` (SEC-10).
pub const MAX_RESPONSE_HEADER_BYTES: usize = 16 * 1024;
/// Maximum number of upstream response headers accepted before returning `502 Bad Gateway` (SEC-10).
pub const MAX_RESPONSE_HEADERS: usize = 100;

/// Type-erased error used for streaming request and response bodies.
pub type BoxError = Box<dyn StdError + Send + Sync>;

/// Type-erased streaming HTTP body used across the proxy pipeline.
pub type ProxyBody = BoxBody<Bytes, BoxError>;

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

    /// Request body exceeded configured `max_request_body_bytes` while streaming.
    #[error("request body exceeds configured limit")]
    BodyTooLarge,

    /// Upstream TCP/TLS connect timed out.
    #[error("upstream connect timed out")]
    ConnectTimeout,

    /// Upstream did not return response headers within the configured timeout.
    #[error("upstream response header timed out")]
    ResponseHeaderTimeout,

    /// Upstream connection or protocol failure before response headers arrived.
    #[error("upstream request failed: {0}")]
    Upstream(hyper_util::client::legacy::Error),

    /// Invalid upstream TLS configuration (CA bundle or server name).
    #[error(transparent)]
    Tls(#[from] TlsError),

    /// Upstream returned response headers exceeding configured bounds (`SEC-10`).
    #[error("upstream response headers exceed configured limit")]
    ResponseHeadersTooLarge,
}

impl ClientError {
    /// Returns `true` if this pre-response failure is safe to retry on another backend.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::ConnectTimeout => true,
            Self::Upstream(err) => err.is_connect(),
            _ => false,
        }
    }

    /// Returns `true` if this error was caused by a timeout.
    #[must_use]
    pub fn is_timeout(&self) -> bool {
        match self {
            Self::ConnectTimeout | Self::ResponseHeaderTimeout => true,
            Self::Upstream(err) => is_timeout_error(err),
            _ => false,
        }
    }
}

impl From<hyper_util::client::legacy::Error> for ClientError {
    fn from(err: hyper_util::client::legacy::Error) -> Self {
        if has_error_in_chain::<LengthLimitError>(&err)
            || error_chain_contains(&err, "length limit exceeded")
        {
            return Self::BodyTooLarge;
        }
        if err.is_connect() && is_timeout_error(&err) {
            return Self::ConnectTimeout;
        }
        Self::Upstream(err)
    }
}

fn has_error_in_chain<T: StdError + 'static>(err: &(dyn StdError + 'static)) -> bool {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.is::<T>() {
            return true;
        }
        cur = e.source();
    }
    false
}

fn error_chain_contains(err: &(dyn StdError + 'static), needle: &str) -> bool {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.to_string().contains(needle) {
            return true;
        }
        cur = e.source();
    }
    false
}

fn is_timeout_error(err: &(dyn StdError + 'static)) -> bool {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.is::<tokio::time::error::Elapsed>() {
            return true;
        }
        if let Some(io_err) = e.downcast_ref::<std::io::Error>()
            && io_err.kind() == ErrorKind::TimedOut
        {
            return true;
        }
        cur = e.source();
    }
    false
}

/// Pooled HTTP/HTTPS client for forwarding requests to upstream backends.
#[derive(Debug, Clone)]
pub struct UpstreamClient {
    inner: Client<HttpsConnector<HttpConnector>, ProxyBody>,
}

impl UpstreamClient {
    /// Create a new pooled client honoring [`PoolConfig`], optional
    /// [`UpstreamTlsConfig`], and `connect_timeout`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Tls`] if the upstream TLS `ca_file` or `server_name`
    /// is invalid.
    pub fn new(
        pool: &PoolConfig,
        tls: Option<&UpstreamTlsConfig>,
        connect_timeout: Duration,
    ) -> Result<Self, ClientError> {
        let connector = build_upstream_connector(tls, connect_timeout)?;

        let inner = Client::builder(TokioExecutor::new())
            .timer(TokioTimer::new())
            .pool_idle_timeout(pool.idle_timeout)
            .pool_max_idle_per_host(pool.idle_per_host as usize)
            .http1_max_buf_size(MAX_RESPONSE_HEADER_BYTES)
            .build(connector);

        Ok(Self { inner })
    }

    /// Forward an inbound HTTP request to `backend`, rewriting headers and
    /// enforcing connect, response-header, idle, and optional total timeouts.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::MethodNotAllowed`] for `CONNECT` requests,
    /// [`ClientError::InvalidUpstreamUri`] if the target URI cannot be built,
    /// [`ClientError::BodyTooLarge`] if the streaming request body exceeds its limit,
    /// [`ClientError::ConnectTimeout`] or [`ClientError::ResponseHeaderTimeout`] on timeout,
    /// or [`ClientError::Upstream`] if connecting or sending headers fails.
    #[allow(clippy::too_many_arguments)] // reason: forwarding context grouped in later policy refactor
    pub async fn forward(
        &self,
        mut req: Request<ProxyBody>,
        backend: &BackendTarget,
        peer_ip: IpAddr,
        proto: &str,
        original_host: Option<&str>,
        request_id: &RequestId,
        preserve_host: bool,
        add_via: bool,
        transforms: Option<&CompiledTransforms>,
        timeouts: &EffectiveTimeouts,
        total_deadline: Option<Instant>,
    ) -> Result<Response<ProxyBody>, ClientError> {
        if req.method() == Method::CONNECT {
            return Err(ClientError::MethodNotAllowed);
        }

        let target_uri = build_upstream_uri(backend, req.uri())?;
        *req.uri_mut() = target_uri;
        *req.version_mut() = http::Version::HTTP_11;

        rewrite_request_headers(
            req.headers_mut(),
            request_id,
            RequestHeaderPolicy {
                peer_ip,
                proto,
                original_host,
                backend_authority: &backend.authority,
                preserve_host,
                add_via,
            },
        );
        if let Some(tx) = transforms {
            tx.apply_request_headers(req.headers_mut());
        }

        let header_budget = timeouts.response_header_budget(total_deadline);
        let resp = tokio::time::timeout(header_budget, self.inner.request(req))
            .await
            .map_err(|_| ClientError::ResponseHeaderTimeout)??;

        let (mut parts, body) = resp.into_parts();
        let resp_header_bytes: usize = parts
            .headers
            .iter()
            .map(|(name, value)| name.as_str().len() + value.as_bytes().len() + 4)
            .sum();
        if parts.headers.len() > MAX_RESPONSE_HEADERS
            || resp_header_bytes > MAX_RESPONSE_HEADER_BYTES
        {
            return Err(ClientError::ResponseHeadersTooLarge);
        }
        rewrite_response_headers(&mut parts.headers, request_id, add_via);
        if let Some(tx) = transforms {
            tx.apply_response_headers(&mut parts.headers);
        }
        let timed_body = IdleTimeoutBody::new(body, timeouts.idle, total_deadline)
            .map_err(BoxError::from)
            .boxed();
        Ok(Response::from_parts(parts, timed_body))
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

    /// Return the parsed URI scheme.
    #[must_use]
    pub const fn scheme(&self) -> &http::uri::Scheme {
        &self.scheme
    }

    /// Return the parsed URI authority.
    #[must_use]
    pub const fn authority_ref(&self) -> &http::uri::Authority {
        &self.http_authority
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

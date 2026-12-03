//! Core HTTP request handler and basic structured access logging.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use http::{Method, Request, Response};
use hyper::body::Incoming;
use tracing::{info, warn};

use crate::config::Config;
use crate::observability::request_id::RequestId;
use crate::proxy::body::{BodyObserver, ObservedBody};
use crate::proxy::client::{BackendTarget, ClientError, ProxyBody, UpstreamClient};
use crate::proxy::error::ProxyError;

/// Shared state for handling inbound HTTP requests in Phase 2 (single upstream backend).
#[derive(Debug, Clone)]
pub struct ProxyHandler {
    client: UpstreamClient,
    backend: BackendTarget,
    upstream_name: Arc<str>,
    preserve_host: bool,
    add_via: bool,
    access_log: bool,
}

impl ProxyHandler {
    /// Construct a [`ProxyHandler`] from [`Config`], targeting the first backend
    /// of the first configured upstream.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidBackendUrl`] if the backend URL is invalid
    /// or no upstream/backend is configured.
    pub fn from_config(cfg: &Config) -> Result<Self, ClientError> {
        let upstream = cfg
            .upstreams
            .first()
            .ok_or(ClientError::InvalidBackendUrl {
                url: String::new(),
                reason: "no upstream configured",
            })?;
        let backend_cfg =
            upstream
                .backends
                .first()
                .ok_or_else(|| ClientError::InvalidBackendUrl {
                    url: String::new(),
                    reason: "upstream has no backends",
                })?;

        let backend = BackendTarget::parse(&backend_cfg.url)?;
        let client = UpstreamClient::new(&upstream.pool);

        Ok(Self {
            client,
            backend,
            upstream_name: Arc::from(upstream.name.as_str()),
            preserve_host: cfg.server.preserve_host,
            add_via: cfg.server.add_via,
            access_log: cfg.logging.access_log,
        })
    }

    /// Forward an inbound request to the configured backend, mapping any
    /// pre-response error to a structured JSON [`ProxyError`] response and
    /// wrapping the response body in [`ObservedBody`].
    pub async fn handle(
        &self,
        req: Request<Incoming>,
        peer_addr: SocketAddr,
    ) -> Response<ObservedBody<ProxyBody, AccessLogObserver>> {
        let started_at = Instant::now();
        let request_id = RequestId::from_headers_or_generate(req.headers());
        let method = req.method().clone();
        let path = req.uri().path().to_owned();

        let resp = match self
            .client
            .forward(
                req,
                &self.backend,
                peer_addr.ip(),
                &request_id,
                self.preserve_host,
                self.add_via,
            )
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                let proxy_err = ProxyError::from(err);
                if matches!(proxy_err, ProxyError::BadGateway(_)) {
                    warn!(
                        request_id = %request_id,
                        upstream = %self.upstream_name,
                        backend = %self.backend.authority(),
                        error = %proxy_err,
                        "upstream request failed"
                    );
                }
                proxy_err.into_response(&request_id)
            }
        };

        let status = resp.status().as_u16();
        let observer = AccessLogObserver {
            enabled: self.access_log,
            request_id,
            method,
            path,
            status,
            upstream: Arc::clone(&self.upstream_name),
            started_at,
        };

        resp.map(|body| ObservedBody::new(body, observer))
    }
}

/// Emits a structured access log event when the response body completes,
/// errors, or is cancelled.
#[derive(Debug)]
pub struct AccessLogObserver {
    enabled: bool,
    request_id: RequestId,
    method: Method,
    path: String,
    status: u16,
    upstream: Arc<str>,
    started_at: Instant,
}

impl BodyObserver for AccessLogObserver {
    fn on_complete(self, bytes_sent: u64) {
        if !self.enabled {
            return;
        }
        let duration_ms = self.started_at.elapsed().as_secs_f64() * 1000.0;
        info!(
            request_id = %self.request_id,
            method = %self.method,
            path = %self.path,
            status = self.status,
            upstream = %self.upstream,
            bytes_sent,
            duration_ms,
            "request completed"
        );
    }

    fn on_error(self, error: &dyn fmt::Display, bytes_sent: u64) {
        if !self.enabled {
            return;
        }
        let duration_ms = self.started_at.elapsed().as_secs_f64() * 1000.0;
        warn!(
            request_id = %self.request_id,
            method = %self.method,
            path = %self.path,
            status = self.status,
            upstream = %self.upstream,
            bytes_sent,
            duration_ms,
            error = %error,
            "request stream failed"
        );
    }

    fn on_cancel(self, bytes_sent: u64) {
        if !self.enabled {
            return;
        }
        let duration_ms = self.started_at.elapsed().as_secs_f64() * 1000.0;
        info!(
            request_id = %self.request_id,
            method = %self.method,
            path = %self.path,
            status = self.status,
            upstream = %self.upstream,
            bytes_sent,
            duration_ms,
            cancelled = true,
            "request cancelled"
        );
    }
}

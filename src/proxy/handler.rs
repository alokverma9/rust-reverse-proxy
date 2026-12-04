//! Core HTTP request handler, routing/pool dispatch, and structured access logging.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use http::{Method, Request, Response, Uri};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use tracing::{info, warn};

use crate::config::Config;
use crate::observability::request_id::RequestId;
use crate::proxy::body::{BodyObserver, ObservedBody};
use crate::proxy::client::{BoxError, ClientError, ProxyBody};
use crate::proxy::error::ProxyError;
use crate::resilience::EffectiveTimeouts;
use crate::routing::{extract_request_host, normalize_path};
use crate::upstream::{InflightGuard, RuntimeState, SharedState, new_shared_state};

/// Shared state for handling inbound HTTP requests.
#[derive(Debug, Clone)]
pub struct ProxyHandler {
    state: SharedState,
}

impl ProxyHandler {
    /// Construct a [`ProxyHandler`] from [`Config`].
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidBackendUrl`] if any backend URL is invalid.
    pub fn from_config(cfg: &Config) -> Result<Self, ClientError> {
        let state = new_shared_state(cfg)?;
        Ok(Self { state })
    }

    /// Construct a [`ProxyHandler`] from an existing [`SharedState`].
    #[must_use]
    pub const fn from_shared(state: SharedState) -> Self {
        Self { state }
    }

    /// Return a reference to the shared runtime state handle.
    #[must_use]
    pub const fn state(&self) -> &SharedState {
        &self.state
    }

    /// Route, select a backend, and forward an inbound request, mapping any
    /// pre-response error to a structured JSON [`ProxyError`] response and
    /// wrapping the response body in [`ObservedBody`].
    pub async fn handle(
        &self,
        req: Request<Incoming>,
        peer_addr: SocketAddr,
    ) -> Response<ObservedBody<ProxyBody, AccessLogObserver>> {
        let started_at = Instant::now();
        let request_id = RequestId::from_headers_or_generate(req.headers());
        let state = self.state.load_full();
        let method = req.method().clone();

        let (resp, path, upstream, inflight) =
            match dispatch_request(req, peer_addr, &request_id, &state).await {
                Ok(ok) => ok,
                Err(fail) => (
                    fail.err
                        .into_response(&request_id)
                        .map(|b| b.map_err(BoxError::from).boxed()),
                    fail.path,
                    fail.upstream,
                    None,
                ),
            };

        let status = resp.status().as_u16();
        let observer = AccessLogObserver {
            enabled: state.access_log,
            request_id,
            method,
            path,
            status,
            upstream,
            started_at,
            _inflight: inflight,
        };

        resp.map(|body| ObservedBody::new(body, observer))
    }
}

struct DispatchFailure {
    err: ProxyError,
    upstream: Arc<str>,
    path: String,
}

async fn dispatch_request(
    mut req: Request<Incoming>,
    peer_addr: SocketAddr,
    request_id: &RequestId,
    state: &RuntimeState,
) -> Result<(Response<ProxyBody>, String, Arc<str>, Option<InflightGuard>), DispatchFailure> {
    let (normalized_path, timeouts, pool) = prepare_route(&mut req, request_id, state)?;
    let upstream_name = Arc::clone(pool.name());

    let Ok(selection) = pool.select(&[]) else {
        warn!(
            request_id = %request_id,
            upstream = %upstream_name,
            "no eligible backend in upstream pool"
        );
        return Err(DispatchFailure {
            err: ProxyError::NoHealthyUpstream,
            upstream: upstream_name,
            path: normalized_path,
        });
    };

    let total_deadline = timeouts.total.map(|d| tokio::time::Instant::now() + d);
    let outbound = req.map(|b| b.map_err(BoxError::from).boxed());

    match pool
        .client()
        .forward(
            outbound,
            &selection.backend.target,
            peer_addr.ip(),
            request_id,
            state.preserve_host,
            state.add_via,
            &timeouts,
            total_deadline,
        )
        .await
    {
        Ok(resp) => Ok((
            resp,
            normalized_path,
            upstream_name,
            Some(selection.inflight),
        )),
        Err(err) => {
            let proxy_err = ProxyError::from(err);
            if matches!(
                proxy_err,
                ProxyError::BadGateway(_) | ProxyError::UpstreamTimeout
            ) {
                warn!(
                    request_id = %request_id,
                    upstream = %upstream_name,
                    backend = %selection.backend.target.authority(),
                    error = %proxy_err,
                    "upstream request failed"
                );
            }
            Err(DispatchFailure {
                err: proxy_err,
                upstream: upstream_name,
                path: normalized_path,
            })
        }
    }
}

fn prepare_route(
    req: &mut Request<Incoming>,
    request_id: &RequestId,
    state: &RuntimeState,
) -> Result<(String, EffectiveTimeouts, Arc<crate::upstream::Pool>), DispatchFailure> {
    let raw_path = req.uri().path().to_owned();
    let none_upstream: Arc<str> = Arc::from("-");

    if req.method() == Method::CONNECT {
        return Err(DispatchFailure {
            err: ProxyError::MethodNotAllowed,
            upstream: none_upstream,
            path: raw_path,
        });
    }

    let normalized_path = normalize_path(req.uri().path()).map_err(|err| {
        let proxy_err = ProxyError::BadRequest(err.to_string());
        warn!(
            request_id = %request_id,
            path = %raw_path,
            error = %proxy_err,
            "rejected malformed request path"
        );
        DispatchFailure {
            err: proxy_err,
            upstream: Arc::clone(&none_upstream),
            path: raw_path.clone(),
        }
    })?;

    if let Err(err) = set_normalized_path(req.uri_mut(), &normalized_path) {
        return Err(DispatchFailure {
            err: ProxyError::BadRequest(err.to_string()),
            upstream: none_upstream,
            path: normalized_path,
        });
    }

    let host = extract_request_host(req);
    let Some(route) = state.match_route(host.as_deref(), &normalized_path) else {
        return Err(DispatchFailure {
            err: ProxyError::NoRoute,
            upstream: none_upstream,
            path: normalized_path,
        });
    };

    let Some(pool) = state.pool(&route.upstream) else {
        warn!(
            request_id = %request_id,
            route = %route.name,
            upstream = %route.upstream,
            "matched route references missing upstream pool"
        );
        return Err(DispatchFailure {
            err: ProxyError::Internal,
            upstream: Arc::clone(&route.upstream),
            path: normalized_path,
        });
    };

    let timeouts =
        EffectiveTimeouts::resolve(&state.default_timeouts, pool.timeouts(), &route.timeouts);
    Ok((normalized_path, timeouts, Arc::clone(pool)))
}

fn set_normalized_path(uri: &mut Uri, normalized_path: &str) -> Result<(), http::Error> {
    let path_and_query = match uri.query() {
        Some(q) => format!("{normalized_path}?{q}"),
        None => normalized_path.to_owned(),
    };
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(path_and_query.parse()?);
    *uri = Uri::from_parts(parts)?;
    Ok(())
}

/// Emits a structured access log event when the response body completes,
/// errors, or is cancelled, and releases any held [`InflightGuard`].
#[derive(Debug)]
pub struct AccessLogObserver {
    enabled: bool,
    request_id: RequestId,
    method: Method,
    path: String,
    status: u16,
    upstream: Arc<str>,
    started_at: Instant,
    _inflight: Option<InflightGuard>,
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

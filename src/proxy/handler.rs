//! Core HTTP request handler, routing/pool dispatch, and structured access logging.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use http::{Method, Request, Response, Uri, header};
use http_body::Body;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Incoming;
use tracing::{info, warn};

use crate::config::Config;
use crate::observability::request_id::RequestId;
use crate::policy::CompiledTransforms;
use crate::proxy::body::{BodyObserver, ObservedBody};
use crate::proxy::client::{BoxError, ClientError, ProxyBody};
use crate::proxy::error::ProxyError;
use crate::proxy::outcome::Outcome;
use crate::resilience::{BreakerPermit, EffectiveTimeouts, headers_indicate_body};
use crate::routing::{extract_request_host, normalize_path};
use crate::upstream::{InflightGuard, RuntimeState, SelectError, SharedState, new_shared_state};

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
        self.handle_with_proto(req, peer_addr, "http").await
    }

    /// Route, select a backend, and forward an inbound request received over
    /// `proto` (`"http"` or `"https"`).
    pub async fn handle_with_proto(
        &self,
        req: Request<Incoming>,
        peer_addr: SocketAddr,
        proto: &'static str,
    ) -> Response<ObservedBody<ProxyBody, AccessLogObserver>> {
        let started_at = Instant::now();
        let request_id = RequestId::from_headers_or_generate(req.headers());
        let state = self.state.load_full();
        let method = req.method().clone();

        let (resp, path, upstream, outcome, inflight, breaker) =
            match dispatch_request(req, peer_addr, proto, &request_id, &state).await {
                Ok((resp, path, upstream, inflight, breaker)) => {
                    (resp, path, upstream, Outcome::Ok, inflight, breaker)
                }
                Err(fail) => {
                    let outcome = fail.err.outcome();
                    let mut resp = fail
                        .err
                        .into_response(&request_id)
                        .map(|b| b.map_err(BoxError::from).boxed());
                    if let Some(secs) = fail.retry_after_secs
                        && let Ok(val) = http::HeaderValue::from_str(&secs.to_string())
                    {
                        resp.headers_mut().insert(header::RETRY_AFTER, val);
                    }
                    (resp, fail.path, fail.upstream, outcome, None, None)
                }
            };

        let status = resp.status().as_u16();
        let observer = AccessLogObserver {
            enabled: state.access_log,
            request_id,
            method,
            path,
            status,
            upstream,
            outcome,
            started_at,
            _inflight: inflight,
            breaker,
        };

        resp.map(|body| ObservedBody::new(body, observer))
    }
}

struct DispatchFailure {
    err: ProxyError,
    upstream: Arc<str>,
    path: String,
    retry_after_secs: Option<u64>,
}

type ForwardSuccess = (
    Response<ProxyBody>,
    String,
    Arc<str>,
    Option<InflightGuard>,
    Option<BreakerPermit>,
);

async fn dispatch_request(
    mut req: Request<Incoming>,
    peer_addr: SocketAddr,
    proto: &'static str,
    request_id: &RequestId,
    state: &RuntimeState,
) -> Result<ForwardSuccess, DispatchFailure> {
    let prepared = prepare_route(&mut req, peer_addr.ip(), request_id, state)?;
    let upstream_name = Arc::clone(prepared.pool.name());

    let has_body = !req.body().is_end_stream() || headers_indicate_body(req.headers());
    let can_retry = prepared.pool.retry().is_eligible(req.method(), has_body);
    let max_attempts = if can_retry {
        usize::from(prepared.pool.retry().max_attempts.min(3))
    } else {
        1
    };

    let ctx = ForwardAttemptContext {
        pool: &prepared.pool,
        peer_ip: peer_addr.ip(),
        proto,
        request_id,
        state,
        timeouts: prepared.timeouts,
        max_body_bytes: prepared.max_body_bytes,
        can_retry,
        max_attempts,
        upstream_name,
        normalized_path: prepared.normalized_path,
        transforms: prepared.transforms,
    };
    forward_with_retries(req, ctx).await
}

struct ForwardAttemptContext<'a> {
    pool: &'a crate::upstream::Pool,
    peer_ip: std::net::IpAddr,
    proto: &'static str,
    request_id: &'a RequestId,
    state: &'a RuntimeState,
    timeouts: EffectiveTimeouts,
    max_body_bytes: u64,
    can_retry: bool,
    max_attempts: usize,
    upstream_name: Arc<str>,
    normalized_path: String,
    transforms: Option<Arc<CompiledTransforms>>,
}

fn build_attempt_request(
    attempt: usize,
    max_attempts: usize,
    parts: &mut Option<http::request::Parts>,
    first_body: &mut Option<ProxyBody>,
) -> Option<Request<ProxyBody>> {
    let attempt_parts = if attempt + 1 < max_attempts {
        parts.clone()
    } else {
        parts.take()
    }?;
    let attempt_body = first_body
        .take()
        .unwrap_or_else(|| Empty::<Bytes>::new().map_err(BoxError::from).boxed());
    Some(Request::from_parts(attempt_parts, attempt_body))
}

fn can_retry_after_error(
    ctx: &ForwardAttemptContext<'_>,
    err: &ClientError,
    attempt: usize,
    total_deadline: Option<tokio::time::Instant>,
    backend_auth: &str,
) -> bool {
    let total_expired = total_deadline.is_some_and(|d| tokio::time::Instant::now() >= d);
    if ctx.can_retry && err.is_retryable() && !total_expired && attempt + 1 < ctx.max_attempts {
        warn!(
            request_id = %ctx.request_id,
            upstream = %ctx.upstream_name,
            backend = %backend_auth,
            attempt = attempt + 1,
            error = %err,
            "retrying idempotent request on another backend"
        );
        true
    } else {
        false
    }
}

async fn forward_with_retries(
    req: Request<Incoming>,
    ctx: ForwardAttemptContext<'_>,
) -> Result<ForwardSuccess, DispatchFailure> {
    let (parts, body) = req.into_parts();
    let body_limit = usize::try_from(ctx.max_body_bytes).unwrap_or(usize::MAX);
    let mut first_body = Some(
        Limited::new(body, body_limit)
            .map_err(BoxError::from)
            .boxed(),
    );
    let mut parts = Some(parts);
    let total_deadline = ctx.timeouts.total.map(|d| tokio::time::Instant::now() + d);
    let mut tried_indices = Vec::with_capacity(ctx.max_attempts);
    let mut last_err: Option<ClientError> = None;

    for attempt in 0..ctx.max_attempts {
        let selection = match ctx.pool.select(&tried_indices) {
            Ok(selection) => selection,
            Err(select_err) => {
                return Err(no_more_backends_error(attempt, last_err, select_err, &ctx));
            }
        };
        let Some(attempt_req) =
            build_attempt_request(attempt, ctx.max_attempts, &mut parts, &mut first_body)
        else {
            return Err(DispatchFailure {
                err: ProxyError::Internal,
                upstream: ctx.upstream_name,
                path: ctx.normalized_path,
                retry_after_secs: None,
            });
        };

        let res = ctx
            .pool
            .client()
            .forward(
                attempt_req,
                &selection.backend.target,
                ctx.peer_ip,
                ctx.proto,
                ctx.request_id,
                ctx.state.preserve_host,
                ctx.state.add_via,
                ctx.transforms.as_deref(),
                &ctx.timeouts,
                total_deadline,
            )
            .await;

        match res {
            Ok(resp) => return Ok(complete_attempt_ok(resp, selection, &ctx)),
            Err(err) => {
                let backend_auth = selection.backend.target.authority().to_owned();
                selection.breaker.failure();
                drop(selection.inflight);
                if can_retry_after_error(&ctx, &err, attempt, total_deadline, &backend_auth) {
                    tried_indices.push(selection.index);
                    last_err = Some(err);
                    continue;
                }
                return Err(upstream_failure(
                    err,
                    ctx.request_id,
                    ctx.upstream_name,
                    &backend_auth,
                    ctx.normalized_path,
                ));
            }
        }
    }

    Err(no_more_backends_error(
        ctx.max_attempts,
        last_err,
        SelectError::NoEligibleBackend,
        &ctx,
    ))
}

fn complete_attempt_ok(
    resp: Response<ProxyBody>,
    selection: crate::upstream::Selection,
    ctx: &ForwardAttemptContext<'_>,
) -> ForwardSuccess {
    let breaker = if ctx.pool.is_breaker_failure_status(resp.status().as_u16()) {
        selection.breaker.failure();
        None
    } else {
        Some(selection.breaker)
    };
    (
        resp,
        ctx.normalized_path.clone(),
        Arc::clone(&ctx.upstream_name),
        Some(selection.inflight),
        breaker,
    )
}

fn no_more_backends_error(
    attempt: usize,
    last_err: Option<ClientError>,
    select_err: SelectError,
    ctx: &ForwardAttemptContext<'_>,
) -> DispatchFailure {
    if attempt > 0
        && let Some(err) = last_err
    {
        return DispatchFailure {
            err: ProxyError::from(err),
            upstream: Arc::clone(&ctx.upstream_name),
            path: ctx.normalized_path.clone(),
            retry_after_secs: None,
        };
    }
    if matches!(select_err, SelectError::AllBreakersOpen) {
        return DispatchFailure {
            err: ProxyError::CircuitOpen,
            upstream: Arc::clone(&ctx.upstream_name),
            path: ctx.normalized_path.clone(),
            retry_after_secs: Some(ctx.pool.circuit_breaker().open_duration.as_secs().max(1)),
        };
    }
    if ctx.pool.mark_all_unhealthy_logged() {
        warn!(
            request_id = %ctx.request_id,
            upstream = %ctx.upstream_name,
            "all backends in upstream pool are unhealthy; failing closed with 503"
        );
    }
    DispatchFailure {
        err: ProxyError::NoHealthyUpstream,
        upstream: Arc::clone(&ctx.upstream_name),
        path: ctx.normalized_path.clone(),
        retry_after_secs: Some(ctx.pool.health_check().interval.as_secs().max(1)),
    }
}

fn upstream_failure(
    err: ClientError,
    request_id: &RequestId,
    upstream_name: Arc<str>,
    backend_auth: &str,
    normalized_path: String,
) -> DispatchFailure {
    let proxy_err = ProxyError::from(err);
    if matches!(
        proxy_err,
        ProxyError::BadGateway(_) | ProxyError::UpstreamTimeout
    ) {
        warn!(
            request_id = %request_id,
            upstream = %upstream_name,
            backend = %backend_auth,
            error = %proxy_err,
            "upstream request failed"
        );
    }
    DispatchFailure {
        err: proxy_err,
        upstream: upstream_name,
        path: normalized_path,
        retry_after_secs: None,
    }
}

fn check_request_limits(
    req: &Request<Incoming>,
    raw_path: &str,
    state: &RuntimeState,
    none_upstream: &Arc<str>,
) -> Result<(), DispatchFailure> {
    if req.method() == Method::CONNECT {
        return Err(DispatchFailure {
            err: ProxyError::MethodNotAllowed,
            upstream: Arc::clone(none_upstream),
            path: raw_path.to_owned(),
            retry_after_secs: None,
        });
    }

    let uri_len = req
        .uri()
        .path_and_query()
        .map_or(raw_path.len(), |pq| pq.as_str().len());
    if uri_len > state.max_uri_bytes {
        return Err(DispatchFailure {
            err: ProxyError::UriTooLong,
            upstream: Arc::clone(none_upstream),
            path: raw_path.to_owned(),
            retry_after_secs: None,
        });
    }

    let header_bytes: usize = req
        .headers()
        .iter()
        .map(|(name, value)| name.as_str().len() + value.as_bytes().len() + 4)
        .sum();
    if req.headers().len() > 100 || header_bytes > state.max_header_bytes {
        return Err(DispatchFailure {
            err: ProxyError::RequestHeaderFieldsTooLarge,
            upstream: Arc::clone(none_upstream),
            path: raw_path.to_owned(),
            retry_after_secs: None,
        });
    }

    Ok(())
}

struct PreparedRoute {
    normalized_path: String,
    timeouts: EffectiveTimeouts,
    max_body_bytes: u64,
    pool: Arc<crate::upstream::Pool>,
    transforms: Option<Arc<CompiledTransforms>>,
}

fn prepare_route(
    req: &mut Request<Incoming>,
    peer_ip: std::net::IpAddr,
    request_id: &RequestId,
    state: &RuntimeState,
) -> Result<PreparedRoute, DispatchFailure> {
    let raw_path = req.uri().path().to_owned();
    let none_upstream: Arc<str> = Arc::from("-");

    check_request_limits(req, &raw_path, state, &none_upstream)?;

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
            retry_after_secs: None,
        }
    })?;

    if let Err(err) = set_normalized_path(req.uri_mut(), &normalized_path) {
        return Err(DispatchFailure {
            err: ProxyError::BadRequest(err.to_string()),
            upstream: none_upstream,
            path: normalized_path,
            retry_after_secs: None,
        });
    }

    let host = extract_request_host(req);
    let Some(route) = state.match_route(host.as_deref(), &normalized_path) else {
        return Err(DispatchFailure {
            err: ProxyError::NoRoute,
            upstream: none_upstream,
            path: normalized_path,
            retry_after_secs: None,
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
            retry_after_secs: None,
        });
    };

    let max_body_bytes = route
        .max_request_body_bytes
        .unwrap_or(state.default_max_request_body_bytes);
    if let Some(content_length) = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        && content_length > max_body_bytes
    {
        return Err(DispatchFailure {
            err: ProxyError::PayloadTooLarge,
            upstream: Arc::clone(&route.upstream),
            path: normalized_path,
            retry_after_secs: None,
        });
    }

    let timeouts =
        EffectiveTimeouts::resolve(&state.default_timeouts, pool.timeouts(), &route.timeouts);
    let transforms =
        apply_route_policies(req, peer_ip, request_id, state, route, &normalized_path)?;

    Ok(PreparedRoute {
        normalized_path,
        timeouts,
        max_body_bytes,
        pool: Arc::clone(pool),
        transforms,
    })
}

fn apply_route_policies(
    req: &mut Request<Incoming>,
    peer_ip: std::net::IpAddr,
    request_id: &RequestId,
    state: &RuntimeState,
    route: &crate::routing::CompiledRoute,
    normalized_path: &str,
) -> Result<Option<Arc<CompiledTransforms>>, DispatchFailure> {
    // Policy chain ordering: auth -> rate_limit -> transform
    if let Some(auth_store) = state.auth_store(&route.name)
        && auth_store.authenticate(req.headers()).is_none()
    {
        warn!(
            request_id = %request_id,
            route = %route.name,
            "request failed API-key authentication"
        );
        return Err(DispatchFailure {
            err: ProxyError::Unauthorized,
            upstream: Arc::clone(&route.upstream),
            path: normalized_path.to_owned(),
            retry_after_secs: None,
        });
    }

    if let Some(limiter) = state.rate_limiter(&route.name)
        && let Err(exceeded) = limiter.check(peer_ip, req.headers(), &state.trusted_proxies)
    {
        return Err(DispatchFailure {
            err: ProxyError::RateLimited,
            upstream: Arc::clone(&route.upstream),
            path: normalized_path.to_owned(),
            retry_after_secs: Some(exceeded.retry_after_secs),
        });
    }

    let transforms = state.transforms(&route.name).map(Arc::clone);
    if let Some(tx) = &transforms
        && let Some(rewritten_path) = tx.rewrite_path(normalized_path)
        && let Err(err) = set_normalized_path(req.uri_mut(), &rewritten_path)
    {
        return Err(DispatchFailure {
            err: ProxyError::BadRequest(err.to_string()),
            upstream: Arc::clone(&route.upstream),
            path: normalized_path.to_owned(),
            retry_after_secs: None,
        });
    }

    Ok(transforms)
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
    outcome: Outcome,
    started_at: Instant,
    _inflight: Option<InflightGuard>,
    breaker: Option<BreakerPermit>,
}

impl BodyObserver for AccessLogObserver {
    fn on_complete(mut self, bytes_sent: u64) {
        if let Some(breaker) = self.breaker.take() {
            breaker.success();
        }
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
            outcome = %self.outcome,
            bytes_sent,
            duration_ms,
            "request completed"
        );
    }

    fn on_error(mut self, error: &dyn fmt::Display, bytes_sent: u64) {
        if let Some(breaker) = self.breaker.take() {
            breaker.failure();
        }
        if !self.enabled {
            return;
        }
        let duration_ms = self.started_at.elapsed().as_secs_f64() * 1000.0;
        let err_msg = error.to_string();
        let outcome = if err_msg.contains("timeout") {
            Outcome::Timeout
        } else {
            Outcome::ProtocolError
        };
        warn!(
            request_id = %self.request_id,
            method = %self.method,
            path = %self.path,
            status = self.status,
            upstream = %self.upstream,
            outcome = %outcome,
            bytes_sent,
            duration_ms,
            error = %error,
            "request stream failed"
        );
    }

    fn on_cancel(mut self, bytes_sent: u64) {
        if let Some(breaker) = self.breaker.take() {
            breaker.failure();
        }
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
            outcome = %Outcome::ClientAbort,
            bytes_sent,
            duration_ms,
            cancelled = true,
            "request cancelled"
        );
    }
}

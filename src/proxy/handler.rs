//! Core HTTP request handler, routing/pool dispatch, and structured access logging.

use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use bytes::Bytes;
use http::{Method, Request, Response, Uri, header};
use http_body::Body;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Incoming;
use tracing::{info, warn};

use crate::config::Config;
use crate::observability::logging::RateLimitedLogGate;
use crate::observability::metrics::{
    record_http_bytes, record_http_outcome, record_http_request, record_rate_limited,
    record_upstream_request, record_upstream_retry,
};
use crate::observability::request_id::RequestId;
use crate::policy::{CompiledTransforms, resolve_client_ip};
use crate::proxy::body::{BodyObserver, ObservedBody};
use crate::proxy::client::{BoxError, ClientError, ProxyBody};
use crate::proxy::error::ProxyError;
use crate::proxy::outcome::Outcome;
use crate::resilience::{BreakerPermit, EffectiveTimeouts, headers_indicate_body};
use crate::routing::{extract_request_host, normalize_path, validate_request_host};
use crate::upstream::{InflightGuard, RuntimeState, SelectError, SharedState, new_shared_state};

/// Shared state for handling inbound HTTP requests.
#[derive(Debug, Clone)]
pub struct ProxyHandler {
    state: SharedState,
    auth_log_gate: Arc<RateLimitedLogGate>,
}

impl ProxyHandler {
    /// Construct a [`ProxyHandler`] from [`Config`].
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::InvalidBackendUrl`] if any backend URL is invalid.
    pub fn from_config(cfg: &Config) -> Result<Self, ClientError> {
        let state = new_shared_state(cfg)?;
        Ok(Self {
            state,
            auth_log_gate: Arc::new(RateLimitedLogGate::new()),
        })
    }

    /// Construct a [`ProxyHandler`] from an existing [`SharedState`].
    #[must_use]
    pub fn from_shared(state: SharedState) -> Self {
        Self {
            state,
            auth_log_gate: Arc::new(RateLimitedLogGate::new()),
        }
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
        let (client_ip, host) = if state.access_log {
            let ip = resolve_client_ip(peer_addr.ip(), req.headers(), &state.trusted_proxies)
                .to_string();
            let h = extract_request_host(&req).unwrap_or_else(|| "-".to_owned());
            (sanitize_log_field(&ip), sanitize_log_field(&h))
        } else {
            (String::new(), String::new())
        };
        let bytes_in = req
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let tls_version = if proto == "https" { "tls" } else { "-" };

        let dispatch = dispatch_request(
            req,
            peer_addr,
            proto,
            &request_id,
            &state,
            &self.auth_log_gate,
        )
        .await;
        let obs = match dispatch {
            Ok(ok) => ObservedDispatch {
                resp: ok.resp,
                path: ok.path,
                route: ok.route,
                upstream: ok.upstream,
                backend: ok.backend,
                retries: ok.retries,
                outcome: Outcome::Ok,
                inflight: ok.inflight,
                breaker: ok.breaker,
            },
            Err(fail) => dispatch_failure_parts(*fail, &request_id),
        };

        let status = obs.resp.status().as_u16();
        let path = if state.access_log {
            sanitize_log_field(&obs.path)
        } else {
            String::new()
        };
        let observer = AccessLogObserver {
            enabled: state.access_log,
            request_id,
            client_ip,
            method,
            host,
            path,
            route: obs.route,
            upstream: obs.upstream,
            backend: obs.backend,
            status,
            bytes_in,
            outcome: obs.outcome,
            tls_version,
            retries: obs.retries,
            started_at,
            _inflight: obs.inflight,
            breaker: obs.breaker,
        };

        obs.resp.map(|body| ObservedBody::new(body, observer))
    }
}

fn none_label() -> Arc<str> {
    static NONE: OnceLock<Arc<str>> = OnceLock::new();
    Arc::clone(NONE.get_or_init(|| Arc::from("-")))
}

struct ObservedDispatch {
    resp: Response<ProxyBody>,
    path: String,
    route: Arc<str>,
    upstream: Arc<str>,
    backend: Arc<str>,
    retries: u32,
    outcome: Outcome,
    inflight: Option<InflightGuard>,
    breaker: Option<BreakerPermit>,
}

fn dispatch_failure_parts(fail: DispatchFailure, request_id: &RequestId) -> ObservedDispatch {
    let outcome = fail.err.outcome();
    let mut resp = fail
        .err
        .into_response(request_id)
        .map(|b| b.map_err(BoxError::from).boxed());
    if let Some(secs) = fail.retry_after_secs
        && let Ok(val) = http::HeaderValue::from_str(&secs.to_string())
    {
        resp.headers_mut().insert(header::RETRY_AFTER, val);
    }
    ObservedDispatch {
        resp,
        path: fail.path,
        route: fail.route,
        upstream: fail.upstream,
        backend: fail.backend,
        retries: fail.retries,
        outcome,
        inflight: None,
        breaker: None,
    }
}

struct DispatchFailure {
    err: ProxyError,
    route: Arc<str>,
    upstream: Arc<str>,
    backend: Arc<str>,
    path: String,
    retries: u32,
    retry_after_secs: Option<u64>,
}

type DispatchResult<T> = Result<T, Box<DispatchFailure>>;

struct ForwardSuccess {
    resp: Response<ProxyBody>,
    path: String,
    route: Arc<str>,
    upstream: Arc<str>,
    backend: Arc<str>,
    retries: u32,
    inflight: Option<InflightGuard>,
    breaker: Option<BreakerPermit>,
}

async fn dispatch_request(
    mut req: Request<Incoming>,
    peer_addr: SocketAddr,
    proto: &'static str,
    request_id: &RequestId,
    state: &RuntimeState,
    auth_log_gate: &RateLimitedLogGate,
) -> DispatchResult<ForwardSuccess> {
    let prepared = prepare_route(&mut req, peer_addr.ip(), request_id, state, auth_log_gate)?;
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
        original_host: prepared.original_host,
        request_id,
        state,
        timeouts: prepared.timeouts,
        max_body_bytes: prepared.max_body_bytes,
        can_retry,
        max_attempts,
        route_name: prepared.route_name,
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
    original_host: String,
    request_id: &'a RequestId,
    state: &'a RuntimeState,
    timeouts: EffectiveTimeouts,
    max_body_bytes: u64,
    can_retry: bool,
    max_attempts: usize,
    route_name: Arc<str>,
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
) -> DispatchResult<ForwardSuccess> {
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
    let mut retries: u32 = 0;

    for attempt in 0..ctx.max_attempts {
        let selection = match ctx.pool.select(&tried_indices) {
            Ok(selection) => selection,
            Err(select_err) => {
                return Err(Box::new(no_more_backends_error(
                    attempt, last_err, select_err, retries, &ctx,
                )));
            }
        };
        let Some(attempt_req) =
            build_attempt_request(attempt, ctx.max_attempts, &mut parts, &mut first_body)
        else {
            return Err(Box::new(DispatchFailure {
                err: ProxyError::Internal,
                route: ctx.route_name,
                upstream: ctx.upstream_name,
                backend: Arc::from("-"),
                path: ctx.normalized_path,
                retries,
                retry_after_secs: None,
            }));
        };

        let res = send_attempt(attempt_req, &selection, &ctx, total_deadline).await;
        match res {
            Ok(resp) => return Ok(complete_attempt_ok(resp, selection, retries, &ctx)),
            Err(err) => {
                let backend_auth = selection.backend.target.authority().to_owned();
                let backend_url = Arc::clone(&selection.backend.url);
                selection.breaker.failure();
                drop(selection.inflight);
                if can_retry_after_error(&ctx, &err, attempt, total_deadline, &backend_auth) {
                    record_upstream_retry(&ctx.upstream_name);
                    retries = retries.saturating_add(1);
                    tried_indices.push(selection.index);
                    last_err = Some(err);
                    continue;
                }
                return Err(Box::new(upstream_failure(
                    err,
                    ctx.request_id,
                    ctx.route_name,
                    ctx.upstream_name,
                    backend_url,
                    &backend_auth,
                    ctx.normalized_path,
                    retries,
                )));
            }
        }
    }

    Err(Box::new(no_more_backends_error(
        ctx.max_attempts,
        last_err,
        SelectError::NoEligibleBackend,
        retries,
        &ctx,
    )))
}

async fn send_attempt(
    attempt_req: Request<ProxyBody>,
    selection: &crate::upstream::Selection,
    ctx: &ForwardAttemptContext<'_>,
    total_deadline: Option<tokio::time::Instant>,
) -> Result<Response<ProxyBody>, ClientError> {
    let attempt_started = Instant::now();
    let res = ctx
        .pool
        .client()
        .forward(
            attempt_req,
            &selection.backend.target,
            ctx.peer_ip,
            ctx.proto,
            Some(&ctx.original_host),
            ctx.request_id,
            ctx.state.preserve_host,
            ctx.state.add_via,
            ctx.transforms.as_deref(),
            &ctx.timeouts,
            total_deadline,
        )
        .await;
    record_upstream_request(
        &ctx.upstream_name,
        &selection.backend.url,
        res.is_ok(),
        attempt_started.elapsed().as_secs_f64(),
    );
    res
}

fn complete_attempt_ok(
    resp: Response<ProxyBody>,
    selection: crate::upstream::Selection,
    retries: u32,
    ctx: &ForwardAttemptContext<'_>,
) -> ForwardSuccess {
    let breaker = if ctx.pool.is_breaker_failure_status(resp.status().as_u16()) {
        selection.breaker.failure();
        None
    } else {
        Some(selection.breaker)
    };
    ForwardSuccess {
        resp,
        path: ctx.normalized_path.clone(),
        route: Arc::clone(&ctx.route_name),
        upstream: Arc::clone(&ctx.upstream_name),
        backend: Arc::clone(&selection.backend.url),
        retries,
        inflight: Some(selection.inflight),
        breaker,
    }
}

fn no_more_backends_error(
    attempt: usize,
    last_err: Option<ClientError>,
    select_err: SelectError,
    retries: u32,
    ctx: &ForwardAttemptContext<'_>,
) -> DispatchFailure {
    let none_backend: Arc<str> = Arc::from("-");
    if attempt > 0
        && let Some(err) = last_err
    {
        return DispatchFailure {
            err: ProxyError::from(err),
            route: Arc::clone(&ctx.route_name),
            upstream: Arc::clone(&ctx.upstream_name),
            backend: none_backend,
            path: ctx.normalized_path.clone(),
            retries,
            retry_after_secs: None,
        };
    }
    if matches!(select_err, SelectError::AllBreakersOpen) {
        return DispatchFailure {
            err: ProxyError::CircuitOpen,
            route: Arc::clone(&ctx.route_name),
            upstream: Arc::clone(&ctx.upstream_name),
            backend: none_backend,
            path: ctx.normalized_path.clone(),
            retries,
            retry_after_secs: Some(ctx.pool.circuit_breaker().open_duration.as_secs().max(1)),
        };
    }
    if ctx.pool.mark_all_unhealthy_logged() {
        warn!(
            event = "no_healthy_backend",
            request_id = %ctx.request_id,
            upstream = %ctx.upstream_name,
            "all backends in upstream pool are unhealthy; failing closed with 503"
        );
    }
    DispatchFailure {
        err: ProxyError::NoHealthyUpstream,
        route: Arc::clone(&ctx.route_name),
        upstream: Arc::clone(&ctx.upstream_name),
        backend: none_backend,
        path: ctx.normalized_path.clone(),
        retries,
        retry_after_secs: Some(ctx.pool.health_check().interval.as_secs().max(1)),
    }
}

#[allow(clippy::too_many_arguments)] // reason: carries request/route/upstream/backend context for structured error and log fields
fn upstream_failure(
    err: ClientError,
    request_id: &RequestId,
    route_name: Arc<str>,
    upstream_name: Arc<str>,
    backend_url: Arc<str>,
    backend_auth: &str,
    normalized_path: String,
    retries: u32,
) -> DispatchFailure {
    let proxy_err = ProxyError::from(err);
    if matches!(
        proxy_err,
        ProxyError::BadGateway(_) | ProxyError::UpstreamTimeout
    ) {
        warn!(
            event = "upstream_connect_error",
            request_id = %request_id,
            upstream = %upstream_name,
            backend = %backend_auth,
            error = %proxy_err,
            "upstream request failed"
        );
    }
    DispatchFailure {
        err: proxy_err,
        route: route_name,
        upstream: upstream_name,
        backend: backend_url,
        path: normalized_path,
        retries,
        retry_after_secs: None,
    }
}

fn check_request_limits(
    req: &Request<Incoming>,
    raw_path: &str,
    state: &RuntimeState,
    none_label: &Arc<str>,
) -> DispatchResult<()> {
    if req.method() == Method::CONNECT {
        return Err(Box::new(DispatchFailure {
            err: ProxyError::MethodNotAllowed,
            route: Arc::clone(none_label),
            upstream: Arc::clone(none_label),
            backend: Arc::clone(none_label),
            path: raw_path.to_owned(),
            retries: 0,
            retry_after_secs: None,
        }));
    }

    let uri_len = req
        .uri()
        .path_and_query()
        .map_or(raw_path.len(), |pq| pq.as_str().len());
    if uri_len > state.max_uri_bytes {
        return Err(Box::new(DispatchFailure {
            err: ProxyError::UriTooLong,
            route: Arc::clone(none_label),
            upstream: Arc::clone(none_label),
            backend: Arc::clone(none_label),
            path: raw_path.to_owned(),
            retries: 0,
            retry_after_secs: None,
        }));
    }

    let header_bytes: usize = req
        .headers()
        .iter()
        .map(|(name, value)| name.as_str().len() + value.as_bytes().len() + 4)
        .sum();
    if req.headers().len() > 100 || header_bytes > state.max_header_bytes {
        return Err(Box::new(DispatchFailure {
            err: ProxyError::RequestHeaderFieldsTooLarge,
            route: Arc::clone(none_label),
            upstream: Arc::clone(none_label),
            backend: Arc::clone(none_label),
            path: raw_path.to_owned(),
            retries: 0,
            retry_after_secs: None,
        }));
    }

    Ok(())
}

struct PreparedRoute {
    route_name: Arc<str>,
    original_host: String,
    normalized_path: String,
    timeouts: EffectiveTimeouts,
    max_body_bytes: u64,
    pool: Arc<crate::upstream::Pool>,
    transforms: Option<Arc<CompiledTransforms>>,
}

fn normalize_and_rewrite_path(
    req: &mut Request<Incoming>,
    request_id: &RequestId,
    none_label: &Arc<str>,
) -> DispatchResult<String> {
    let raw_path = req.uri().path().to_owned();
    let normalized_path = normalize_path(req.uri().path()).map_err(|err| {
        let proxy_err = ProxyError::BadRequest(err.to_string());
        warn!(
            request_id = %request_id,
            path = %sanitize_log_field(&raw_path),
            error = %proxy_err,
            "rejected malformed request path"
        );
        Box::new(DispatchFailure {
            err: proxy_err,
            route: Arc::clone(none_label),
            upstream: Arc::clone(none_label),
            backend: Arc::clone(none_label),
            path: raw_path.clone(),
            retries: 0,
            retry_after_secs: None,
        })
    })?;

    if normalized_path != req.uri().path()
        && let Err(err) = set_normalized_path(req.uri_mut(), &normalized_path)
    {
        return Err(Box::new(DispatchFailure {
            err: ProxyError::BadRequest(err.to_string()),
            route: Arc::clone(none_label),
            upstream: Arc::clone(none_label),
            backend: Arc::clone(none_label),
            path: normalized_path,
            retries: 0,
            retry_after_secs: None,
        }));
    }
    Ok(normalized_path)
}

fn resolve_route_and_pool<'a>(
    state: &'a RuntimeState,
    hostname: &str,
    normalized_path: &str,
    request_id: &RequestId,
    none_label: &Arc<str>,
) -> DispatchResult<(
    &'a crate::routing::CompiledRoute,
    Arc<crate::upstream::Pool>,
)> {
    let Some(route) = state.match_route(Some(hostname), normalized_path) else {
        return Err(Box::new(DispatchFailure {
            err: ProxyError::NoRoute,
            route: Arc::clone(none_label),
            upstream: Arc::clone(none_label),
            backend: Arc::clone(none_label),
            path: normalized_path.to_owned(),
            retries: 0,
            retry_after_secs: None,
        }));
    };

    let Some(pool) = state.pool(&route.upstream) else {
        warn!(
            request_id = %request_id,
            route = %route.name,
            upstream = %route.upstream,
            "matched route references missing upstream pool"
        );
        return Err(Box::new(DispatchFailure {
            err: ProxyError::Internal,
            route: Arc::clone(&route.name),
            upstream: Arc::clone(&route.upstream),
            backend: Arc::clone(none_label),
            path: normalized_path.to_owned(),
            retries: 0,
            retry_after_secs: None,
        }));
    };

    Ok((route, Arc::clone(pool)))
}

fn prepare_route(
    req: &mut Request<Incoming>,
    peer_ip: std::net::IpAddr,
    request_id: &RequestId,
    state: &RuntimeState,
    auth_log_gate: &RateLimitedLogGate,
) -> DispatchResult<PreparedRoute> {
    let none = none_label();

    check_request_limits(req, req.uri().path(), state, &none)?;
    let validated_host = validate_request_host(req).map_err(|reason| {
        Box::new(DispatchFailure {
            err: ProxyError::BadRequest(reason.to_owned()),
            route: Arc::clone(&none),
            upstream: Arc::clone(&none),
            backend: Arc::clone(&none),
            path: req.uri().path().to_owned(),
            retries: 0,
            retry_after_secs: None,
        })
    })?;
    let normalized_path = normalize_and_rewrite_path(req, request_id, &none)?;

    let (route, pool) = resolve_route_and_pool(
        state,
        &validated_host.hostname,
        &normalized_path,
        request_id,
        &none,
    )?;
    let route_name = Arc::clone(&route.name);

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
        return Err(Box::new(DispatchFailure {
            err: ProxyError::PayloadTooLarge,
            route: route_name,
            upstream: Arc::clone(&route.upstream),
            backend: none,
            path: normalized_path,
            retries: 0,
            retry_after_secs: None,
        }));
    }

    let timeouts =
        EffectiveTimeouts::resolve(&state.default_timeouts, pool.timeouts(), &route.timeouts);
    let transforms = apply_route_policies(
        req,
        peer_ip,
        request_id,
        state,
        route,
        &normalized_path,
        auth_log_gate,
    )?;

    let log_path = if state.log_query
        && let Some(q) = req.uri().query()
    {
        format!("{normalized_path}?{q}")
    } else {
        normalized_path
    };

    Ok(PreparedRoute {
        route_name,
        original_host: validated_host.raw,
        normalized_path: log_path,
        timeouts,
        max_body_bytes,
        pool,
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
    auth_log_gate: &RateLimitedLogGate,
) -> DispatchResult<Option<Arc<CompiledTransforms>>> {
    let route_name = Arc::clone(&route.name);
    let none_backend: Arc<str> = Arc::from("-");
    // Policy chain ordering: auth -> rate_limit -> transform
    if let Some(auth_store) = state.auth_store(&route.name)
        && auth_store.authenticate(req.headers()).is_none()
    {
        if let Some(suppressed) = auth_log_gate.try_acquire() {
            warn!(
                request_id = %request_id,
                route = %route.name,
                suppressed,
                "request failed API-key authentication"
            );
        }
        return Err(Box::new(DispatchFailure {
            err: ProxyError::Unauthorized,
            route: route_name,
            upstream: Arc::clone(&route.upstream),
            backend: none_backend,
            path: normalized_path.to_owned(),
            retries: 0,
            retry_after_secs: None,
        }));
    }

    if let Some(limiter) = state.rate_limiter(&route.name)
        && let Err(exceeded) = limiter.check(peer_ip, req.headers(), &state.trusted_proxies)
    {
        record_rate_limited(&route.name);
        return Err(Box::new(DispatchFailure {
            err: ProxyError::RateLimited,
            route: route_name,
            upstream: Arc::clone(&route.upstream),
            backend: none_backend,
            path: normalized_path.to_owned(),
            retries: 0,
            retry_after_secs: Some(exceeded.retry_after_secs),
        }));
    }

    let transforms = state.transforms(&route.name).map(Arc::clone);
    if let Some(tx) = &transforms
        && let Some(rewritten_path) = tx.rewrite_path(normalized_path)
        && let Err(err) = set_normalized_path(req.uri_mut(), &rewritten_path)
    {
        return Err(Box::new(DispatchFailure {
            err: ProxyError::BadRequest(err.to_string()),
            route: route_name,
            upstream: Arc::clone(&route.upstream),
            backend: none_backend,
            path: normalized_path.to_owned(),
            retries: 0,
            retry_after_secs: None,
        }));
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

/// Maximum byte length for any individual string field in an access log entry.
pub const MAX_LOG_FIELD_BYTES: usize = 2048;

/// Escape control characters (e.g. `\r`, `\n`, `\t`, NUL) and truncate at
/// [`MAX_LOG_FIELD_BYTES`] on a valid UTF-8 boundary to prevent log injection.
#[must_use]
pub fn sanitize_log_field(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(MAX_LOG_FIELD_BYTES));
    for ch in input.chars() {
        if ch.is_control() {
            for escaped in ch.escape_default() {
                if out.len() + escaped.len_utf8() > MAX_LOG_FIELD_BYTES {
                    return out;
                }
                out.push(escaped);
            }
        } else {
            if out.len() + ch.len_utf8() > MAX_LOG_FIELD_BYTES {
                return out;
            }
            out.push(ch);
        }
    }
    out
}

/// Emits a structured access log event when the response body completes,
/// errors, or is cancelled, and releases any held [`InflightGuard`].
#[derive(Debug)]
pub struct AccessLogObserver {
    enabled: bool,
    request_id: RequestId,
    client_ip: String,
    method: Method,
    host: String,
    path: String,
    route: Arc<str>,
    upstream: Arc<str>,
    backend: Arc<str>,
    status: u16,
    bytes_in: u64,
    outcome: Outcome,
    tls_version: &'static str,
    retries: u32,
    started_at: Instant,
    _inflight: Option<InflightGuard>,
    breaker: Option<BreakerPermit>,
}

impl AccessLogObserver {
    fn record_metrics(&self, status: u16, outcome: Outcome, bytes_out: u64) -> f64 {
        let elapsed = self.started_at.elapsed().as_secs_f64();
        record_http_request(&self.route, &self.method, status, elapsed);
        record_http_outcome(&self.route, outcome);
        record_http_bytes(&self.route, self.bytes_in, bytes_out);
        elapsed * 1000.0
    }
}

impl BodyObserver for AccessLogObserver {
    fn on_complete(mut self, bytes_sent: u64) {
        if let Some(breaker) = self.breaker.take() {
            breaker.success();
        }
        let duration_ms = self.record_metrics(self.status, self.outcome, bytes_sent);
        if !self.enabled {
            return;
        }
        info!(
            target: "access",
            request_id = %self.request_id,
            client_ip = %self.client_ip,
            method = %self.method,
            host = %self.host,
            path = %self.path,
            route = %self.route,
            upstream = %self.upstream,
            backend = %self.backend,
            status = self.status,
            bytes_in = self.bytes_in,
            bytes_out = bytes_sent,
            duration_ms,
            outcome = %self.outcome,
            tls_version = self.tls_version,
            retries = self.retries,
            "request completed"
        );
    }

    fn on_error(mut self, error: &dyn fmt::Display, bytes_sent: u64) {
        if let Some(breaker) = self.breaker.take() {
            breaker.failure();
        }
        let err_msg = error.to_string();
        let outcome = if err_msg.contains("timeout") {
            Outcome::Timeout
        } else {
            Outcome::ProtocolError
        };
        let duration_ms = self.record_metrics(self.status, outcome, bytes_sent);
        if !self.enabled {
            return;
        }
        warn!(
            target: "access",
            request_id = %self.request_id,
            client_ip = %self.client_ip,
            method = %self.method,
            host = %self.host,
            path = %self.path,
            route = %self.route,
            upstream = %self.upstream,
            backend = %self.backend,
            status = self.status,
            bytes_in = self.bytes_in,
            bytes_out = bytes_sent,
            duration_ms,
            outcome = %outcome,
            tls_version = self.tls_version,
            retries = self.retries,
            error = %sanitize_log_field(&err_msg),
            "request stream failed"
        );
    }

    fn on_cancel(mut self, bytes_sent: u64) {
        if let Some(breaker) = self.breaker.take() {
            breaker.failure();
        }
        let duration_ms = self.record_metrics(0, Outcome::ClientAbort, bytes_sent);
        if !self.enabled {
            return;
        }
        info!(
            target: "access",
            request_id = %self.request_id,
            client_ip = %self.client_ip,
            method = %self.method,
            host = %self.host,
            path = %self.path,
            route = %self.route,
            upstream = %self.upstream,
            backend = %self.backend,
            status = 0_u16,
            bytes_in = self.bytes_in,
            bytes_out = bytes_sent,
            duration_ms,
            outcome = %Outcome::ClientAbort,
            tls_version = self.tls_version,
            retries = self.retries,
            "request cancelled"
        );
    }
}

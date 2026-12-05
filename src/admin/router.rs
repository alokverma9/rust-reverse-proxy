//! Admin-plane `axum` router, auth middleware, and listener binding.

use std::net::SocketAddr;

use axum::Router;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::set_header::SetResponseHeaderLayer;

use crate::admin::AdminError;
use crate::admin::auth::verify_bearer_token;
use crate::admin::handlers::{
    AdminState, admin_error_response, get_config, get_upstream, healthz, list_upstreams,
    metrics_handler, readyz, reload_config, version,
};
use crate::config::model::AdminConfig;
use crate::observability::metrics::{
    ListenerKind, record_connection_accepted, record_connection_closed,
};
use crate::server::listener::bind_tcp_listener;

/// Maximum request body size accepted by the admin plane (64 KiB per `API_SPEC.md` §2).
pub const ADMIN_MAX_BODY_BYTES: usize = 64 * 1024;

async fn require_bearer_auth(
    State(state): State<AdminState>,
    req: Request,
    next: Next,
) -> Response {
    let client_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or_else(|| "unknown".to_owned(), |ci| ci.0.ip().to_string());

    let Some(expected) = state.token.as_ref().map(|s| s.expose().as_ref()) else {
        if let Some(suppressed) = state.auth_log_gate.try_acquire() {
            tracing::warn!(
                event = "admin_auth_failed",
                client_ip = %client_ip,
                suppressed,
                "admin authentication failed"
            );
        }
        return unauthorized_response();
    };

    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    if !verify_bearer_token(auth_header, expected) {
        if let Some(suppressed) = state.auth_log_gate.try_acquire() {
            tracing::warn!(
                event = "admin_auth_failed",
                client_ip = %client_ip,
                suppressed,
                "admin authentication failed"
            );
        }
        return unauthorized_response();
    }

    next.run(req).await
}

async fn require_auth_if_non_loopback(
    State(state): State<AdminState>,
    req: Request,
    next: Next,
) -> Response {
    if state.is_loopback {
        return next.run(req).await;
    }
    require_bearer_auth(State(state), req, next).await
}

fn unauthorized_response() -> Response {
    let mut resp = admin_error_response(
        StatusCode::UNAUTHORIZED,
        "unauthorized",
        "authentication required",
    );
    resp.headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    resp
}

/// Build the `axum` router for the admin plane (`API_SPEC.md` §2).
///
/// Hardening applied:
/// - `/healthz` is always unauthenticated.
/// - `/readyz` and `/metrics` are unauthenticated on loopback, and require
///   bearer-token auth on non-loopback binds.
/// - `/admin/v1/*` always require bearer-token auth.
/// - Request bodies are capped at 64 KiB, `Cache-Control: no-store` is set on
///   all responses, and CORS is intentionally disabled.
pub fn build_admin_router(state: AdminState) -> Router {
    let loopback_or_token_routes = Router::new()
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics_handler))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_auth_if_non_loopback,
        ));

    let protected_admin_routes = Router::new()
        .route("/version", get(version))
        .route("/config", get(get_config))
        .route("/config/reload", post(reload_config))
        .route("/upstreams", get(list_upstreams))
        .route("/upstreams/{name}", get(get_upstream))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_bearer_auth,
        ));

    Router::new()
        .route("/healthz", get(healthz))
        .merge(loopback_or_token_routes)
        .nest("/admin/v1", protected_admin_routes)
        .with_state(state)
        .layer(RequestBodyLimitLayer::new(ADMIN_MAX_BODY_BYTES))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
}

/// Bind the admin-plane listener and spawn the `axum` server task.
///
/// # Errors
///
/// Returns [`AdminError::NonLoopbackRequiresToken`] if `cfg.listen` is
/// non-loopback without a configured token, or [`AdminError::Bind`] if binding
/// the TCP listener fails.
pub fn start_admin_server(
    cfg: &AdminConfig,
    state: AdminState,
    tracker: &TaskTracker,
    cancel: &CancellationToken,
) -> Result<SocketAddr, AdminError> {
    if !cfg.listen.ip().is_loopback() && state.token.is_none() {
        return Err(AdminError::NonLoopbackRequiresToken { addr: cfg.listen });
    }

    if !cfg.listen.ip().is_loopback() {
        tracing::warn!(
            event = "admin_nonloopback_bind",
            addr = %cfg.listen,
            "admin plane is bound to a non-loopback address; ensure network access is restricted"
        );
    }

    let listener = bind_tcp_listener(cfg.listen)?;
    let local_addr = listener.local_addr().map_err(|source| AdminError::Bind {
        addr: cfg.listen,
        source,
    })?;

    tracing::info!(
        event = "listener_bound",
        listener = "admin",
        addr = %local_addr,
        "listening"
    );

    let app = build_admin_router(state);
    let shutdown = cancel.clone().cancelled_owned();

    tracker.spawn(async move {
        record_connection_accepted(ListenerKind::Admin);
        let service = app.into_make_service_with_connect_info::<SocketAddr>();
        if let Err(err) = axum::serve(listener, service)
            .with_graceful_shutdown(shutdown)
            .await
        {
            tracing::error!(error = %err, "admin server exited with error");
        }
        record_connection_closed(ListenerKind::Admin);
    });

    Ok(local_addr)
}

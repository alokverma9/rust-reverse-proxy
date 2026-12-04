//! Integration tests for the admin plane: auth matrix, readiness, bind safety, and reload.
#![allow(clippy::unwrap_used, clippy::expect_used)] // reason: test assertions may unwrap for concise failure reporting

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;

use bytes::Bytes;
use ferrogate::config::Config;
use ferrogate::health::HealthStatus;
use ferrogate::server::{StartupError, start_proxy};
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Empty};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use common::{BackendMode, TestBackend, TestProxy, base_proxy_config};

const TEST_TOKEN: &str = "0123456789abcdef0123456789abcdef";

async fn admin_get(
    addr: SocketAddr,
    path: &str,
    token: Option<&str>,
) -> (StatusCode, http::HeaderMap, Value) {
    let client = Client::builder(TokioExecutor::new()).build_http();
    let uri = format!("http://{addr}{path}");
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(tok) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = builder.body(Empty::<Bytes>::new()).unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    (status, headers, json)
}

#[tokio::test]
async fn admin_auth_matrix_and_hardening_headers() {
    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("admin.token");
    std::fs::write(&token_path, format!("{TEST_TOKEN}\n")).unwrap();

    let backend = TestBackend::start(BackendMode::Echo);
    let mut cfg = base_proxy_config(&backend.base_url());
    cfg.admin.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.admin.auth_token_file = Some(token_path);

    let proxy = TestProxy::start_with_config(&cfg);

    // Loopback: /healthz, /readyz, /metrics unauthenticated
    let (status, headers, body) = admin_get(proxy.admin_addr, "/healthz", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
    assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert!(headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());

    let (status, _, body) = admin_get(proxy.admin_addr, "/readyz", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ready");
    assert_eq!(body["draining"], false);

    // /admin/v1/* requires bearer token
    for path in [
        "/admin/v1/version",
        "/admin/v1/config",
        "/admin/v1/upstreams",
        "/admin/v1/upstreams/test",
    ] {
        let (status, headers, body) = admin_get(proxy.admin_addr, path, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "path={path}");
        assert_eq!(headers.get(header::WWW_AUTHENTICATE).unwrap(), "Bearer");
        assert_eq!(body["error"]["code"], "unauthorized");

        let (status, _, _) = admin_get(proxy.admin_addr, path, Some("wrong-token")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "path={path}");
    }

    let (status, _, ver) = admin_get(proxy.admin_addr, "/admin/v1/version", Some(TEST_TOKEN)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ver["version"], env!("CARGO_PKG_VERSION"));

    let (status, _, upstreams) =
        admin_get(proxy.admin_addr, "/admin/v1/upstreams", Some(TEST_TOKEN)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(upstreams["upstreams"][0]["name"], "test");

    let (status, _, _) = admin_get(
        proxy.admin_addr,
        "/admin/v1/upstreams/missing",
        Some(TEST_TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    proxy.shutdown().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn readyz_reflects_draining_and_degraded_upstreams() {
    let backend = TestBackend::start(BackendMode::Echo);
    let mut cfg = base_proxy_config(&backend.base_url());
    cfg.admin.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let cancel = CancellationToken::new();
    let running = start_proxy(&cfg, &cancel).unwrap();

    // Mark all backends unhealthy -> degraded_upstreams lists "test"
    {
        let state = running.admin_state.shared_state.load();
        for pool in state.pools() {
            for b in pool.backends() {
                b.shared.set_health_status(HealthStatus::Unhealthy);
            }
        }
    }

    let (status, _, body) = admin_get(running.admin_addr, "/readyz", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["degraded_upstreams"][0], "test");

    // Flip draining -> 503
    running.admin_state.draining.store(true, Ordering::Release);
    let (status, _, body) = admin_get(running.admin_addr, "/readyz", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["status"], "draining");
    assert_eq!(body["draining"], true);

    cancel.cancel();
    let _ = running.accept_task.await;
    running.tracker.close();
    running.tracker.wait().await;
    backend.shutdown().await;
}

#[test]
fn non_loopback_admin_bind_without_token_fails_at_startup() {
    let mut cfg = Config::default();
    cfg.server.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.admin.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let cancel = CancellationToken::new();
    let err = start_proxy(&cfg, &cancel).unwrap_err();
    assert!(matches!(err, StartupError::Admin(_)));
}

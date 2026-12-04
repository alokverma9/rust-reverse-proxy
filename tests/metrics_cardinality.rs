//! Integration tests for Prometheus `/metrics` series presence and label cardinality.
#![allow(clippy::unwrap_used, clippy::expect_used)] // reason: test assertions may unwrap for concise failure reporting

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

use common::{BackendMode, TestBackend, TestProxy, base_proxy_config};

#[tokio::test]
async fn metrics_expose_expected_series_with_bounded_labels() {
    let backend = TestBackend::start(BackendMode::Echo);
    let mut cfg = base_proxy_config(&backend.base_url());
    cfg.admin.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let proxy = TestProxy::start_with_config(&cfg);
    let client = Client::builder(TokioExecutor::new()).build_http();

    // Send a request with a distinctive path and query that must NEVER appear in metrics.
    let req = Request::builder()
        .method("GET")
        .uri(format!(
            "http://{}/secret-user-path-12345?api_key=supersecret",
            proxy.addr
        ))
        .header("x-forwarded-for", "203.0.113.42")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp.into_body().collect().await.unwrap();

    // Scrape /metrics from the admin plane
    let metrics_req = Request::builder()
        .method("GET")
        .uri(format!("http://{}/metrics", proxy.admin_addr))
        .body(Empty::<Bytes>::new())
        .unwrap();
    let metrics_resp = client.request(metrics_req).await.unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let body = metrics_resp.into_body().collect().await.unwrap().to_bytes();
    let text = std::str::from_utf8(&body).unwrap();

    for expected_metric in [
        "ferrogate_build_info",
        "ferrogate_http_requests_total",
        "ferrogate_http_request_duration_seconds_bucket",
        "ferrogate_http_request_outcomes_total",
        "ferrogate_upstream_requests_total",
        "ferrogate_upstream_request_duration_seconds_bucket",
        "ferrogate_connections_total",
    ] {
        assert!(
            text.contains(expected_metric),
            "missing expected metric `{expected_metric}` in:\n{text}"
        );
    }

    // Cardinality guard: unbounded request values must never leak into metric labels.
    assert!(!text.contains("secret-user-path-12345"));
    assert!(!text.contains("supersecret"));
    assert!(!text.contains("203.0.113.42"));

    proxy.shutdown().await;
    backend.shutdown().await;
}

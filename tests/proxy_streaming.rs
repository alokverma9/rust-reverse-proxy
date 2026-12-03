//! Streaming proof and client-abort resource-release tests.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test assertions"
)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use tokio::sync::Notify;

use common::{BackendMode, TestBackend, TestProxy, send_http1};

#[tokio::test]
async fn first_chunk_before_backend_done() {
    let gate = Arc::new(Notify::new());
    let first_sent = Arc::new(Notify::new());

    let backend = TestBackend::start(BackendMode::ChunkedGated {
        first: Bytes::from_static(b"chunk-one-"),
        second: Bytes::from_static(b"chunk-two"),
        gate: Arc::clone(&gate),
        first_sent: Arc::clone(&first_sent),
    });
    let proxy = TestProxy::start_with_backend(&backend.base_url(), false, false);

    let req = Request::builder()
        .method(Method::GET)
        .uri("/stream")
        .header(header::HOST, "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let mut resp = send_http1(proxy.addr, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    // Wait for the first chunk at the client BEFORE releasing `gate` on the backend.
    let first_frame = tokio::time::timeout(Duration::from_secs(2), resp.frame())
        .await
        .expect("timed out waiting for first chunk before backend finished")
        .unwrap()
        .unwrap();
    assert_eq!(first_frame.into_data().unwrap().as_ref(), b"chunk-one-");

    // Now allow the backend to send the second chunk and finish.
    gate.notify_one();

    let remaining = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(remaining.as_ref(), b"chunk-two");

    proxy.shutdown().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn client_abort_mid_stream_releases_proxy_tasks() {
    let gate = Arc::new(Notify::new());
    let first_sent = Arc::new(Notify::new());

    let backend = TestBackend::start(BackendMode::ChunkedGated {
        first: Bytes::from_static(b"first-part"),
        second: Bytes::from_static(b"never-read"),
        gate: Arc::clone(&gate),
        first_sent: Arc::clone(&first_sent),
    });
    let proxy = TestProxy::start_with_backend(&backend.base_url(), false, false);

    let req = Request::builder()
        .method(Method::GET)
        .uri("/abort")
        .header(header::HOST, "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let mut resp = send_http1(proxy.addr, req).await;
    let first = resp.frame().await.unwrap().unwrap();
    assert_eq!(first.into_data().unwrap().as_ref(), b"first-part");

    // Abort client mid-stream without releasing `gate`.
    drop(resp);
    gate.notify_one();

    // Shutdown must complete promptly without hanging on leaked tasks/permits.
    tokio::time::timeout(Duration::from_secs(2), proxy.shutdown())
        .await
        .expect("proxy shutdown hung after client abort");
    backend.shutdown().await;
}

//! Integration tests for HTTP/1.1 request passthrough, header rewriting,
//! bodiless responses, and error mapping.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test assertions"
)]

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};

use common::{BackendMode, EchoPayload, TestBackend, TestProxy, send_http1, send_raw};

#[tokio::test]
async fn forwards_get_post_put_with_query_and_rewritten_headers() {
    let backend = TestBackend::start(BackendMode::Echo);
    let proxy = TestProxy::start_with_backend(&backend.base_url(), false, true);

    // GET with query string and inbound X-Request-Id + hop-by-hop headers
    let req = Request::builder()
        .method(Method::GET)
        .uri("/v1/users?active=true&page=2")
        .header(header::HOST, "public.example.com")
        .header("x-request-id", "client-req-42")
        .header(header::CONNECTION, "x-secret-hop")
        .header("x-secret-hop", "drop-me")
        .header("x-custom", "keep-me")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let resp = send_http1(proxy.addr, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-request-id").unwrap(), "client-req-42");
    assert_eq!(resp.headers().get(header::VIA).unwrap(), "1.1 ferrogate");
    assert!(resp.headers().get("x-backend-hop").is_none());

    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let echo: EchoPayload = serde_json::from_slice(&body).unwrap();
    assert_eq!(echo.method, "GET");
    assert_eq!(echo.path, "/v1/users");
    assert_eq!(echo.query.as_deref(), Some("active=true&page=2"));
    assert_eq!(echo.headers["host"], vec![backend.addr.to_string()]);
    assert_eq!(echo.headers["x-forwarded-host"], vec!["public.example.com"]);
    assert_eq!(echo.headers["x-forwarded-proto"], vec!["http"]);
    assert_eq!(echo.headers["x-forwarded-for"], vec!["127.0.0.1"]);
    assert_eq!(echo.headers["x-request-id"], vec!["client-req-42"]);
    assert_eq!(echo.headers["x-custom"], vec!["keep-me"]);
    assert!(!echo.headers.contains_key("x-secret-hop"));

    // POST with body
    let post_req = Request::builder()
        .method(Method::POST)
        .uri("/items")
        .header(header::HOST, "public.example.com")
        .body(Full::new(Bytes::from_static(b"{\"name\":\"widget\"}")))
        .unwrap();
    let post_resp = send_http1(proxy.addr, post_req).await;
    assert_eq!(post_resp.status(), StatusCode::OK);
    let generated_id = post_resp
        .headers()
        .get("x-request-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert_ne!(generated_id, "");
    let post_echo: EchoPayload =
        serde_json::from_slice(&post_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(post_echo.method, "POST");
    assert_eq!(post_echo.body, "{\"name\":\"widget\"}");

    // PUT with body
    let put_req = Request::builder()
        .method(Method::PUT)
        .uri("/items/1")
        .header(header::HOST, "public.example.com")
        .body(Full::new(Bytes::from_static(b"updated")))
        .unwrap();
    let put_resp = send_http1(proxy.addr, put_req).await;
    assert_eq!(put_resp.status(), StatusCode::OK);
    let put_echo: EchoPayload =
        serde_json::from_slice(&put_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(put_echo.method, "PUT");
    assert_eq!(put_echo.body, "updated");

    proxy.shutdown().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn handles_head_204_and_304_bodiless_responses() {
    // HEAD
    let backend = TestBackend::start(BackendMode::Echo);
    let proxy = TestProxy::start_with_backend(&backend.base_url(), false, false);
    let head_req = Request::builder()
        .method(Method::HEAD)
        .uri("/check")
        .header(header::HOST, "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let head_resp = send_http1(proxy.addr, head_req).await;
    assert_eq!(head_resp.status(), StatusCode::OK);
    assert!(
        head_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
    proxy.shutdown().await;
    backend.shutdown().await;

    // 204 & 304
    for status in [StatusCode::NO_CONTENT, StatusCode::NOT_MODIFIED] {
        let backend = TestBackend::start(BackendMode::Status(status));
        let proxy = TestProxy::start_with_backend(&backend.base_url(), false, false);
        let req = Request::builder()
            .method(Method::GET)
            .uri("/empty")
            .header(header::HOST, "localhost")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = send_http1(proxy.addr, req).await;
        assert_eq!(resp.status(), status);
        assert!(
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
        proxy.shutdown().await;
        backend.shutdown().await;
    }
}

#[tokio::test]
async fn returns_502_json_when_backend_refuses_connection() {
    // Pick an ephemeral port and close the listener immediately so connect is refused.
    let listener =
        ferrogate::server::bind_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .unwrap();
    let closed_port = listener.local_addr().unwrap().port();
    drop(listener);

    let proxy =
        TestProxy::start_with_backend(&format!("http://127.0.0.1:{closed_port}"), false, false);
    let req = Request::builder()
        .method(Method::GET)
        .uri("/fail")
        .header(header::HOST, "localhost")
        .header("x-request-id", "refused-1")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = send_http1(proxy.addr, req).await;
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(resp.headers().get("x-request-id").unwrap(), "refused-1");
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["error"]["code"], "bad_gateway");
    assert_eq!(json["error"]["request_id"], "refused-1");
    proxy.shutdown().await;
}

#[tokio::test]
async fn returns_405_on_connect_method() {
    let backend = TestBackend::start(BackendMode::Echo);
    let proxy = TestProxy::start_with_backend(&backend.base_url(), false, false);

    let raw = send_raw(
        proxy.addr,
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(raw.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
    assert!(raw.contains("\"method_not_allowed\""));

    proxy.shutdown().await;
    backend.shutdown().await;
}

//! Security regression tests for `DoS` defenses, HTTP/2 rapid-reset mitigation,
//! admin plane hardening, TLS enforcement, secret canary redaction, and static
//! panic/unsafe invariants.
//!
//! Covers SECURITY.md §7 catalog items: `T-DS-01`..`T-DS-05`, `T-AD-01`..`T-AD-02`,
//! `T-TL-01`..`T-TL-02`, `T-SC-01`, and `T-ST-01`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test assertions"
)]

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::{
    BackendMode, TestBackend, TestProxy, base_proxy_config, certs::TestCa, send_http1,
    send_request, shutdown_proxy,
};
use ferrogate::admin::{AdminError, verify_bearer_token};
use ferrogate::config::model::{
    ApiKeyEntry, AuthConfig, AuthType, RateLimitConfig, TlsConfig, TlsMinVersion, UpstreamTlsConfig,
};
use ferrogate::config::{Config, Secret, render_redacted_toml};
use ferrogate::policy::{ApiKeyStore, RouteRateLimiter};
use ferrogate::server::{StartupError, start_proxy};

fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)] // reason: ring crypto provider is pinned by TECH_STACK.md
    Arc::new(rustls::crypto::ring::default_provider())
}
use governor::clock::FakeRelativeClock;
use http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use http_body_util::{BodyExt, Empty, Full};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use rustls::pki_types::ServerName;
use rustls::version::TLS12;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

#[tokio::test(start_paused = true)]
async fn t_ds_01_slowloris_header_trickle_closed_and_permit_freed() {
    let backend = TestBackend::start(BackendMode::Echo);
    let mut cfg = base_proxy_config(&backend.base_url());
    cfg.server.max_connections = 1;
    cfg.server.header_read_timeout = Duration::from_secs(2);

    let proxy = TestProxy::start_with_config(&cfg);

    let mut slow = TcpStream::connect(proxy.addr).await.unwrap();
    slow.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n")
        .await
        .unwrap();

    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;

    let mut buf = [0_u8; 64];
    assert_eq!(
        slow.read(&mut buf).await.unwrap(),
        0,
        "slowloris connection must be closed on header_read_timeout"
    );
    drop(slow);

    let req = Request::builder()
        .method("GET")
        .uri("/after-slowloris")
        .header(header::HOST, "localhost")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let (status, _, _) = send_request(proxy.addr, req).await;
    assert_eq!(status, StatusCode::OK);

    proxy.shutdown().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn t_ds_02_connection_cap_enforced_and_recovers_after_release() {
    assert_eq!(Config::default().server.max_connections, 10_000);

    let backend = TestBackend::start(BackendMode::Echo);
    let mut cfg = base_proxy_config(&backend.base_url());
    cfg.server.max_connections = 4;
    cfg.server.header_read_timeout = Duration::from_secs(5);

    let proxy = TestProxy::start_with_config(&cfg);

    // Hold all 4 connection permits open with active keep-alive requests.
    let mut held_conns = Vec::new();
    for _ in 0..4 {
        let stream = TcpStream::connect(proxy.addr).await.unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .unwrap();
        let handle = tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method("GET")
            .uri("/hold")
            .header(header::HOST, "localhost")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.unwrap();
        held_conns.push((sender, handle));
    }

    // A 5th connection cannot be served while all 4 permits are held.
    let extra_stream = TcpStream::connect(proxy.addr).await.unwrap();
    let extra_task = tokio::spawn(async move {
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(extra_stream))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method("GET")
            .uri("/queued")
            .header(header::HOST, "localhost")
            .body(Empty::<Bytes>::new())
            .unwrap();
        sender.send_request(req).await.unwrap().status()
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !extra_task.is_finished(),
        "5th connection must wait behind max_connections=4 semaphore"
    );

    // Release one permit -> 5th connection is admitted and succeeds.
    drop(held_conns.pop());
    let status = tokio::time::timeout(Duration::from_secs(2), extra_task)
        .await
        .expect("queued connection should proceed once a permit is released")
        .unwrap();
    assert_eq!(status, StatusCode::OK);

    drop(held_conns);
    proxy.shutdown().await;
    backend.shutdown().await;
}

#[test]
fn t_ds_03_rate_limit_key_churn_bounded_by_max_tracked_keys() {
    let cfg = RateLimitConfig {
        requests_per_second: 5,
        burst: Some(5),
        key: "header:X-Tenant".to_owned(),
        max_tracked_keys: 1_000,
    };
    let clock = FakeRelativeClock::default();
    let limiter = RouteRateLimiter::with_clock(&cfg, clock);
    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);

    for i in 0..50_000_u32 {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-tenant",
            HeaderValue::from_str(&format!("tenant-{i}")).unwrap(),
        );
        let _ = limiter.check(peer, &headers, &[]);
    }

    assert!(
        limiter.tracked_keys() <= 1_000,
        "tracked keys {} exceeded cap 1000",
        limiter.tracked_keys()
    );
}

fn h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).unwrap();
    let len_bytes = len.to_be_bytes();
    let mut out = Vec::with_capacity(9 + payload.len());
    out.extend_from_slice(&len_bytes[1..4]);
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

#[tokio::test]
async fn t_ds_04_http2_rapid_stream_reset_bounded_and_server_stays_responsive() {
    let backend = TestBackend::start(BackendMode::Echo);
    let cfg = base_proxy_config(&backend.base_url());
    let proxy = TestProxy::start_with_config(&cfg);

    // Send raw h2c prior-knowledge connection preface + SETTINGS + rapid HEADERS/RST_STREAM burst.
    let mut stream = TcpStream::connect(proxy.addr).await.unwrap();
    stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    // Empty client SETTINGS frame (type=4, flags=0, stream=0)
    stream
        .write_all(&h2_frame(0x04, 0x00, 0, &[]))
        .await
        .unwrap();
    // Minimal HPACK literal header block (`:method: GET`, `:path: /`, `:scheme: http`, `:authority: localhost`)
    // Indexed static table entries: 2 (:method GET), 4 (:path /), 6 (:scheme http) + literal :authority localhost
    let mut hpack = vec![0x82, 0x84, 0x86, 0x41, 0x09];
    hpack.extend_from_slice(b"localhost");

    // Rapidly open and immediately reset 100 odd-numbered client streams (> max_pending_accept_reset_streams=20).
    for idx in 0..100_u32 {
        let sid = 1 + idx * 2;
        // HEADERS (type=1, END_HEADERS=0x04, END_STREAM=0x01)
        let _ = stream.write_all(&h2_frame(0x01, 0x05, sid, &hpack)).await;
        // RST_STREAM (type=3, CANCEL=8)
        let _ = stream
            .write_all(&h2_frame(0x03, 0x00, sid, &8_u32.to_be_bytes()))
            .await;
    }
    let _ = stream.flush().await;
    drop(stream);

    // Proxy must remain healthy and responsive for subsequent HTTP/1.1 and HTTP/2 requests.
    let ok_req = Request::builder()
        .method("GET")
        .uri("/still-alive")
        .header(header::HOST, "localhost")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let (status, _, _) = send_request(proxy.addr, ok_req).await;
    assert_eq!(status, StatusCode::OK);

    let h2_tcp = TcpStream::connect(proxy.addr).await.unwrap();
    let (mut h2_sender, h2_conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(h2_tcp),
    )
    .await
    .unwrap();
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });
    let h2_req = Request::builder()
        .method("GET")
        .uri("http://localhost/h2-ok")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let h2_resp = h2_sender.send_request(h2_req).await.unwrap();
    assert_eq!(h2_resp.status(), StatusCode::OK);

    proxy.shutdown().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn t_ds_05_oversized_headers_uri_and_body_rejected_with_431_414_413() {
    let backend = TestBackend::start(BackendMode::Echo);
    let mut cfg = base_proxy_config(&backend.base_url());
    cfg.server.max_header_bytes = 256;
    cfg.server.max_uri_bytes = 32;
    cfg.defaults.limits.max_request_body_bytes = 16;
    let proxy = TestProxy::start_with_config(&cfg);

    let req_431 = Request::builder()
        .method("GET")
        .uri("/")
        .header(header::HOST, "localhost")
        .header("x-big", "a".repeat(512))
        .body(Empty::<Bytes>::new())
        .unwrap();
    assert_eq!(
        send_request(proxy.addr, req_431).await.0,
        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
    );

    let req_414 = Request::builder()
        .method("GET")
        .uri(format!("/{}", "a".repeat(64)))
        .header(header::HOST, "localhost")
        .body(Empty::<Bytes>::new())
        .unwrap();
    assert_eq!(
        send_request(proxy.addr, req_414).await.0,
        StatusCode::URI_TOO_LONG
    );

    let req_413 = Request::builder()
        .method("POST")
        .uri("/")
        .header(header::HOST, "localhost")
        .body(Full::new(Bytes::from(vec![b'b'; 64])))
        .unwrap();
    assert_eq!(
        send_http1(proxy.addr, req_413).await.status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );

    proxy.shutdown().await;
    backend.shutdown().await;
}

#[tokio::test]
async fn t_ad_01_02_admin_token_auth_and_non_loopback_bind_guard() {
    let expected = "0123456789abcdef0123456789abcdef";
    assert!(verify_bearer_token(
        Some(&format!("Bearer {expected}")),
        expected
    ));
    assert!(!verify_bearer_token(Some("Bearer wrong-token"), expected));
    assert!(!verify_bearer_token(None, expected));

    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("admin.token");
    std::fs::write(&token_path, format!("{expected}\n")).unwrap();

    let backend = TestBackend::start(BackendMode::Echo);
    let mut cfg = base_proxy_config(&backend.base_url());
    cfg.admin.auth_token_file = Some(token_path);
    let proxy = TestProxy::start_with_config(&cfg);

    let client = Client::builder(TokioExecutor::new()).build_http::<Empty<Bytes>>();
    for auth in [None, Some("Bearer wrong-token-0000000000000000000")] {
        let mut req = Request::builder()
            .method("GET")
            .uri(format!("http://{}/admin/v1/config", proxy.admin_addr));
        if let Some(a) = auth {
            req = req.header(header::AUTHORIZATION, a);
        }
        let resp = client
            .request(req.body(Empty::new()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    let ok_req = Request::builder()
        .method("GET")
        .uri(format!("http://{}/admin/v1/version", proxy.admin_addr))
        .header(header::AUTHORIZATION, format!("Bearer {expected}"))
        .body(Empty::new())
        .unwrap();
    assert_eq!(
        client.request(ok_req).await.unwrap().status(),
        StatusCode::OK
    );
    proxy.shutdown().await;

    // T-AD-02: Non-loopback bind without token must fail startup.
    let mut non_loopback_cfg = base_proxy_config(&backend.base_url());
    non_loopback_cfg.admin.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9090);
    let err = start_proxy(&non_loopback_cfg, &CancellationToken::new()).unwrap_err();
    assert!(matches!(
        err,
        StartupError::Admin(AdminError::NonLoopbackRequiresToken { .. })
    ));

    backend.shutdown().await;
}

#[tokio::test]
async fn t_tl_01_tls_1_2_rejected_when_min_version_is_1_3() {
    let ca = TestCa::new("Security TLS CA");
    let leaf = ca.issue_leaf(vec!["localhost".to_owned()], false);

    let backend = TestBackend::start(BackendMode::Echo);
    let mut cfg = base_proxy_config(&backend.base_url());
    cfg.tls = Some(TlsConfig {
        listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        cert_file: leaf.cert_path.clone(),
        key_file: leaf.key_path.clone(),
        min_version: TlsMinVersion::V1_3,
        handshake_timeout: Duration::from_secs(2),
        reload_on_sighup: false,
    });

    let cancel = CancellationToken::new();
    let running = start_proxy(&cfg, &cancel).unwrap();
    let tls_addr = running.tls_listen_addr.unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.ca_der.clone()).unwrap();
    let tls12_cfg = rustls::ClientConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&TLS12])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls12_cfg));
    let tcp = TcpStream::connect(tls_addr).await.unwrap();
    assert!(
        connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .is_err(),
        "TLS 1.2 client must be rejected when min_version = 1.3"
    );
    shutdown_proxy(running, cancel).await;
    backend.shutdown().await;
}

#[tokio::test]
async fn t_tl_02_upstream_hostname_mismatch_returns_502() {
    let wrong_ca = TestCa::new("Upstream CA");
    let wrong_leaf = wrong_ca.issue_leaf(vec!["wrong.example.test".to_owned()], false);
    let srv_cfg = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![wrong_leaf.cert_der.clone()],
            wrong_leaf.key_der.clone_key(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));
    let listener =
        ferrogate::server::bind_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .unwrap();
    let up_addr = listener.local_addr().unwrap();
    let up_cancel = CancellationToken::new();
    let up_loop_cancel = up_cancel.clone();
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                () = up_loop_cancel.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((tcp, _)) = accepted else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    let io = hyper_util::rt::TokioIo::new(tls);
                    let svc =
                        hyper::service::service_fn(|_req: Request<hyper::body::Incoming>| async {
                            Ok::<_, std::convert::Infallible>(http::Response::new(
                                Empty::<Bytes>::new(),
                            ))
                        });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                }
            });
        }
    });

    let mut cfg_up = base_proxy_config(&format!("https://{up_addr}"));
    cfg_up.upstreams[0].tls = Some(UpstreamTlsConfig {
        ca_file: Some(wrong_ca.ca_path.clone()),
        server_name: Some("expected.example.test".to_owned()),
    });
    let proxy_up = TestProxy::start_with_config(&cfg_up);
    let req = Request::builder()
        .method("GET")
        .uri("/tls-mismatch")
        .header(header::HOST, "localhost")
        .body(Empty::<Bytes>::new())
        .unwrap();
    assert_eq!(
        send_request(proxy_up.addr, req).await.0,
        StatusCode::BAD_GATEWAY
    );

    proxy_up.shutdown().await;
    up_cancel.cancel();
}

fn sha256_hex(input: &str) -> String {
    use std::fmt::Write as _;
    let digest: [u8; 32] = Sha256::digest(input.as_bytes()).into();
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

async fn admin_get_text(addr: SocketAddr, path: &str, token: Option<&str>) -> String {
    let client = Client::builder(TokioExecutor::new()).build_http::<Empty<Bytes>>();
    let mut builder = Request::builder()
        .method("GET")
        .uri(format!("http://{addr}{path}"));
    if let Some(tok) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let body = client
        .request(builder.body(Empty::new()).unwrap())
        .await
        .unwrap()
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    String::from_utf8_lossy(&body).into_owned()
}

#[tokio::test]
async fn t_sc_01_canary_secrets_never_appear_in_redacted_config_admin_metrics_or_errors() {
    let canary_api_key = "canary-secret-api-key-do-not-leak-987654";
    let canary_api_digest = sha256_hex(canary_api_key);
    let canary_admin_token = "canary-admin-bearer-token-value-1234567890";

    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("admin.token");
    std::fs::write(&token_path, canary_admin_token).unwrap();

    let backend = TestBackend::start(BackendMode::Echo);
    let mut cfg = base_proxy_config(&backend.base_url());
    cfg.admin.auth_token_file = Some(token_path);
    cfg.routes[0].auth = Some(AuthConfig {
        kind: AuthType::ApiKey,
        header: "X-Api-Key".to_owned(),
        keys: vec![ApiKeyEntry {
            name: "canary-client".to_owned(),
            sha256: canary_api_digest.clone(),
        }],
    });

    assert!(!format!("{:?}", Secret::new(canary_admin_token)).contains(canary_admin_token));
    let store = ApiKeyStore::from_config(cfg.routes[0].auth.as_ref().unwrap());
    assert!(!format!("{store:?}").contains(&canary_api_digest));
    assert!(!format!("{store:?}").contains(canary_api_key));

    let printed = render_redacted_toml(&cfg).unwrap();
    assert!(!printed.contains(&canary_api_digest));
    assert!(!printed.contains(canary_api_key));

    let cancel = CancellationToken::new();
    let running = start_proxy(&cfg, &cancel).unwrap();
    assert!(!format!("{:?}", running.admin_state).contains(canary_admin_token));

    let admin_cfg_text = admin_get_text(
        running.admin_addr,
        "/admin/v1/config",
        Some(canary_admin_token),
    )
    .await;
    assert!(!admin_cfg_text.contains(&canary_api_digest));
    assert!(!admin_cfg_text.contains(canary_admin_token));

    let wrong_canary_key = "wrong-canary-secret-api-key-000000";
    let bad_req = Request::builder()
        .method("GET")
        .uri("/secret-path")
        .header(header::HOST, "localhost")
        .header("x-api-key", wrong_canary_key)
        .body(Empty::<Bytes>::new())
        .unwrap();
    let (status, _, err_body) = send_request(running.listen_addr, bad_req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let err_text = String::from_utf8_lossy(&err_body);
    assert!(!err_text.contains(wrong_canary_key));
    assert!(!err_text.contains(canary_api_key));

    let metrics_text = admin_get_text(running.admin_addr, "/metrics", None).await;
    assert!(!metrics_text.contains(canary_api_key));
    assert!(!metrics_text.contains(wrong_canary_key));
    assert!(!metrics_text.contains(&canary_api_digest));
    assert!(!metrics_text.contains(canary_admin_token));

    shutdown_proxy(running, cancel).await;
    backend.shutdown().await;
}

#[tokio::test]
async fn sec_33_panicking_connection_task_is_isolated_and_releases_permit() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener =
        ferrogate::server::bind_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .unwrap();
    let addr = listener.local_addr().unwrap();

    let tracker = tokio_util::task::TaskTracker::new();
    let cancel = CancellationToken::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_loop = Arc::clone(&calls);

    let loop_tracker = tracker.clone();
    let loop_cancel = cancel.clone();
    let accept_task = tokio::spawn(async move {
        ferrogate::server::run_accept_loop(
            listener,
            1,
            loop_tracker,
            loop_cancel,
            move |mut stream, _| {
                let n = calls_loop.fetch_add(1, Ordering::SeqCst);
                async move {
                    assert_ne!(n, 0, "simulated connection task panic");
                    let _ = stream.write_all(b"OK").await;
                }
            },
        )
        .await;
    });

    // First connection triggers a panic inside its spawned task.
    let mut c1 = TcpStream::connect(addr).await.unwrap();
    let mut buf1 = [0_u8; 8];
    assert_eq!(c1.read(&mut buf1).await.unwrap(), 0);

    // Second connection must still acquire the single max_connections=1 permit and succeed.
    let mut c2 = TcpStream::connect(addr).await.unwrap();
    let mut buf2 = [0_u8; 8];
    let n2 = tokio::time::timeout(Duration::from_secs(2), c2.read(&mut buf2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf2[..n2], b"OK");

    cancel.cancel();
    let _ = accept_task.await;
    tracker.close();
    tracker.wait().await;
}

#[test]
fn t_st_01_non_test_src_has_forbid_unsafe_and_zero_panics_or_unsafe() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let src_dir = manifest_dir.join("src");

    let lib_rs = std::fs::read_to_string(src_dir.join("lib.rs")).unwrap();
    let main_rs = std::fs::read_to_string(src_dir.join("main.rs")).unwrap();
    assert!(
        lib_rs.contains("#![forbid(unsafe_code)]"),
        "src/lib.rs must contain #![forbid(unsafe_code)]"
    );
    assert!(
        main_rs.contains("#![forbid(unsafe_code)]"),
        "src/main.rs must contain #![forbid(unsafe_code)]"
    );

    let mut stack = vec![src_dir];
    let forbidden = [
        "unwrap(",
        "expect(",
        "panic!",
        "todo!",
        "unimplemented!",
        "unsafe",
    ];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let content = std::fs::read_to_string(&path).unwrap();
            for (idx, line) in content.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.starts_with("#[cfg(test)]") {
                    break;
                }
                if trimmed.starts_with("//") || trimmed == "#![forbid(unsafe_code)]" {
                    continue;
                }
                for pat in forbidden {
                    assert!(
                        !line.contains(pat),
                        "{}:{} contains forbidden pattern `{pat}`: {line}",
                        path.display(),
                        idx + 1
                    );
                }
            }
        }
    }
}

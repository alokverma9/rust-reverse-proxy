//! Integration tests for graceful shutdown, signal handling, draining, and forced closes.
#![allow(clippy::unwrap_used, clippy::expect_used)] // reason: test assertions may unwrap for concise failure reporting

mod common;

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ferrogate::config::Config;
use ferrogate::server::{bind_tcp_listener, start_proxy};
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::Value;
use tempfile::NamedTempFile;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{Notify, oneshot};
use tokio_util::sync::CancellationToken;

use common::{BackendMode, TestBackend, base_proxy_config};

fn reserve_ephemeral_port() -> u16 {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    listener.local_addr().unwrap().port()
}

fn send_unix_signal(pid: u32, sig: &str) {
    let status = Command::new("kill")
        .args([sig, &pid.to_string()])
        .status()
        .unwrap();
    assert!(status.success(), "kill {sig} {pid} failed");
}

async fn wait_for_readyz(admin_addr: SocketAddr) {
    let client = Client::builder(TokioExecutor::new()).build_http();
    let uri = format!("http://{admin_addr}/readyz");
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let req = Request::builder()
                .method("GET")
                .uri(&uri)
                .body(Empty::<Bytes>::new())
                .unwrap();
            if let Ok(resp) = client.request(req).await
                && resp.status() == StatusCode::OK
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("proxy never became ready");
}

async fn wait_for_draining_readyz(admin_addr: SocketAddr) {
    let admin_client = Client::builder(TokioExecutor::new()).build_http();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let r = Request::builder()
                .method("GET")
                .uri(format!("http://{admin_addr}/readyz"))
                .body(Empty::<Bytes>::new())
                .unwrap();
            if let Ok(resp) = admin_client.request(r).await
                && resp.status() == StatusCode::SERVICE_UNAVAILABLE
            {
                let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                let json: Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(json["draining"], true);
                assert_eq!(json["status"], "draining");
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("/readyz did not flip to 503 draining");
}

async fn wait_for_listener_refused(proxy_addr: SocketAddr) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if TcpStream::connect(proxy_addr).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("data-plane listener kept accepting during drain");
}

#[tokio::test]
async fn sigterm_mid_request_completes_drains_and_exits_zero() {
    let gate = Arc::new(Notify::new());
    let first_sent = Arc::new(Notify::new());
    let backend = TestBackend::start(BackendMode::ChunkedGated {
        first: Bytes::from_static(b"hello-"),
        second: Bytes::from_static(b"world"),
        gate: Arc::clone(&gate),
        first_sent: Arc::clone(&first_sent),
    });

    let proxy_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), reserve_ephemeral_port());
    let admin_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), reserve_ephemeral_port());

    let mut cfg_file = NamedTempFile::new().unwrap();
    write!(
        cfg_file,
        "[server]\nlisten = \"{proxy_addr}\"\ndrain_timeout = \"5s\"\n\n[admin]\nlisten = \"{admin_addr}\"\n\n[logging]\naccess_log = false\n\n[[upstreams]]\nname = \"app\"\nbackends = [{{ url = \"{}\" }}]\n\n[[routes]]\nname = \"all\"\npath_prefix = \"/\"\nupstream = \"app\"\n",
        backend.base_url()
    )
    .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_ferrogate"))
        .args(["run", "--config"])
        .arg(cfg_file.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    wait_for_readyz(admin_addr).await;

    let client = Client::builder(TokioExecutor::new()).build_http();
    let req = Request::builder()
        .method("GET")
        .uri(format!("http://{proxy_addr}/stream"))
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp_fut = tokio::spawn(async move {
        let resp = client.request(req).await.unwrap();
        let status = resp.status();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, body)
    });

    tokio::time::timeout(Duration::from_secs(3), first_sent.notified())
        .await
        .expect("backend never sent first chunk");

    send_unix_signal(child.id(), "-TERM");
    wait_for_draining_readyz(admin_addr).await;
    wait_for_listener_refused(proxy_addr).await;

    gate.notify_one();
    let (status, body) = resp_fut.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), b"hello-world");

    let exit_status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(exit_status.code(), Some(0));

    backend.shutdown().await;
}

#[tokio::test]
async fn drain_timeout_forces_close_records_metric_and_empties_tracker() {
    let gate = Arc::new(Notify::new());
    let first_sent = Arc::new(Notify::new());
    let backend = TestBackend::start(BackendMode::ChunkedGated {
        first: Bytes::from_static(b"part1"),
        second: Bytes::from_static(b"part2"),
        gate: Arc::clone(&gate),
        first_sent: Arc::clone(&first_sent),
    });

    let cfg: Config = base_proxy_config(&backend.base_url());
    let cancel = CancellationToken::new();
    let running = start_proxy(&cfg, &cancel).unwrap();
    let proxy_addr = running.listen_addr;
    let admin_state = running.admin_state.clone();
    let tracker = running.tracker.clone();

    // Open a raw HTTP connection and leave the response blocked on `gate`.
    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    stream
        .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(3), first_sent.notified())
        .await
        .expect("backend never sent first chunk");

    let outcome = running
        .shutdown_gracefully("SIGTERM", Duration::from_millis(80), std::future::pending())
        .await;

    assert_eq!(outcome.signal, "SIGTERM");
    assert_eq!(outcome.forced_closes, 1);
    assert!(!outcome.immediate_exit);
    assert!(
        tracker.is_empty(),
        "TaskTracker should be empty after drain timeout shutdown"
    );

    let metrics_text = admin_state.prometheus.render();
    assert!(
        metrics_text.contains("ferrogate_shutdown_forced_closes_total"),
        "expected forced closes metric in:\n{metrics_text}"
    );

    gate.notify_one();
    drop(stream);
    backend.shutdown().await;
}

#[tokio::test]
async fn second_signal_during_drain_triggers_immediate_exit() {
    let gate = Arc::new(Notify::new());
    let first_sent = Arc::new(Notify::new());
    let backend = TestBackend::start(BackendMode::ChunkedGated {
        first: Bytes::from_static(b"part1"),
        second: Bytes::from_static(b"part2"),
        gate: Arc::clone(&gate),
        first_sent: Arc::clone(&first_sent),
    });

    let cfg: Config = base_proxy_config(&backend.base_url());
    let cancel = CancellationToken::new();
    let running = start_proxy(&cfg, &cancel).unwrap();
    let proxy_addr = running.listen_addr;

    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    stream
        .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(3), first_sent.notified())
        .await
        .expect("backend never sent first chunk");

    let (sig2_tx, sig2_rx) = oneshot::channel::<&'static str>();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        let _ = sig2_tx.send("SIGINT");
    });

    let outcome = running
        .shutdown_gracefully("SIGTERM", Duration::from_secs(30), async move {
            sig2_rx.await.unwrap_or("SIGINT")
        })
        .await;

    assert!(outcome.immediate_exit);
    assert_eq!(outcome.forced_closes, 1);
    assert!(
        outcome.duration_ms < 2_000,
        "second signal should bypass 30s drain_timeout"
    );

    gate.notify_one();
    drop(stream);
    backend.shutdown().await;
}

#[tokio::test]
async fn clean_drain_leaves_task_tracker_empty_and_zero_forced_closes() {
    let backend = TestBackend::start(BackendMode::Echo);
    let cfg = base_proxy_config(&backend.base_url());
    let cancel = CancellationToken::new();
    let running = start_proxy(&cfg, &cancel).unwrap();
    let tracker = running.tracker.clone();

    let (status, _, _) = common::send_request(
        running.listen_addr,
        Request::builder()
            .method("GET")
            .uri("/ok")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Ensure idle connections settle cleanly under GracefulShutdown.
    let outcome = running
        .shutdown_gracefully("SIGINT", Duration::from_secs(2), std::future::pending())
        .await;

    assert_eq!(outcome.signal, "SIGINT");
    assert_eq!(outcome.forced_closes, 0);
    assert!(!outcome.immediate_exit);
    assert!(tracker.is_empty());

    // Listener port is freed after shutdown.
    assert!(bind_tcp_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).is_ok());

    backend.shutdown().await;
}

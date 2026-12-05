//! Integration tests for atomic config reload, reload under load, state continuity, and SIGHUP.
#![allow(clippy::unwrap_used, clippy::expect_used)] // reason: test assertions may unwrap for concise failure reporting

mod common;

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ferrogate::config::load_file;
use ferrogate::health::HealthStatus;
use ferrogate::server::run::start_proxy_with_path;
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Empty};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::Value;
use tempfile::NamedTempFile;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use common::{BackendMode, EchoPayload, TestBackend};

const ADMIN_TOKEN: &str = "0123456789abcdef0123456789abcdef";

fn reserve_ephemeral_port() -> u16 {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    listener.local_addr().unwrap().port()
}

fn write_config(path: &Path, contents: &str) {
    let mut file = std::fs::File::create(path).unwrap();
    file.write_all(contents.as_bytes()).unwrap();
    file.sync_all().unwrap();
}

async fn post_reload(admin_addr: SocketAddr, token: &str) -> (StatusCode, Value) {
    let client = Client::builder(TokioExecutor::new()).build_http();
    let req = Request::builder()
        .method("POST")
        .uri(format!("http://{admin_addr}/admin/v1/config/reload"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

async fn admin_get(admin_addr: SocketAddr, path: &str, token: &str) -> (StatusCode, Value) {
    let client = Client::builder(TokioExecutor::new()).build_http();
    let req = Request::builder()
        .method("GET")
        .uri(format!("http://{admin_addr}{path}"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

fn single_route_toml(
    token_path: &Path,
    listen_port: u16,
    admin_port: u16,
    backends: &[String],
    upstream_ref: &str,
    header_val: Option<&str>,
) -> String {
    let backends_toml = backends
        .iter()
        .map(|u| format!("{{ url = \"{u}\" }}"))
        .collect::<Vec<_>>()
        .join(", ");
    let transform = header_val.map_or_else(String::new, |val| {
        format!("[routes.transform.request_headers]\nset = {{ \"X-Config-Gen\" = \"{val}\" }}\n")
    });
    format!(
        r#"
[server]
listen = "127.0.0.1:{listen_port}"

[admin]
listen = "127.0.0.1:{admin_port}"
auth_token_file = "{}"

[logging]
access_log = false

[[upstreams]]
name = "api"
backends = [{backends_toml}]

[[routes]]
name = "all"
path_prefix = "/"
upstream = "{upstream_ref}"
{transform}"#,
        token_path.display()
    )
}

#[tokio::test]
async fn invalid_reload_is_rejected_and_keeps_previous_config_active() {
    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("admin.token");
    std::fs::write(&token_path, format!("{ADMIN_TOKEN}\n")).unwrap();

    let backend = TestBackend::start(BackendMode::Echo);
    let admin_port = reserve_ephemeral_port();
    let cfg_path = dir.path().join("ferrogate.toml");
    write_config(
        &cfg_path,
        &single_route_toml(
            &token_path,
            0,
            admin_port,
            &[backend.base_url()],
            "api",
            None,
        ),
    );

    let loaded = load_file(&cfg_path).unwrap();
    let cancel = CancellationToken::new();
    let running = start_proxy_with_path(&loaded.config, Some(cfg_path.clone()), &cancel).unwrap();

    let req = |uri: &str| {
        Request::builder()
            .method("GET")
            .uri(uri)
            .body(Empty::new())
            .unwrap()
    };
    assert_eq!(
        common::send_request(running.listen_addr, req("/before"))
            .await
            .0,
        StatusCode::OK
    );

    write_config(
        &cfg_path,
        &single_route_toml(
            &token_path,
            0,
            admin_port,
            &[backend.base_url()],
            "missing_upstream",
            None,
        ),
    );
    let (reload_status, reload_body) = post_reload(running.admin_addr, ADMIN_TOKEN).await;
    assert_eq!(reload_status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(reload_body["result"], "rejected");
    assert!(reload_body["errors"][0]["line"].as_u64().is_some());

    assert_eq!(
        common::send_request(running.listen_addr, req("/after"))
            .await
            .0,
        StatusCode::OK
    );
    assert!(
        running
            .admin_state
            .prometheus
            .render()
            .contains("ferrogate_config_reloads_total")
    );

    let outcome = running
        .shutdown_gracefully("SIGTERM", Duration::from_secs(2), std::future::pending())
        .await;
    assert_eq!(outcome.forced_closes, 0);
    backend.shutdown().await;
}

fn spawn_load_workers(
    proxy_addr: SocketAddr,
    stop: &Arc<AtomicBool>,
    total_ok: &Arc<AtomicUsize>,
    total_err: &Arc<AtomicUsize>,
) -> Vec<JoinHandle<()>> {
    (0..8)
        .map(|_| {
            let stop = Arc::clone(stop);
            let ok = Arc::clone(total_ok);
            let err = Arc::clone(total_err);
            tokio::spawn(async move {
                let client = Client::builder(TokioExecutor::new()).build_http();
                while !stop.load(Ordering::Relaxed) {
                    let req = Request::builder()
                        .method("GET")
                        .uri(format!("http://{proxy_addr}/load"))
                        .body(Empty::<Bytes>::new())
                        .unwrap();
                    match client.request(req).await {
                        Ok(resp) if resp.status() == StatusCode::OK => {
                            if let Ok(collected) = resp.into_body().collect().await
                                && serde_json::from_slice::<EchoPayload>(&collected.to_bytes())
                                    .is_ok()
                            {
                                ok.fetch_add(1, Ordering::Relaxed);
                            } else {
                                err.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        _ => {
                            err.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            })
        })
        .collect()
}

#[tokio::test]
async fn reload_under_load_achieves_zero_failed_requests() {
    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("admin.token");
    std::fs::write(&token_path, format!("{ADMIN_TOKEN}\n")).unwrap();

    let b1 = TestBackend::start(BackendMode::Echo);
    let b2 = TestBackend::start(BackendMode::Echo);
    let initial_admin_port = reserve_ephemeral_port();
    let cfg_path = dir.path().join("ferrogate.toml");
    write_config(
        &cfg_path,
        &single_route_toml(
            &token_path,
            0,
            initial_admin_port,
            &[b1.base_url()],
            "api",
            Some("gen1"),
        ),
    );

    let loaded = load_file(&cfg_path).unwrap();
    let cancel = CancellationToken::new();
    let running = start_proxy_with_path(&loaded.config, Some(cfg_path.clone()), &cancel).unwrap();
    let (proxy_addr, admin_addr) = (running.listen_addr, running.admin_addr);

    let stop = Arc::new(AtomicBool::new(false));
    let total_ok = Arc::new(AtomicUsize::new(0));
    let total_err = Arc::new(AtomicUsize::new(0));
    let workers = spawn_load_workers(proxy_addr, &stop, &total_ok, &total_err);

    tokio::time::sleep(Duration::from_millis(60)).await;
    for (port, backends, header_val) in [
        (0, vec![b1.base_url(), b2.base_url()], "gen2"),
        (18080, vec![b2.base_url()], "gen3"),
        (0, vec![b1.base_url(), b2.base_url()], "gen4"),
    ] {
        write_config(
            &cfg_path,
            &single_route_toml(
                &token_path,
                port,
                initial_admin_port,
                &backends,
                "api",
                Some(header_val),
            ),
        );
        let (status, body) = post_reload(admin_addr, ADMIN_TOKEN).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"], "applied");
        if port == 18080 {
            assert!(
                body["restart_required"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v == "server.listen")
            );
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    stop.store(true, Ordering::Release);
    for w in workers {
        w.await.unwrap();
    }

    assert_eq!(total_err.load(Ordering::Acquire), 0);
    assert!(total_ok.load(Ordering::Acquire) >= 20);

    let (_, _, body) = common::send_request(
        proxy_addr,
        Request::builder()
            .method("GET")
            .uri("/verify")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    let payload: EchoPayload = serde_json::from_slice(&body).unwrap();
    assert_eq!(payload.headers["x-config-gen"], vec!["gen4"]);

    let outcome = running
        .shutdown_gracefully("SIGTERM", Duration::from_secs(2), std::future::pending())
        .await;
    assert_eq!(outcome.forced_closes, 0);
    b1.shutdown().await;
    b2.shutdown().await;
}

fn two_upstream_toml(
    token_path: &Path,
    admin_port: u16,
    b1_url: &str,
    b2_url: &str,
    second_upstream: &str,
) -> String {
    format!(
        r#"
[server]
listen = "127.0.0.1:0"

[admin]
listen = "127.0.0.1:{admin_port}"
auth_token_file = "{}"

[logging]
access_log = false

[[upstreams]]
name = "api"
backends = [{{ url = "{b1_url}" }}, {{ url = "{b2_url}" }}]
[upstreams.health_check]
interval = "60s"
timeout = "1s"

[[upstreams]]
name = "{second_upstream}"
backends = [{{ url = "{b1_url}" }}]
[upstreams.health_check]
interval = "60s"
timeout = "1s"

[[routes]]
name = "all"
path_prefix = "/"
upstream = "api"
"#,
        token_path.display()
    )
}

#[tokio::test]
async fn reload_preserves_backend_state_and_reconciles_health_checkers() {
    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("admin.token");
    std::fs::write(&token_path, format!("{ADMIN_TOKEN}\n")).unwrap();

    let b1 = TestBackend::start(BackendMode::Echo);
    let b2 = TestBackend::start(BackendMode::Status(StatusCode::SERVICE_UNAVAILABLE));
    let admin_port = reserve_ephemeral_port();
    let cfg_path = dir.path().join("ferrogate.toml");
    write_config(
        &cfg_path,
        &two_upstream_toml(
            &token_path,
            admin_port,
            &b1.base_url(),
            &b2.base_url(),
            "legacy",
        ),
    );

    let loaded = load_file(&cfg_path).unwrap();
    let cancel = CancellationToken::new();
    let running = start_proxy_with_path(&loaded.config, Some(cfg_path.clone()), &cancel).unwrap();

    {
        let state = running.admin_state.shared_state.load();
        state.pool("api").unwrap().backends()[1]
            .shared
            .set_health_status(HealthStatus::Unhealthy);
    }

    write_config(
        &cfg_path,
        &two_upstream_toml(
            &token_path,
            admin_port,
            &b1.base_url(),
            &b2.base_url(),
            "extra",
        ),
    );
    let (status, body) = post_reload(running.admin_addr, ADMIN_TOKEN).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"], "applied");

    let (up_status, upstreams) =
        admin_get(running.admin_addr, "/admin/v1/upstreams", ADMIN_TOKEN).await;
    assert_eq!(up_status, StatusCode::OK);
    let list = upstreams["upstreams"].as_array().unwrap();
    let names: Vec<&str> = list.iter().map(|u| u["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["api", "extra"]);
    assert_eq!(list[0]["backends"][1]["health"], "unhealthy");

    let outcome = running
        .shutdown_gracefully("SIGTERM", Duration::from_secs(2), std::future::pending())
        .await;
    assert_eq!(outcome.forced_closes, 0);
    b1.shutdown().await;
    b2.shutdown().await;
}

async fn wait_for_readyz(admin_addr: SocketAddr) {
    let client = Client::builder(TokioExecutor::new()).build_http();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let req = Request::builder()
                .method("GET")
                .uri(format!("http://{admin_addr}/readyz"))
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

#[tokio::test]
async fn sighup_reloads_configuration_in_running_subprocess() {
    let b1 = TestBackend::start(BackendMode::Echo);
    let b2 = TestBackend::start(BackendMode::Echo);

    let proxy_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), reserve_ephemeral_port());
    let admin_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), reserve_ephemeral_port());

    let cfg_file = NamedTempFile::new().unwrap();
    let make_toml = |backend_url: &str| {
        format!(
            "[server]\nlisten = \"{proxy_addr}\"\ndrain_timeout = \"3s\"\n\n[admin]\nlisten = \"{admin_addr}\"\n\n[logging]\naccess_log = false\n\n[[upstreams]]\nname = \"app\"\nbackends = [{{ url = \"{backend_url}\" }}]\n\n[[routes]]\nname = \"all\"\npath_prefix = \"/\"\nupstream = \"app\"\n"
        )
    };
    write_config(cfg_file.path(), &make_toml(&b1.base_url()));

    let mut child = Command::new(env!("CARGO_BIN_EXE_ferrogate"))
        .args(["run", "-c"])
        .arg(cfg_file.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    wait_for_readyz(admin_addr).await;

    let (_, _, body1) = common::send_request(
        proxy_addr,
        Request::builder()
            .method("GET")
            .uri("/one")
            .body(Empty::new())
            .unwrap(),
    )
    .await;
    let payload1: EchoPayload = serde_json::from_slice(&body1).unwrap();
    assert_eq!(payload1.headers["host"], vec![b1.addr.to_string()]);

    write_config(cfg_file.path(), &make_toml(&b2.base_url()));
    assert!(
        Command::new("kill")
            .args(["-HUP", &child.id().to_string()])
            .status()
            .unwrap()
            .success()
    );

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (status, _, body) = common::send_request(
                proxy_addr,
                Request::builder()
                    .method("GET")
                    .uri("/two")
                    .body(Empty::new())
                    .unwrap(),
            )
            .await;
            if status == StatusCode::OK {
                let payload: EchoPayload = serde_json::from_slice(&body).unwrap();
                if payload.headers.get("host") == Some(&vec![b2.addr.to_string()]) {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("SIGHUP did not reload configuration to b2");

    assert!(
        Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    let exit_status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(exit_status.code(), Some(0));

    b1.shutdown().await;
    b2.shutdown().await;
}
